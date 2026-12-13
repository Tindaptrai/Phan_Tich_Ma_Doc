"""Command line for staged E2 development and local static analysis."""

import argparse
import csv
import json
import struct
import sys
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path

from .agent import analyze_sample
from .backends import FixtureBackend, OllamaBackend
from .dataset import inventory_archive, load_manifest, plan_e2
from .features import FEATURE_NAMES, SCHEMA_VERSION, extract_features
from .tools import resolve_sample

_INVENTORY_FIELDS = ("archive_member", "size", "encrypted", "generation", "suggested_label")
_FEATURE_FIELDS = ("sample_id", "sha256", "domain", "split_role", "schema_version", *FEATURE_NAMES)


def _write_csv(path: Path, rows: list[dict], fields) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def _write_json(path: Path, payload) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, allow_nan=False) + "\n", encoding="utf-8")


def _distinct_outputs(outputs, inputs) -> None:
    targets = {path.resolve() for path in outputs}
    sources = {path.resolve() for path in inputs if path is not None}

    def identities(paths):
        for path in paths:
            try:
                info = path.stat()
            except FileNotFoundError:
                continue
            yield info.st_dev, info.st_ino

    target_ids = list(identities(targets))
    if (len(targets) != len(outputs) or targets & sources
            or len(target_ids) != len(set(target_ids))
            or (target_ids and set(target_ids).intersection(identities(sources)))):
        raise ValueError("Output paths must be distinct from each other and from the inputs")


def _digest(path: Path) -> str:
    digest = sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _load_split(path: Path, manifest: Path | None = None) -> list[dict]:
    rows = load_manifest(path)
    source = load_manifest(manifest) if manifest else rows
    expected = plan_e2(source)
    if {row["sample_id"]: row for row in rows} != {row["sample_id"]: row for row in expected}:
        raise ValueError("Split differs from the approved E2 plan; run split on the approved manifest")
    return rows


def _inventory(args) -> int:
    _distinct_outputs([args.output], [args.archive])
    rows = inventory_archive(args.archive)
    _write_csv(args.output, rows, _INVENTORY_FIELDS)
    print(f"Inventoried {len(rows)} ZIP entries; labels are metadata suggestions.")
    return 0


def _split(args) -> int:
    _distinct_outputs([args.output], [args.manifest])
    rows = plan_e2(load_manifest(args.manifest))
    _write_csv(args.output, rows, list(rows[0]))
    roles = {role: sum(row["split_role"] == role for row in rows) for role in ("dev", "test", "excluded")}
    print(f"E2 split: {roles}")
    return 0


def _freeze(args) -> int:
    from .model import load_model, split_fingerprint

    _distinct_outputs([args.output], [args.model, args.model.with_suffix(".json"), args.split])
    if args.output.exists():
        raise ValueError("Freeze record already exists; use a new output path for a new frozen version")
    split = _load_split(args.split)
    metadata = load_model(args.model)["metadata"]
    if metadata.get("split_hash") != split_fingerprint(split):
        raise ValueError("The E2 split differs from the model's training split; freeze with the original split")
    _write_json(args.output, {
        "frozen_at_utc": datetime.now(timezone.utc).isoformat(),
        "model_id": metadata["model_id"],
        "domain": metadata["domain"],
        "schema_version": metadata["schema_version"],
        "model_sha256": _digest(args.model),
        "split_sha256": _digest(args.split),
    })
    print(f"Frozen RF and E2 split for {metadata['model_id']}.")
    return 0


def _require_frozen(record: Path | None, model: Path | None, split: Path) -> dict:
    if record is None or model is None:
        raise ValueError("Test access requires --frozen and --model; run freeze after dev review")
    lock = json.loads(record.read_text(encoding="utf-8-sig"))
    if not isinstance(lock, dict) or lock.get("schema_version") != SCHEMA_VERSION or not lock.get("model_id"):
        raise ValueError("Invalid frozen record; use a record created by freeze")
    if lock.get("model_sha256") != _digest(model) or lock.get("split_sha256") != _digest(split):
        raise ValueError("The RF artifact or E2 split changed after it was frozen")
    return lock


def _extract(args) -> int:
    if args.role == "test":
        if not args.include_test:
            raise ValueError("Use --role test --include-test with a frozen RF artifact to open the holdout")
        _require_frozen(args.frozen, args.model, args.split)
    elif args.include_test or args.frozen or args.model:
        raise ValueError("Use --role test together with --include-test, --frozen and --model")
    all_rows = _load_split(args.split, args.manifest)
    _distinct_outputs(
        [args.output, args.evidence],
        [args.manifest, args.split, args.frozen, args.model,
         *(args.data_root / row["relative_path"] for row in all_rows)],
    )
    rows = [row for row in all_rows if row["split_role"] == args.role]
    if not args.data_root.is_dir():
        raise ValueError("Data root must be a directory in the analysis VM")
    features, evidence = [], []
    for row in rows:
        info = {key: row[key] for key in ("sample_id", "domain", "split_role")}
        try:
            sample = resolve_sample(Path(row["relative_path"]), args.data_root)
        except (ValueError, OSError, RuntimeError) as error:
            result = {"status": "path_error", "error": str(error), "schema_version": SCHEMA_VERSION}
        else:
            result = extract_features(sample, expected_sha256=row["sha256"])
        evidence.append({**info, **result})
        if result["status"] == "ok":
            features.append({**info, **result["features"], "sha256": result["sha256"], "schema_version": SCHEMA_VERSION})
    _write_csv(args.output, features, _FEATURE_FIELDS)
    args.evidence.parent.mkdir(parents=True, exist_ok=True)
    args.evidence.write_text("".join(json.dumps(row, allow_nan=False) + "\n" for row in evidence), encoding="utf-8")
    print(f"Extracted {len(features)}/{len(rows)} {args.role} feature vectors.")
    if not features or len(features) != len(rows):
        print(f"Review extraction failures in {args.evidence} before training or reporting metrics.", file=sys.stderr)
        return 1
    return 0


def _dev_inputs(args):
    from .model import load_feature_rows

    split = _load_split(args.split)
    features = load_feature_rows(args.features)
    dev_ids = {row["sample_id"] for row in split if row["split_role"] == "dev"}
    if any(row["sample_id"] not in dev_ids for row in features):
        raise ValueError("Training and CV require development features only; run extract with --role dev")
    return features, split


def _train(args) -> int:
    from .model import train_model

    _distinct_outputs([args.output, args.output.with_suffix(".json")], [args.features, args.split])
    features, split = _dev_inputs(args)
    metadata = train_model(features, split, args.output, domain=args.domain)
    print(f"Trained {metadata['model_id']} on {len(metadata['train_sample_ids'])} approved dev vectors.")
    return 0


def _cv(args) -> int:
    from .model import cross_validate_dev

    _distinct_outputs([args.output], [args.features, args.split])
    features, split = _dev_inputs(args)
    result = cross_validate_dev(features, split, folds=args.folds, domain=args.domain)
    _write_json(args.output, result)
    print(f"Completed {result['folds']} development folds.")
    return 0


def _evaluate(args) -> int:
    from .model import evaluate_model, load_feature_rows, load_model

    _distinct_outputs([args.output], [args.features, args.split, args.model, args.model.with_suffix(".json"), args.frozen])
    frozen = _require_frozen(args.frozen, args.model, args.split) if args.role == "test" else None
    bundle = load_model(args.model)
    if frozen and bundle["metadata"]["model_id"] != frozen["model_id"]:
        raise ValueError("The model ID differs from the frozen record")
    result = evaluate_model(bundle, load_feature_rows(args.features), _load_split(args.split), role=args.role)
    _write_json(args.output, result)
    print(f"Scored {result['counts']['scored']} {args.role} vectors.")
    if result["counts"]["errors"] or not result["counts"]["scored"]:
        print(f"Evaluation has missing or invalid rows. Review {args.output} and the extraction evidence.", file=sys.stderr)
        return 1
    return 0


def _analyze(args) -> int:
    config = json.loads(args.config.read_text(encoding="utf-8-sig")) if args.config else {}
    if not isinstance(config, dict) or set(config) - {"backend", "ollama", "tools", "max_steps"}:
        raise ValueError("Config must be an object containing backend, ollama, tools, or max_steps")
    backend_name = config.get("backend", "fixture")
    if backend_name == "fixture":
        backend = FixtureBackend()
    elif backend_name == "ollama":
        ollama = config.get("ollama")
        if not isinstance(ollama, dict) or set(ollama) - {"url", "model", "mode", "timeout_seconds", "cpu_only"}:
            raise ValueError("Ollama config requires url and model, with optional mode, timeout_seconds and cpu_only")
        backend = OllamaBackend(
            ollama.get("url"), ollama.get("model"), mode=ollama.get("mode", "tools"),
            timeout=ollama.get("timeout_seconds", 20), cpu_only=ollama.get("cpu_only", False),
        )
    else:
        raise ValueError("Backend must be fixture or ollama")
    report = analyze_sample(
        args.sample, args.data_root, args.model, args.output,
        backend=backend, max_steps=config.get("max_steps", 6), tool_config=config.get("tools"),
        domain=args.domain,
    )
    print(f"Analysis status: {report['status']}; reports in {args.output}.")
    if report["status"] != "completed":
        reasons = ", ".join(dict.fromkeys(error["status"] for error in report["errors"]))
        print(f"Review required ({reasons}). See {args.output / 'report.json'} for details.", file=sys.stderr)
        return 1
    return 0


def _synthetic_pe() -> bytes:
    """Make a header and read-only data section with no entry point or code."""
    image = bytearray(1024)
    image[:2] = b"MZ"
    struct.pack_into("<I", image, 0x3c, 0x80)
    image[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", image, 0x84, 0x14c, 1, 0, 0, 0, 224, 0)
    struct.pack_into("<H", image, 0x98, 0x10b)
    struct.pack_into("<III", image, 0x98 + 28, 0x400000, 0x1000, 0x200)
    struct.pack_into("<II", image, 0x98 + 56, 0x2000, 0x200)
    struct.pack_into("<8sIIII12xI", image, 0x178, b".rdata", 0x200, 0x1000, 0x200, 0x200, 0x40000040)
    marker = b"synthetic_fixture"
    image[0x200:0x200 + len(marker)] = marker
    return bytes(image)


def _demo(args) -> int:
    from .model import train_model

    output = args.output
    output.mkdir(parents=True, exist_ok=True)
    if any(output.iterdir()):
        raise ValueError("Demo output must be a new or empty directory")
    domain = "synthetic_fixture"
    manifest, vectors = [], {}
    for index, (label, generation) in enumerate((("0", "lab"),) * 4 + (("1", "g1"),) * 3 + (("1", "g2"),)):
        sample_id = f"synthetic_fixture_{index}"
        digest = sha256(sample_id.encode("ascii")).hexdigest()
        manifest.append({
            "sample_id": sample_id, "sha256": digest, "relative_path": f"{sample_id}.tabular",
            "source": domain, "domain": domain, "label": label, "label_evidence": "Generated tabular value",
            "label_status": "approved", "reviewer": domain, "origin_id": sample_id, "generation": generation,
        })
        values = dict.fromkeys(FEATURE_NAMES, 0)
        values.update(kich_thuoc=900 + 150 * index, so_section=1 + index % 3, entropy_max=index / 2, so_dll=index % 4)
        vectors[sample_id] = {
            "sample_id": sample_id, "sha256": digest, "domain": domain, "split_role": "dev",
            "schema_version": SCHEMA_VERSION, **values,
        }
    split = plan_e2(manifest)
    features = [vectors[row["sample_id"]] for row in split if row["split_role"] == "dev"]
    _write_csv(output / "synthetic_manifest.csv", manifest, list(manifest[0]))
    _write_csv(output / "synthetic_split.csv", split, list(split[0]))
    _write_csv(output / "synthetic_features.csv", features, _FEATURE_FIELDS)
    model = output / "synthetic_rf.joblib"
    train_model(features, split, model, domain=domain)
    sample = output / "synthetic_fixture.exe"
    sample.write_bytes(_synthetic_pe())
    report = analyze_sample(sample.resolve(), output, model, output, backend=FixtureBackend(), domain=domain)
    print(f"Synthetic fixture functional smoke test only. Malware accuracy was not measured. Reports in {output}.")
    if report["status"] != "completed":
        print(f"Review {output / 'report.json'} for demo errors.", file=sys.stderr)
        return 1
    return 0


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Local static EXE analysis with a bounded Agent and Random Forest")
    sub = parser.add_subparsers(dest="command", required=True)

    def command(name, handler, description):
        child = sub.add_parser(name, help=description, description=description)
        child.set_defaults(handler=handler)
        return child

    def paths(child, *names, required=True):
        for name in names:
            child.add_argument(f"--{name}", type=Path, required=required)

    paths(command("inventory-archive", _inventory, "List ZIP metadata and label suggestions"), "archive", "output")
    paths(command("split", _split, "Create the E2 split from a reviewed manifest"), "manifest", "output")
    extract = command("extract", _extract, "Extract role-specific features and local evidence")
    paths(extract, "manifest", "split", "data-root", "output", "evidence")
    extract.add_argument("--role", choices=("dev", "test"), default="dev")
    extract.add_argument("--include-test", action="store_true", help="Explicit opt-in for test extraction after freeze")
    paths(extract, "model", "frozen", required=False)
    train = command("train", _train, "Train an RF on approved development vectors")
    paths(train, "features", "split", "output")
    train.add_argument("--domain", help="Artifact domain, inferred for synthetic_fixture data")
    cv = command("cross-validate", _cv, "Run development-only stratified CV")
    paths(cv, "features", "split", "output")
    cv.add_argument("--folds", type=int, default=3)
    cv.add_argument("--domain", help="Report domain, inferred for synthetic_fixture data")
    paths(command("freeze", _freeze, "Record the reviewed RF artifact and E2 split"), "model", "split", "output")
    evaluate = command("evaluate", _evaluate, "Evaluate the frozen RF against reserved test vectors")
    paths(evaluate, "features", "split", "model", "output")
    paths(evaluate, "frozen", required=False)
    evaluate.add_argument("--role", choices=("dev", "test"), default="test")
    analyze = command("analyze", _analyze, "Analyze a sample under the lab root and write audit reports")
    paths(analyze, "sample", "data-root", "model", "output")
    paths(analyze, "config", required=False)
    analyze.add_argument("--domain", default="course_lab")
    paths(command("demo", _demo, "Run the offline synthetic fixture workflow"), "output")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        return args.handler(args)
    except (OSError, ValueError, RuntimeError) as error:
        print(f"{args.command}: {error}", file=sys.stderr)
        return 1
