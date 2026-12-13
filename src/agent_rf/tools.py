"""Static tools. Only the caller supplies local paths and executables."""

import json
import os
import re
import subprocess
from pathlib import Path
from threading import Event, Lock, Thread
from time import monotonic

from .features import SCHEMA_VERSION, extract_features


# These arguments are fixed in code. No model-generated strings reach a command.
EXTERNAL_TOOLS = {
    "inspect_packing": ("diec", ("-j",)),
    "extract_strings": ("floss", ("--json",)),
    "inspect_capabilities": ("capa", ("--json",)),
    "test_yara": ("yara", ("--count",)),
}
TOOL_CONFIG_FIELDS = {"diec", "floss", "capa", "yara", "yara_rules", "timeout_seconds", "max_output_bytes"}
EXTERNAL_SUMMARY_KEYS = {"inspect_packing": "packing", "test_yara": "yara_matches"}


def resolve_sample(sample: Path, root: Path) -> Path:
    """Reject paths resolving outside the operator-selected root."""
    root = root.resolve(strict=True)
    if not root.is_dir():
        raise ValueError("Data root must be a directory")
    resolved = (sample if sample.is_absolute() else root / sample).resolve()
    if resolved == root or not resolved.is_relative_to(root):
        raise ValueError("Sample resolves outside the data root")
    return resolved


def run_static_process(argv: list[str], *, timeout: float, max_bytes: int) -> dict:
    """Retain bounded, separate local streams while draining both concurrently."""
    try:
        process = subprocess.Popen(
            argv, shell=False, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
    except OSError as error:
        return {"status": "tool_error", "error": f"Could not start the analyzer ({type(error).__name__})"}
    buffers = {"output": bytearray(), "stderr": bytearray()}
    retained_bytes = 0
    buffer_lock = Lock()
    overflow = Event()
    pipe_error = Event()
    stopped = Event()

    def kill_process():
        # The child may have exited between a read/wait failure and this call.
        try:
            process.kill()
        except OSError:
            pass

    def read_output(stream, name):
        nonlocal retained_bytes
        try:
            while not stopped.is_set():
                block = stream.read1(min(4096, max_bytes + 1))
                if not block:
                    return
                with buffer_lock:
                    if stopped.is_set():
                        return
                    remaining = max_bytes - retained_bytes
                    retained = block[:remaining]
                    buffers[name].extend(retained)
                    retained_bytes += len(retained)
                    if len(block) > remaining:
                        overflow.set()
                if overflow.is_set():
                    kill_process()
                    return
        except (OSError, ValueError):
            pipe_error.set()
            kill_process()
        finally:
            # A blocked reader owns its pipe until it eventually returns; closing
            # that pipe from this thread's caller could block on its read lock.
            try:
                stream.close()
            except OSError:
                pipe_error.set()

    readers = [
        Thread(target=read_output, args=(process.stdout, "output"), daemon=True),
        Thread(target=read_output, args=(process.stderr, "stderr"), daemon=True),
    ]
    for reader in readers:
        reader.start()
    timed_out = False
    try:
        process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        kill_process()
        try:
            process.wait(timeout=2)
        except (OSError, subprocess.TimeoutExpired):
            pipe_error.set()
    except OSError:
        pipe_error.set()
        kill_process()
        try:
            process.wait(timeout=2)
        except (OSError, subprocess.TimeoutExpired):
            pass
    drain_deadline = monotonic() + 0.25
    for reader in readers:
        reader.join(timeout=max(0, drain_deadline - monotonic()))
    with buffer_lock:
        stopped.set()
        retained = {name: bytes(buffer) for name, buffer in buffers.items()}

    def decode_output(raw, encoding):
        text = raw.decode(encoding, errors="replace")
        # Replacement characters can expand malformed UTF-8. Each stream keeps
        # its share of the byte budget, so their decoded total stays bounded.
        return text.encode("utf-8")[:len(raw)].decode("utf-8", errors="ignore")

    result = {
        "output": decode_output(retained["output"], "utf-8-sig"),
        "stderr": decode_output(retained["stderr"], "utf-8"),
        "exit_code": process.returncode,
    }
    if overflow.is_set():
        return {**result, "status": "output_limit", "error": "Analyzer exceeded the output limit"}
    if timed_out:
        return {**result, "status": "tool_timeout", "error": "Analyzer exceeded the time limit"}
    if any(reader.is_alive() for reader in readers):
        return {**result, "status": "tool_timeout", "error": "Analyzer output did not close within the time budget"}
    if pipe_error.is_set() or process.returncode != 0:
        return {**result, "status": "tool_error", "error": "Analyzer returned an error; see local output"}
    return {**result, "status": "ok"}


def _configured_file(value: str | None, *, executable: bool = False) -> Path | None:
    if not value:
        return None
    path = Path(value)
    if not path.is_absolute() or not path.is_file():
        return None
    path = path.resolve()
    # Windows may launch a batch file through cmd.exe even with shell=False.
    if executable and os.name == "nt" and path.suffix.casefold() != ".exe":
        return None
    return path


def _die_summary(output: str) -> dict:
    """Read the typed records from XScanEngine's ScanItemModel JSON."""
    warning = "[!] Heuristic scan is disabled. Use '--heuristicscan' to enable\r\n"
    if output.startswith(warning):
        output = output[len(warning):]
    document = json.loads(output)
    if not isinstance(document, dict):
        raise ValueError("Expected a DiE JSON object")
    counts = {"packer_hits": 0, "protector_hits": 0}
    # The original serializer represents an empty root as a leaf named Result.
    if document == {"type": "", "name": "", "version": "", "info": "", "string": "Result"}:
        return counts
    if not isinstance(document.get("detects"), list):
        raise ValueError("Expected a DiE detects list")
    unknown_hits = 0
    pending = list(document["detects"])
    while pending:
        entry = pending.pop()
        if not isinstance(entry, dict):
            raise ValueError("Expected a DiE detection object")
        if isinstance(entry.get("filetype"), str) and isinstance(entry.get("values"), list):
            pending.extend(entry["values"])
        elif isinstance(entry.get("detects"), list):
            pending.extend(entry["detects"])
        elif isinstance(entry.get("type"), str) and entry["type"] and isinstance(entry.get("name"), str):
            category = entry["type"]
            if category == "Packer":
                counts["packer_hits"] += 1
            elif category == "Protector":
                counts["protector_hits"] += 1
            elif category == "Unknown":
                unknown_hits += 1
        else:
            raise ValueError("Unrecognized DiE detection record")
    if unknown_hits:
        counts.update(unknown_hits=unknown_hits, scan_inconclusive=True)
    return counts


def _yara_summary(output: str) -> dict:
    # With one input file, YARA --count prints one nonnegative integer.
    count = re.fullmatch(r"[0-9]{1,10}", output.strip())
    if count is None:
        raise ValueError("Expected the YARA single-file match count")
    return {"matched_rules": int(count[0])}


_EXTERNAL_SUMMARIZERS = {"inspect_packing": _die_summary, "test_yara": _yara_summary}


class StaticTools:
    def __init__(self, sample: Path, model_path: Path, domain: str, config: dict | None = None):
        self.sample = sample
        self.model_path = model_path
        self.domain = domain
        self.config = {} if config is None else config
        if not isinstance(self.config, dict) or set(self.config) - TOOL_CONFIG_FIELDS:
            raise ValueError("Unknown or malformed external tool configuration")
        if any(self.config.get(field) is not None and not isinstance(self.config[field], str)
               for field in ("diec", "floss", "capa", "yara", "yara_rules")):
            raise ValueError("Analyzer paths must be absolute paths or null")
        self.timeout = self.config.get("timeout_seconds", 20)
        self.max_bytes = self.config.get("max_output_bytes", 32768)
        if type(self.timeout) not in (int, float) or not 0.1 <= self.timeout <= 120:
            raise ValueError("Tool timeout_seconds must be between 0.1 and 120")
        if type(self.max_bytes) is not int or not 1 <= self.max_bytes <= 1_048_576:
            raise ValueError("Tool max_output_bytes must be between 1 and 1048576")
        self.pe = None
        self.prediction = None

    def available_external_tools(self) -> list[str]:
        """List configured analyzer files; their presence does not promise success."""
        available = []
        for name, (tool, _) in EXTERNAL_TOOLS.items():
            try:
                executable = _configured_file(self.config.get(tool), executable=True)
                if executable is None or executable.samefile(self.sample):
                    continue
                if tool == "yara" and _configured_file(self.config.get("yara_rules")) is None:
                    continue
            except OSError:
                continue
            available.append(name)
        return available

    def run(self, name: str) -> dict:
        if name == "inspect_pe":
            if self.pe is None:
                self.pe = extract_features(self.sample)
            return self.pe
        if name == "predict_rf":
            if self.prediction is None:
                self.prediction = self._predict()
            return self.prediction
        return self._external(name)

    def _predict(self) -> dict:
        if not self.model_path.is_file():
            return {"status": "missing_model", "error": "No local RF artifact; train or select one before predicting"}
        pe = self.run("inspect_pe")
        if pe["status"] != "ok":
            return {"status": "no_features", "error": "RF requires a successfully measured PE"}
        from .model import load_model, predict

        try:
            schema = None
            sidecar = self.model_path.with_suffix(".json")
            if sidecar.is_file():
                with sidecar.open("rb") as stream:
                    raw = stream.read(1_048_577)
                if len(raw) > 1_048_576:
                    raise ValueError("RF metadata exceeds the 1 MiB limit")
                metadata = json.loads(raw.decode("utf-8-sig"))
                if not isinstance(metadata, dict):
                    raise ValueError("RF metadata must be an object")
                schema = metadata.get("schema_version")
                if not isinstance(schema, str) or schema not in {SCHEMA_VERSION, "features_v2_import_presence_v1"}:
                    raise ValueError("RF sidecar declares an unsupported or missing feature schema")
            if schema == "features_v2_import_presence_v1":
                from .import_candidate import load_import_candidate, predict_import_candidate

                prediction = predict_import_candidate(load_import_candidate(self.model_path), self.sample, pe)
            else:
                prediction = predict(load_model(self.model_path), pe["features"])
        except (OSError, ValueError, ImportError) as error:
            return {"status": "model_error", "error": f"Cannot use the local RF artifact: {error}"[:300]}
        if prediction["domain"] != self.domain:
            return {"status": "model_error", "error": "RF artifact domain does not match the analysis domain"}
        return {"status": "ok", "prediction": prediction}

    def _external(self, name: str) -> dict:
        tool, flags = EXTERNAL_TOOLS[name]
        executable = _configured_file(self.config.get(tool), executable=True)
        rules = _configured_file(self.config.get("yara_rules")) if tool == "yara" else None
        if executable is None or (tool == "yara" and rules is None):
            return {"status": "missing_tool", "error": f"Configure an absolute local path for {tool} and any required rules"}
        if self.run("inspect_pe")["status"] != "ok":
            return {"status": "no_features", "error": "External analyzers require a supported PE"}
        try:
            if executable.samefile(self.sample):
                return {"status": "tool_error", "error": "The analyzer executable cannot be the sample file"}
        except OSError:
            return {"status": "tool_error", "error": "Analyzer or sample no longer accessible"}
        argv = [str(executable), *flags]
        if rules:
            argv.append(str(rules))
        argv.append(str(self.sample))
        result = run_static_process(argv, timeout=self.timeout, max_bytes=self.max_bytes)
        if result["status"] != "ok" or name not in _EXTERNAL_SUMMARIZERS:
            return result
        try:
            return {**result, "summary": _EXTERNAL_SUMMARIZERS[name](result["output"])}
        except (ValueError, RecursionError):
            return {
                **result, "status": "tool_parse_error",
                "error": f"Unrecognized {tool} output; inspect the retained output and configured version",
            }
