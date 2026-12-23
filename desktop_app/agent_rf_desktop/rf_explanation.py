"""Read-only local explanation of a prediction from the pinned course forest."""
from __future__ import annotations

from math import fsum, isclose, isfinite

from agent_rf import import_candidate as candidate

GROUPS = {
    "identity": "Sự có mặt hoặc vắng mặt của các tên hàm và thư viện",
    "api": "Nhóm chức năng API",
    "tables": "Số DLL, hàm nhập và hàm xuất",
    "text": "Chuỗi ký tự, URL và đường dẫn Registry",
    "entropy": "Entropy của các section",
    "structure": "Kích thước và cấu trúc PE",
}


def _group(index):
    if index >= len(candidate.FEATURE_NAMES):
        return "identity"
    name = candidate.FEATURE_NAMES[index]
    if name.startswith("api_"):
        return "api"
    if name in ("so_dll", "so_import", "so_export"):
        return "tables"
    if name in ("so_chuoi", "so_url", "so_duong_dan_reg"):
        return "text"
    if name.startswith("entropy_"):
        return "entropy"
    return "structure"


def _explain_paths(forest, vector, score, *, group_for=_group, groups=GROUPS):
    """Telescope the class-1 shares on each traversed path, then average by feature group."""
    samples = [vector]
    positive = list(forest.classes_).index(1)
    roots, leaves = [], []
    shifts = {group: [] for group in groups}
    for estimator in forest.estimators_:
        tree = estimator.tree_
        path = estimator.decision_path(samples).indices
        # scikit-learn numbers parents before children. Check connectivity as
        # well as the terminal node instead of relying on that order silently.
        if not len(path) or path[0] != 0 or tree.children_left[path[-1]] != -1:
            raise ValueError("Invalid decision path")
        previous = None
        for node in path:
            shares = tree.value[node, 0]
            current = float(shares[positive]) / fsum(shares)
            if not isfinite(current) or not 0 <= current <= 1:
                raise ValueError("Invalid class share")
            if previous is None:
                roots.append(current)
            else:
                if node not in (tree.children_left[previous], tree.children_right[previous]):
                    raise ValueError("Disconnected decision path")
                shifts[group_for(tree.feature[previous])].append(current - value)
            previous, value = node, current
        leaves.append(value)
    total = len(roots)
    base = fsum(roots) / total
    changes = {k: fsum(v) / total for k, v in shifts.items()}
    reconstructed = base + fsum(changes.values())
    if not all(isclose(x, score, rel_tol=0, abs_tol=1e-12)
               for x in (reconstructed, fsum(leaves) / total)):
        raise ValueError("Explanation does not reproduce the verified RF score")
    return {"method": "mean_path_deltas_v1", "tree_count": total, "base": base,
            "group_changes": changes, "reconstructed_score": reconstructed}


def explain_prediction(bundle, snapshot, measured, prediction):
    """Rebuild the exact vector without modifying the frozen predictor or fitting a model."""
    forest, metadata = candidate._validate_bundle(bundle)
    if metadata["model_id"] != prediction["model_id"]:
        raise ValueError("Unexpected RF identity")
    vector, digest, counts = candidate._measured_vector(measured)
    raw = candidate._read_verified_sample(snapshot, digest)
    tokens = candidate._extract_import_tokens(raw, *counts)
    vector.extend(int(item["token"] in tokens) for item in metadata["import_vocabulary"])
    if len(vector) != prediction["feature_count"]:
        raise ValueError("Unexpected feature count")
    return _explain_paths(forest, vector, prediction["rf_score"])
