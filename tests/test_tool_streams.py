"""Harmless child processes exercise native analyzer stream contracts."""

import json
import sys
from time import monotonic

import pytest

from agent_rf.tools import _die_summary, run_static_process


DIE_WARNING = "[!] Heuristic scan is disabled. Use '--heuristicscan' to enable\r\n"
DIE_UNKNOWN = {
    "detects": [{
        "filetype": "PE64", "info": "", "offset": "0",
        "parentfilepart": "Header", "size": "23552",
        "values": [{"info": "", "name": "Unknown", "string": "Unknown: Unknown",
                    "type": "Unknown", "version": ""}],
    }],
}


@pytest.mark.parametrize("bom", [b"", b"\xef\xbb\xbf"])
def test_json_stdout_is_separate_from_retained_stderr(bom):
    stdout = bom + b'{"detects":[]}'
    script = (
        "import os; "
        f"os.write(1, {stdout!r}); "
        "os.write(2, b'local analyzer warning\\r\\n')"
    )
    result = run_static_process([sys.executable, "-c", script], timeout=5, max_bytes=256)

    assert result["status"] == "ok"
    assert result["output"] == '{"detects":[]}'
    assert json.loads(result["output"]) == {"detects": []}
    assert result["stderr"] == "local analyzer warning\r\n"
    assert result["exit_code"] == 0


def test_both_pipes_are_drained_when_each_exceeds_pipe_capacity():
    script = (
        "import os, threading; "
        "a = threading.Thread(target=lambda: os.write(1, b'a' * 131072)); "
        "b = threading.Thread(target=lambda: os.write(2, b'b' * 131072)); "
        "a.start(); b.start(); a.join(); b.join()"
    )
    result = run_static_process([sys.executable, "-c", script], timeout=5, max_bytes=262144)

    assert result["status"] == "ok"
    assert result["output"] == "a" * 131072
    assert result["stderr"] == "b" * 131072


def test_stderr_flood_triggers_shared_output_limit_without_hanging():
    started = monotonic()
    result = run_static_process(
        [sys.executable, "-c", "import os\nwhile True: os.write(2, b'z' * 65536)"],
        timeout=5, max_bytes=4096,
    )

    assert result["status"] == "output_limit"
    assert result["output"] == ""
    assert result["stderr"]
    assert len((result["output"] + result["stderr"]).encode("utf-8")) <= 4096
    assert monotonic() - started < 3


def test_combined_streams_share_one_retained_byte_budget():
    result = run_static_process(
        [sys.executable, "-c", "import os; os.write(1, b'a' * 400); os.write(2, b'b' * 400)"],
        timeout=5, max_bytes=512,
    )

    assert result["status"] == "output_limit"
    assert set(result["output"]) <= {"a"}
    assert set(result["stderr"]) <= {"b"}
    assert len((result["output"] + result["stderr"]).encode("utf-8")) <= 512


def test_replacement_decoding_cannot_expand_combined_retained_budget():
    result = run_static_process(
        [sys.executable, "-c", "import os; os.write(1, b'\\xff' * 10); os.write(2, b'\\xff' * 10)"],
        timeout=5, max_bytes=20,
    )

    assert result["status"] == "ok"
    assert result["output"]
    assert len((result["output"] + result["stderr"]).encode("utf-8")) <= 20


def test_timeout_retains_both_streams_and_stays_bounded():
    started = monotonic()
    result = run_static_process(
        [sys.executable, "-c", "import os, time; os.write(1, b'{}'); os.write(2, b'waiting'); time.sleep(10)"],
        timeout=0.3, max_bytes=128,
    )

    assert result["status"] == "tool_timeout"
    assert result["output"] == "{}"
    assert result["stderr"] == "waiting"
    assert monotonic() - started < 3


def test_nonzero_exit_is_tool_error_with_separate_diagnostics():
    result = run_static_process(
        [sys.executable, "-c", "import os, sys; os.write(1, b'{}'); os.write(2, b'failed'); sys.exit(7)"],
        timeout=5, max_bytes=128,
    )

    assert result["status"] == "tool_error"
    assert result["exit_code"] == 7
    assert result["output"] == "{}"
    assert result["stderr"] == "failed"


def test_wait_oserror_kills_and_reaps_child_before_returning(monkeypatch):
    from agent_rf import tools

    real_popen = tools.subprocess.Popen

    def popen_with_wait_error(*args, **kwargs):
        process = real_popen(*args, **kwargs)
        real_wait = process.wait
        first_wait = True

        def wait(*, timeout):
            nonlocal first_wait
            if first_wait:
                first_wait = False
                raise OSError("a failed process wait")
            return real_wait(timeout=timeout)

        process.wait = wait
        return process

    monkeypatch.setattr(tools.subprocess, "Popen", popen_with_wait_error)
    result = run_static_process(
        [sys.executable, "-c", "import time; time.sleep(10)"], timeout=0.3, max_bytes=128,
    )

    assert result["status"] == "tool_error"
    assert result["exit_code"] is not None


def test_missing_analyzer_is_a_local_start_error(tmp_path):
    result = run_static_process([str(tmp_path / "missing-analyzer.exe")], timeout=0.3, max_bytes=128)

    assert result["status"] == "tool_error"
    assert "Could not start" in result["error"]


@pytest.mark.parametrize("prefix", ["", DIE_WARNING])
def test_die_typed_unknown_is_explicitly_inconclusive(prefix):
    assert _die_summary(prefix + json.dumps(DIE_UNKNOWN) + "\r\n\t ") == {
        "packer_hits": 0, "protector_hits": 0,
        "unknown_hits": 1, "scan_inconclusive": True,
    }


def test_die_known_warning_does_not_change_clean_known_summary():
    document = {"detects": [{"type": "Packer", "name": "fixture packer"}]}
    assert _die_summary(DIE_WARNING + json.dumps(document)) == {
        "packer_hits": 1, "protector_hits": 0,
    }


@pytest.mark.parametrize("raw", [
    'arbitrary warning\r\n{"detects":[]}',
    DIE_WARNING + '{"detects":[]',
    DIE_WARNING + '{"detects":[]} {"detects":[]}',
    DIE_WARNING + '{"detects":[]} trailing warning',
    " " + DIE_WARNING + '{"detects":[]}',
    DIE_WARNING + DIE_WARNING + '{"detects":[]}',
    DIE_WARNING + '[{"detects":[]}]',
])
def test_die_rejects_unrecognized_prefix_or_incomplete_or_extra_json(raw):
    with pytest.raises(ValueError):
        _die_summary(raw)


def test_die_unknown_counts_include_all_typed_records_only():
    document = {"detects": [{"filetype": "PE64", "values": [
        {"type": "Unknown", "name": "Unknown"},
        {"type": "Packer", "name": "Unknown"},
        {"detects": [{"type": "Unknown", "name": "Unknown"}]},
    ]}]}
    assert _die_summary(json.dumps(document)) == {
        "packer_hits": 1, "protector_hits": 0,
        "unknown_hits": 2, "scan_inconclusive": True,
    }


def test_raw_stderr_stays_out_of_backend_observations():
    from agent_rf.agent import _model_observation

    entry = {
        "id": "o3", "tool": "inspect_packing", "status": "ok", "source": "agent",
        "evidence_ids": ["o3:packing"],
        "result": {"status": "ok", "exit_code": 0, "output": "local raw stdout",
                   "stderr": "private path and analyzer diagnostic",
                   "summary": {"packer_hits": 0, "protector_hits": 0,
                               "unknown_hits": 1, "scan_inconclusive": True}},
    }
    shared = _model_observation(entry)

    assert shared["summary"]["scan_inconclusive"] is True
    assert "stderr" not in shared
    assert "private path" not in json.dumps(shared)
    assert "local raw stdout" not in json.dumps(shared)
