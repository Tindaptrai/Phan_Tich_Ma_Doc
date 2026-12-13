"""Context-scoped local evidence capture; never dispatch, retry, or interpret actions."""

from contextlib import contextmanager
import json
from pathlib import Path

from agent_rf import backends


def _error(error):
    try:
        message = str(error)[:500]
    except Exception:
        message = "Exception message could not be rendered"
    return {"type": type(error).__name__[:80], "message": message}


def _save(record):
    try:
        text = json.dumps(record, indent=2, ensure_ascii=False, allow_nan=False) + "\n"
        Path(record["summary_path"]).write_text(text, encoding="utf-8")
    except (OSError, TypeError, ValueError) as error:
        # Evidence-write failures must not replace the original transport error.
        record["capture_error"] = _error(error)


@contextmanager
def capture_http(output_dir: Path, max_requests: int = 6, summarize=None):
    """Yield records while retaining at most MAX_REPLY_BYTES+1 response bytes.

    request.json is the actual JSON request payload; method/URL live in summary.
    complete means the consumer exhausted iter_raw. An interrupted read is marked
    truncated even when all bytes observed so far fit the retention limit.
    """
    if type(max_requests) is not int or not 1 <= max_requests <= 6:
        raise ValueError("max_requests must be an integer between 1 and 6")
    if summarize is not None and not callable(summarize):
        raise ValueError("summarize must be callable or None")
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=False)
    original_stream = backends.httpx.stream
    records = []
    limit = backends.MAX_REPLY_BYTES + 1

    def finish(record):
        record["truncated"] = not record["complete"] or record["seen_bytes"] > record["stored_bytes"]
        if summarize is not None:
            try:
                result = summarize(Path(record["raw_response_path"]).read_bytes())
                if not isinstance(result, dict):
                    raise ValueError("API summary must be a JSON object")
                encoded = json.dumps(result, ensure_ascii=False, allow_nan=False)
                if len(encoded.encode("utf-8")) > 32768:
                    raise ValueError("API summary exceeds the 32768-byte limit")
                # Reparse to retain only canonical JSON primitives, never user objects.
                record["api_summary"] = json.loads(encoded)
            except Exception as error:
                record["summarize_error"] = _error(error)
        _save(record)

    @contextmanager
    def tracked_stream(*args, **kwargs):
        if len(records) >= max_requests:
            raise RuntimeError("HTTP capture request limit exceeded before performing HTTP")
        index = len(records) + 1
        directory = output_dir / f"{index:02}"
        directory.mkdir(exist_ok=False)
        record = {
            "index": index, "directory": str(directory),
            "request_path": str(directory / "request.json"),
            "raw_response_path": str(directory / "raw_response.bin"),
            "summary_path": str(directory / "summary.json"),
            "method": str(args[0] if args else kwargs.get("method", ""))[:32],
            "url": str(args[1] if len(args) > 1 else kwargs.get("url", ""))[:2048],
            "http_status": None, "content_type": None,
            "seen_bytes": 0, "stored_bytes": 0, "complete": False, "truncated": False,
        }
        try:
            request = json.dumps(kwargs.get("json"), ensure_ascii=False, allow_nan=False)
        except (TypeError, ValueError) as error:
            record["request_capture_error"] = _error(error)
            request = json.dumps({"capture_error": record["request_capture_error"]})
        with Path(record["request_path"]).open("x", encoding="utf-8") as stream:
            stream.write(request + "\n")
        raw_stream = Path(record["raw_response_path"]).open("xb")
        records.append(record)
        try:
            with original_stream(*args, **kwargs) as response:
                record["http_status"] = response.status_code if type(response.status_code) is int else None
                content_type = response.headers.get("content-type")
                record["content_type"] = content_type[:256] if isinstance(content_type, str) else None
                original_iter = response.iter_raw

                def iter_raw(*iter_args, **iter_kwargs):
                    for block in original_iter(*iter_args, **iter_kwargs):
                        record["seen_bytes"] += len(block)
                        remaining = limit - record["stored_bytes"]
                        if remaining > 0 and "capture_error" not in record:
                            try:
                                record["stored_bytes"] += raw_stream.write(block[:remaining])
                            except OSError as error:
                                record["capture_error"] = _error(error)
                        yield block  # Preserve the exact object and backend size-limit behavior.
                    record["complete"] = True

                response.iter_raw = iter_raw
                try:
                    yield response
                finally:
                    response.iter_raw = original_iter
        except BaseException as error:
            record["error"] = _error(error)
            raise
        finally:
            try:
                raw_stream.close()
            except OSError as error:
                record["capture_error"] = _error(error)
            finish(record)

    backends.httpx.stream = tracked_stream
    try:
        yield records
    except BaseException as error:
        # Backend JSON parsing happens after its HTTP context has already closed.
        if records:
            key = "context_error" if "error" in records[-1] else "error"
            records[-1][key] = _error(error)
            _save(records[-1])
        raise
    finally:
        backends.httpx.stream = original_stream
