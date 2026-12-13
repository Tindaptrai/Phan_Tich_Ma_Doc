"""Bounded action transports for the fixture and native Ollama chat."""

import ipaddress
import json
from copy import deepcopy
from time import monotonic
from urllib.parse import urlsplit

import httpx

from .tools import EXTERNAL_TOOLS


TOOL_DESCRIPTIONS = {
    "inspect_pe": "Measure parsed PE features and register feature evidence.",
    "predict_rf": "Read the immutable local Random Forest prediction.",
    "inspect_packing": "Count Detect It Easy packer and protector detections.",
    "extract_strings": "Run the configured FLOSS analysis. Output stays in the lab.",
    "inspect_capabilities": "Run the configured capa static analysis.",
    "test_yara": "Count matches against the configured local YARA rules.",
    "finish": "Return claims that cite successful evidence IDs. Empty claims are allowed.",
}
MAX_REPLY_BYTES = 32_768
MAX_REASON_CHARS = 240
MAX_CLAIMS = 6
MAX_CLAIM_CHARS = 320
MAX_REFERENCES = 6

_CLAIMS_SCHEMA = {
    "type": "array", "maxItems": MAX_CLAIMS,
    "items": {
        "type": "object",
        "properties": {
            "text": {"type": "string", "maxLength": MAX_CLAIM_CHARS},
            "evidence_ids": {
                "type": "array", "minItems": 1, "maxItems": MAX_REFERENCES,
                "items": {"type": "string"},
            },
        },
        "required": ["text", "evidence_ids"],
        "additionalProperties": False,
    },
}
_SYSTEM = (
    "Choose exactly one tool or finish. Copy the opaque sample_id from the input. "
    "Omit other arguments except claims at finish. Cite supplied evidence IDs for "
    "every claim. Use only facts in the cited observations. A failed or missing tool "
    "does not establish absence. For Detect It Easy or YARA, limit claims to the reported signature or rule counts. "
    "Raw external output stays local. "
    "The two automatic baseline tools are inspect_pe and predict_rf. They do not constitute external analyzer review. "
    "Choose at least one additional external tool before finish; the controller requires an attempt. "
    "Report the Random Forest score and binary prediction only as returned model outputs. "
    "Do not infer probability, likelihood, or confidence from an RF score. A high score does not confirm a label. "
    "Do not describe the two baseline observations as results from various analyzers."
)


class BackendError(RuntimeError):
    """The backend could not return one well-formed action."""


def _native_schema(names=None, evidence_ids=None) -> list[dict]:
    tools = []
    for name in TOOL_DESCRIPTIONS if names is None else names:
        description = TOOL_DESCRIPTIONS[name]
        parameters = {
            "sample_id": {"type": "string"},
            "reason": {"type": "string", "maxLength": MAX_REASON_CHARS},
        }
        if name == "finish":
            claims_schema = deepcopy(_CLAIMS_SCHEMA)
            if evidence_ids is not None:
                if evidence_ids:
                    claims_schema["items"]["properties"]["evidence_ids"]["items"]["enum"] = list(evidence_ids)
                else:
                    claims_schema["maxItems"] = 0
            parameters["claims"] = claims_schema
        tools.append({"type": "function", "function": {
            "name": name, "description": description,
            "parameters": {
                "type": "object", "properties": parameters,
                "required": list(parameters), "additionalProperties": False,
            },
        }})
    return tools


def _response_schema(names: list[str], sample_id: str, evidence_ids: list[str]) -> dict:
    claims = deepcopy(_CLAIMS_SCHEMA)
    if evidence_ids:
        claims["items"]["properties"]["evidence_ids"]["items"]["enum"] = list(evidence_ids)
    if not evidence_ids or "finish" not in names:
        claims["maxItems"] = 0
    properties = {
        "tool": {"type": "string", "enum": list(names)},
        "sample_id": {"type": "string", "enum": [sample_id]},
        "reason": {"type": "string", "minLength": 1, "maxLength": MAX_REASON_CHARS},
        "claims": claims,
    }
    return {"type": "object", "properties": properties,
            "required": list(properties), "additionalProperties": False}


def _schema_action(wire, names: list[str], sample_id: str) -> dict:
    if (not isinstance(wire, dict) or set(wire) != {"tool", "sample_id", "reason", "claims"}
            or not isinstance(wire["tool"], str) or wire["tool"] not in names
            or wire["sample_id"] != sample_id):
        raise ValueError("expected the fixed schema tool, sample_id, reason, and claims")
    claims = wire["claims"]
    if not isinstance(claims, list) or len(claims) > MAX_CLAIMS:
        raise ValueError("expected a bounded schema claims list")
    arguments = {"sample_id": wire["sample_id"]}
    if wire["tool"] == "finish":
        for claim in claims:
            if (not isinstance(claim, dict) or set(claim) != {"text", "evidence_ids"}
                    or not isinstance(claim["text"], str) or len(claim["text"]) > MAX_CLAIM_CHARS):
                raise ValueError("expected a bounded schema claim object")
            references = claim["evidence_ids"]
            if (not isinstance(references, list) or not 1 <= len(references) <= MAX_REFERENCES
                    or any(not isinstance(ref, str) or len(ref) > 120 for ref in references)):
                raise ValueError("expected bounded schema evidence references")
        # The controller validates citation membership and retains rejected proposals.
        arguments["claims"] = claims
    elif claims:
        raise ValueError("schema analyzer actions require empty claims")
    return {"tool": wire["tool"], "arguments": arguments, "reason": wire["reason"]}


def _private_endpoint(url: str) -> str:
    parsed = urlsplit(url)
    if (parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username
            or parsed.password or parsed.path not in {"", "/"} or parsed.query or parsed.fragment):
        raise ValueError("Ollama URL must be an HTTP(S) origin with no path, credentials, or query")
    if parsed.hostname != "localhost":
        try:
            address = ipaddress.ip_address(parsed.hostname)
        except ValueError as error:
            raise ValueError("Use localhost or a private lab IP address for Ollama") from error
        if not address.is_loopback and not any(address in network for network in (
            ipaddress.ip_network("10.0.0.0/8"), ipaddress.ip_network("172.16.0.0/12"),
            ipaddress.ip_network("192.168.0.0/16"), ipaddress.ip_network("fc00::/7"),
        )):
            raise ValueError("Use localhost or a private lab IP address for Ollama")
    port = parsed.port
    host = f"[{parsed.hostname}]" if ":" in parsed.hostname else parsed.hostname
    authority = f"{host}:{port}" if port is not None else host
    return f"{parsed.scheme}://{authority}/api/chat"


class FixtureBackend:
    """Deterministic review of the preflight evidence for functional tests."""

    name = "fixture_backend"
    model = None

    def next_action(self, sample_id: str, observations: list[dict]) -> dict:
        dispatched = {entry["tool"] for entry in observations if entry["source"] == "agent"}
        arguments = {"sample_id": sample_id}
        if "inspect_pe" not in dispatched:
            return {"tool": "inspect_pe", "arguments": arguments, "reason": "Check the PE parser."}
        if "predict_rf" not in dispatched:
            return {"tool": "predict_rf", "arguments": arguments, "reason": "Read the local RF output."}
        arguments["claims"] = [
            {"text": "The PE parser measured the number of sections.", "evidence_ids": [reference]}
            for entry in observations
            if entry["tool"] == "inspect_pe" and entry["source"] == "agent"
            for reference in entry["evidence_ids"]
            if reference.endswith(":so_section")
        ]
        return {"tool": "finish", "arguments": arguments, "reason": "Finish the fixture workflow."}


class OllamaBackend:
    """Call a local Ollama endpoint with native tools, JSON, or schema output."""

    name = "ollama"
    requires_external_review = True

    def __init__(
        self, url: str, model: str, *, mode: str = "tools", timeout: float = 20, cpu_only: bool = False,
    ):
        if not isinstance(url, str) or not isinstance(model, str) or not model.strip() or len(model) > 160:
            raise ValueError("Set an Ollama URL and the name of a model already installed locally")
        if mode not in ("tools", "json", "schema"):
            raise ValueError("Ollama mode must be tools, json, or schema")
        if type(timeout) not in (int, float) or not 0.1 <= timeout <= 120:
            raise ValueError("Ollama timeout_seconds must be between 0.1 and 120")
        if type(cpu_only) is not bool:
            raise ValueError("Ollama cpu_only must be a boolean")
        self.endpoint = _private_endpoint(url)
        self.model = model
        self.mode = mode
        self.timeout = timeout
        self.cpu_only = cpu_only
        # None preserves standalone callers until the controller supplies its inventory.
        self._available_external_tools = None

    def set_available_tools(self, names: list[str]) -> None:
        """Accept only external tool names and retain an immutable inventory copy."""
        if (not isinstance(names, list)
                or any(not isinstance(name, str) or name not in EXTERNAL_TOOLS for name in names)
                or len(names) != len(set(names))):
            raise ValueError("Set available external tools to a list of unique external tool names")
        self._available_external_tools = tuple(names)

    def next_action(self, sample_id: str, observations: list[dict]) -> dict:
        instructions = _SYSTEM
        available = list(TOOL_DESCRIPTIONS)
        external = EXTERNAL_TOOLS if self._available_external_tools is None else self._available_external_tools
        available = [name for name in available if name not in EXTERNAL_TOOLS or name in external]
        if self.requires_external_review and observations:
            attempted = {entry["tool"] for entry in observations
                         if entry.get("source") == "agent" and entry.get("tool") in EXTERNAL_TOOLS}
            available = [name for name in EXTERNAL_TOOLS if name in external and name not in attempted]
            if attempted:
                available.append("finish")
        evidence_ids = []
        for entry in observations:
            refs = entry.get("evidence_ids")
            if entry.get("status") != "ok" or not isinstance(refs, list):
                continue
            for reference in refs:
                if (isinstance(reference, str) and 1 <= len(reference) <= 120
                        and reference.strip() == reference and reference.isprintable()
                        and reference not in evidence_ids):
                    evidence_ids.append(reference)
        payload = {"model": self.model, "stream": False,
                   "options": {"num_predict": 512, "num_ctx": 4096, "temperature": 0}}
        if self.cpu_only:
            payload["options"]["num_gpu"] = 0
        if self.mode == "tools":
            payload["tools"] = _native_schema(available, evidence_ids)
            instructions += " Supply a short reason in the tool arguments."
        elif self.mode == "schema":
            payload["format"] = _response_schema(available, sample_id, evidence_ids)
            instructions += (
                " Return exactly one flat JSON object with four keys: tool, sample_id, reason, claims. "
                "Copy sample_id exactly and use the response_schema in the user context. "
                "Use claims: [] for every analyzer action; claims are allowed only at finish. "
                "Do not return arguments or native tool calls. "
                "The schema assists response structure; claim meaning is not independently verified."
            )
        else:
            payload["format"] = "json"
            instructions += (
                ' Return {"tool": "...", "arguments": {"sample_id": "..."}, "reason": "..."}. '
                "At finish put claims in arguments as objects with text and evidence_ids. "
                "Cite only valid_evidence_ids from the user context; if that list is empty, return claims as []. "
                "Available tools: " + ", ".join(available) + "."
            )
        context = {
            "sample_id": sample_id, "observations": observations,
            "available_tools": available, "valid_evidence_ids": evidence_ids,
        }
        if self.mode == "schema":
            context["response_schema"] = payload["format"]
        payload["messages"] = [
            {"role": "system", "content": instructions},
            {"role": "user", "content": json.dumps(context)},
        ]
        deadline = monotonic() + self.timeout
        try:
            with httpx.stream(
                "POST", self.endpoint, json=payload, timeout=self.timeout, trust_env=False,
                headers={"Accept-Encoding": "identity"},
            ) as response:
                response.raise_for_status()
                raw = bytearray()
                for chunk in response.iter_raw():
                    if monotonic() > deadline:
                        raise BackendError("Ollama exceeded the response deadline")
                    if len(raw) + len(chunk) > MAX_REPLY_BYTES:
                        raise BackendError("Ollama response exceeded the size limit")
                    raw.extend(chunk)
        except httpx.HTTPStatusError as error:
            raise BackendError(f"Ollama returned HTTP {error.response.status_code}; check model and tool mode") from error
        except httpx.HTTPError as error:
            raise BackendError(f"Ollama request failed ({type(error).__name__}); check the lab endpoint") from error
        try:
            message = json.loads(raw)["message"]
            if not isinstance(message, dict):
                raise ValueError("message is not an object")
            if "tool_calls" in message:
                calls = message["tool_calls"]
                if self.mode != "tools" or not isinstance(calls, list) or len(calls) != 1:
                    raise ValueError("expected one native tool call")
                function = calls[0]["function"]
                arguments = dict(function["arguments"]) if isinstance(function["arguments"], dict) else None
                if arguments is None:
                    raise ValueError("expected a tool arguments object")
                action = {"tool": function["name"], "reason": arguments.pop("reason"), "arguments": arguments}
            else:
                action = json.loads(message["content"])
                if self.mode == "schema":
                    action = _schema_action(action, available, sample_id)
            if (not isinstance(action, dict) or set(action) != {"tool", "arguments", "reason"}
                    or not isinstance(action["tool"], str) or len(action["tool"]) > 40
                    or not isinstance(action["arguments"], dict) or not isinstance(action["reason"], str)
                    or not action["reason"].strip() or len(action["reason"]) > MAX_REASON_CHARS):
                raise ValueError("expected a bounded JSON action")
            return action
        except (KeyError, IndexError, TypeError, ValueError, RecursionError) as error:
            raise BackendError("Ollama did not return one valid JSON action") from error
