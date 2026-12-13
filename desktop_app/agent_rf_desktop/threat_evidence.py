"""Derive bounded, review-only threat evidence from verified sample bytes."""

import os
import re
import stat
import struct
from hashlib import sha256
from ipaddress import IPv4Address
from itertools import islice
from pathlib import Path
from urllib.parse import urlsplit

import pefile

from agent_rf.features import MAX_FILE_BYTES


_ENCODINGS = {"ascii": "ascii_string", "utf-16le": "utf16le_string"}
_INDICATOR_LIMIT = 16
_MATCH_LIMIT = 4096
_URL_LENGTH_LIMIT = 1024
_URL_CHARS = rb"[A-Za-z0-9:/?#\[\]@!$&'()*+,;=._~%\-]"
_DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_IMPORT_DIRECTORY = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]
_IMPORT_ERRORS = (
    'Corrupt header "',
    "Error parsing the import directory",
    "Too many errors parsing the import directory",
    "Damaged Import Table information",
    "Excessive number of imports",
)
_REGISTRY_IMPORTS = ("advapi32.dll!RegSetValueExW", "advapi32.dll!RegSetValueExA")
_COMMAND_IMPORTS = (
    "kernel32.dll!CreateProcessW", "kernel32.dll!CreateProcessA", "kernel32.dll!WinExec",
    "shell32.dll!ShellExecuteW", "shell32.dll!ShellExecuteA",
    "shell32.dll!ShellExecuteExW", "shell32.dll!ShellExecuteExA",
)
_ALLOWED_IMPORTS = frozenset(_REGISTRY_IMPORTS + _COMMAND_IMPORTS)
_RUN_PATH = r"Software\Microsoft\Windows\CurrentVersion\Run"


def _verified_bytes(path, expected_sha256):
    if not isinstance(expected_sha256, str) or not re.fullmatch(r"[a-fA-F0-9]{64}", expected_sha256):
        raise ValueError("Expected a valid SHA-256 digest")
    try:
        path = Path(path)
        info = path.stat()
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("Input must be a regular file")
        if info.st_size > MAX_FILE_BYTES:
            raise ValueError("Input exceeds the 20 MiB file limit")
        with path.open("rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise ValueError("Input must be a regular file")
            raw = stream.read(MAX_FILE_BYTES + 1)
    except (OSError, TypeError) as error:
        raise ValueError("Cannot read the selected sample") from error
    if not raw:
        raise ValueError("Input sample is empty")
    if len(raw) > MAX_FILE_BYTES:
        raise ValueError("Input exceeds the 20 MiB file limit")
    if sha256(raw).hexdigest() != expected_sha256.lower():
        raise ValueError("Sample SHA-256 differs from the verified digest")
    return raw


def _search_patterns(encoding):
    def literal(text):
        return re.escape(text.encode(encoding))

    def choices(*options):
        return b"(?:" + b"|".join(literal(option) for option in options) + b")"

    pad = b"" if encoding == "ascii" else rb"\x00"
    url = choices("https://", "http://") + b"(?:" + _URL_CHARS + pad + b"){1,%d}" % _URL_LENGTH_LIMIT
    digits = rb"(?:[0-9]" + pad + rb"){1,3}"
    ipv4 = b"(?:" + digits + literal(".") + rb"){3}" + digits
    ip_boundary = rb"[A-Za-z0-9_.-]" + pad
    network = re.compile(
        rb"(?<![A-Za-z0-9+._-]" + pad + rb")(?P<url>" + url + rb")|"
        rb"(?<!" + ip_boundary + rb")(?P<ipv4>" + ipv4 + rb")(?!" + ip_boundary + rb")",
        re.IGNORECASE,
    )
    hive = choices("HKEY_LOCAL_MACHINE\\", "HKEY_CURRENT_USER\\", "HKLM\\", "HKCU\\")
    registry = re.compile(hive + b"?" + literal(_RUN_PATH) + b"(?:" + literal("Once") + b")?", re.IGNORECASE)
    command = re.compile(
        literal("cmd.exe") + b"(?:" + literal('"') + b")?" + choices(" ", "\t") + b"{1,8}" + choices("/c", "/k"),
        re.IGNORECASE,
    )
    return network, registry, command


_PATTERNS = {encoding: _search_patterns(encoding) for encoding in _ENCODINGS}


def _url_origin(literal):
    try:
        parts = urlsplit(literal)
        host, port = parts.hostname, parts.port
        if not host or len(host) > 253:
            return None
        host = host.removesuffix(".")
        if not all(_DNS_LABEL.fullmatch(label) for label in host.split(".")):
            return None
        if host.replace(".", "").isdigit():
            host = str(IPv4Address(host))
    except ValueError:
        return None
    return f"{parts.scheme}://{host}" + (f":{port}" if port is not None else "")


def _network_indicators(raw):
    found = {}
    bounded = False
    for encoding, source in _ENCODINGS.items():
        pattern = _PATTERNS[encoding][0]
        for index, match in enumerate(islice(pattern.finditer(raw), _MATCH_LIMIT + 1)):
            literal = match.group().decode(encoding)
            if index == _MATCH_LIMIT or len(literal) > _URL_LENGTH_LIMIT:
                # Stop this scan rather than treating the tail of a long URL as unrelated IP literals.
                bounded = True
                break
            kind = match.lastgroup
            if kind == "url":
                value = _url_origin(literal)
            else:
                try:
                    value = str(IPv4Address(literal))
                except ValueError:
                    continue
            if value is not None:
                previous = found.get((kind, value))
                if previous is None or match.start() < previous[0]:
                    found[kind, value] = (match.start(), source)

    rows = []
    for kind in ("url", "ipv4"):
        candidates = sorted((offset, value, source) for (candidate_kind, value), (offset, source) in found.items()
                            if candidate_kind == kind)
        bounded |= len(candidates) > _INDICATOR_LIMIT
        rows.extend((kind, value, source, offset) for offset, value, source in candidates[:_INDICATOR_LIMIT])
    return rows, bounded


def _marker(raw, *, registry):
    prefix = "\0\t\r\n \"'" + ("" if registry else "\\/")
    suffix = "\0\r\n\"'" + ("" if registry else " \t")
    found = []
    for encoding, source in _ENCODINGS.items():
        size = len("\0".encode(encoding))
        left_bytes = {char.encode(encoding) for char in prefix}
        right_bytes = {char.encode(encoding) for char in suffix}
        pattern = _PATTERNS[encoding][1 if registry else 2]
        for match in pattern.finditer(raw):
            start, end = match.span()
            left = raw[max(0, start - size):start]
            right = raw[end:end + size]
            if (start and left not in left_bytes) or (end < len(raw) and right not in right_bytes):
                continue
            # Only the approved marker and its observed delimiters become YARA regex bytes.
            yara_bytes = "".join(f"\\x{byte:02x}" for byte in left + match.group() + right)
            yara_pattern = ("" if start else "^") + yara_bytes + ("" if end < len(raw) else "$")
            value = " ".join(match.group().decode(encoding).split())
            found.append((start, value, source, yara_pattern))
            break
    return min(found) if found else None


def _observed_imports(raw):
    with pefile.PE(data=raw, fast_load=True) as pe:
        if pe.PE_TYPE not in (pefile.OPTIONAL_HEADER_MAGIC_PE, pefile.OPTIONAL_HEADER_MAGIC_PE_PLUS):
            raise ValueError("Unsupported PE format")
        if len(pe.sections) != pe.FILE_HEADER.NumberOfSections or any(
            section.SizeOfRawData and section.PointerToRawData + section.SizeOfRawData > len(raw)
            for section in pe.sections
        ):
            raise ValueError("Incomplete PE section data")
        directories = pe.OPTIONAL_HEADER.DATA_DIRECTORY
        if _IMPORT_DIRECTORY >= len(directories):
            if _IMPORT_DIRECTORY < pe.OPTIONAL_HEADER.NumberOfRvaAndSizes:
                raise ValueError("Missing declared PE import directory")
            return {}
        directory = directories[_IMPORT_DIRECTORY]
        if not directory.VirtualAddress and not directory.Size:
            return {}
        if not directory.VirtualAddress or directory.Size < 20:
            raise ValueError("Invalid PE import directory location or size")
        header = pe.get_data(directory.VirtualAddress, 20)
        if len(header) != 20:
            raise ValueError("Incomplete PE import header")
        warnings_start = len(pe.get_warnings())
        pe.parse_data_directories(directories=[_IMPORT_DIRECTORY])
        imports = getattr(pe, "DIRECTORY_ENTRY_IMPORT", [])
        if (any(header) and not imports) or any(
            warning.startswith(_IMPORT_ERRORS) for warning in pe.get_warnings()[warnings_start:]
        ):
            raise ValueError("Incomplete PE import directory")
        found = {}
        for dll in imports:
            if dll.dll == b"*invalid*":
                raise ValueError("Invalid PE import DLL name")
            name = dll.dll.decode("ascii").lower()
            for entry in dll.imports:
                if entry.name is None or entry.import_by_ordinal:
                    continue
                identity = f"{name}!{entry.name.decode('ascii')}"
                if identity in _ALLOWED_IMPORTS:
                    if not 0 <= entry.name_offset < len(raw) or not raw.startswith(entry.name + b"\0", entry.name_offset):
                        raise ValueError("Invalid PE import name offset")
                    found.setdefault(identity, entry.name_offset)
        return found


def _evidence(kind, value, source, offset):
    return {"id": f"{kind}_{source}_{offset}", "kind": kind, "value": value, "source": source, "offset": offset}


def _draft_rule(rule_id, scope, condition, *, marker=None):
    strings = f"    strings:\n        $marker = /{marker}/\n" if marker else ""
    return (
        f"rule {rule_id} {{\n"
        f'    meta:\n        status = "draft"\n        scope = "{scope}"\n'
        f"{strings}    condition:\n        {condition}\n}}\n"
    )


def analyze_static_evidence(path: Path, *, expected_sha256: str) -> dict:
    """Return candidate IOCs, ATT&CK hypotheses, and standalone YARA draft text."""
    raw = _verified_bytes(path, expected_sha256)
    digest = expected_sha256.lower()
    status = "ok"
    limitations = [
        "A SHA-256 fingerprint identifies these bytes. It cannot establish whether the sample is malicious.",
        "Static co-occurrence can also occur in benign software and cannot confirm runtime behavior.",
        "Detection is limited to ordinary named PE imports and selected visible ASCII or UTF-16LE strings.",
        "HTTP(S) candidates retain only the origin. String indicators may be incidental and remain unverified.",
        "Draft YARA rules require analyst review and validation before use.",
    ]
    try:
        imports = _observed_imports(raw)
    except (pefile.PEFormatError, ValueError, struct.error, AttributeError, TypeError, IndexError):
        imports = {}
        status = "limited"
        limitations.append("The PE headers or named imports could not be parsed completely. ATT&CK mapping is unavailable.")

    fingerprint = _evidence("sha256", digest, "verified_sample", 0)
    indicators = [fingerprint]
    network_rows, bounded = _network_indicators(raw)
    indicators.extend(_evidence(*row) for row in network_rows)
    if bounded:
        limitations.append("The network indicator scan reached a candidate count or length limit.")
    registry = _marker(raw, registry=True)
    if registry:
        offset, value, source, _ = registry
        indicators.append(_evidence("registry_key", value, source, offset))

    evidence = list(indicators)
    hypotheses = []
    rule_id = f"AgentRF_Exact_{digest[:16]}"
    candidates = [{"id": rule_id, "scope": "exact_sample", "evidence_ids": [fingerprint["id"]],
                   "reason": "Matches the verified SHA-256 of this exact sample."}]
    rules = [_draft_rule(rule_id, "exact_sample", f'hash.sha256(0, filesize) == "{digest}"')]

    if status == "ok":
        command = _marker(raw, registry=False)
        mappings = (
            ("T1547.001", "Registry Run Keys / Startup Folder", _REGISTRY_IMPORTS, registry, "registry_key",
             "An imported registry value-writing API occurs with an exact Run or RunOnce key marker."),
            ("T1059.003", "Windows Command Shell", _COMMAND_IMPORTS, command, "command_line",
             "An imported process execution API occurs with a cmd.exe /c or /k command-line marker."),
        )
        for technique_id, name, import_names, marker, kind, reason in mappings:
            identity = next((pair for pair in import_names if pair in imports), None)
            if marker is None or identity is None:
                limitations.append(f"The scan found no paired import and marker for {technique_id} ({name}).")
                continue
            offset, value, source, yara_pattern = marker
            observed_api = _evidence("pe_import", identity, "pe_import_table", imports[identity])
            observed_marker = _evidence(kind, value, source, offset)
            evidence.append(observed_api)
            if kind != "registry_key":
                evidence.append(observed_marker)
            evidence_ids = [observed_api["id"], observed_marker["id"]]
            hypotheses.append({
                "id": f"attack_{technique_id.replace('.', '_')}", "technique_id": technique_id, "name": name,
                "source_url": f"https://attack.mitre.org/techniques/{technique_id.replace('.', '/')}/",
                "status": "static_hypothesis", "evidence_ids": evidence_ids, "reason": reason,
            })
            rule_id = f"AgentRF_{technique_id.replace('.', '_')}_{digest[:16]}"
            candidates.append({"id": rule_id, "scope": "static_pattern", "evidence_ids": evidence_ids, "reason": reason})
            dll, api = identity.split("!")
            rules.append(_draft_rule(rule_id, "static_pattern", f'pe.imports("{dll}", "{api}") and $marker',
                                     marker=yara_pattern))

    modules = 'import "hash"\n' + ('import "pe"\n' if hypotheses else "")
    return {
        "schema": "agentrf_threat_evidence_v1", "status": status, "sample_sha256": digest,
        "indicators": indicators, "attack_hypotheses": hypotheses, "evidence": evidence,
        "yara": {"status": "draft", "candidates": candidates, "source": modules + "\n" + "\n".join(rules)},
        "limitations": limitations,
    }
