"""Extract the course's 21 static features from PE32 and PE32+ files."""

import math
import re
import stat
import struct
from collections import Counter
from hashlib import sha256
from pathlib import Path

import pefile


SCHEMA_VERSION = "features_v1_course"
MAX_FILE_BYTES = 20 * 1024 * 1024
_EVIDENCE_LIMIT = 8
_ASCII_STRINGS = re.compile(rb"[\x20-\x7e]{6,}")
_URL = re.compile(rb"https?://|\.test|\.com|\.net")
_REGISTRY = re.compile(rb"CurrentVersion|HKEY_")
_DIRECTORY_PARSE_FAILURES = (
    'Corrupt header "',
    "Error parsing the import directory",
    "Too many errors parsing the import directory",
    "Damaged Import Table information",
    "Excessive number of imports",
    "Error parsing export directory",
    "Export directory contains more than",
    "RVA AddressOfNames in the export directory points to an invalid address",
    "RVA AddressOfFunctions in the export directory points to an invalid address",
    "Invalid resources directory",
    "Error parsing the resources directory",
    "Error parsing a resource directory data entry",
)
_STANDARD_SECTIONS = {
    b".text", b".data", b".rdata", b".bss", b".idata", b".edata", b".rsrc",
    b".reloc", b".pdata", b".tls", b".CRT", b".xdata",
}
_API_GROUPS = {
    "api_reg": ("RegOpenKey", "RegSetValue", "RegCreateKey", "RegDeleteValue", "RegQueryValue"),
    "api_net": ("Internet", "Http", "WinHttp", "socket", "connect", "send", "recv", "URLDownload", "WSA"),
    "api_proc": (
        "CreateProcess", "OpenProcess", "CreateRemoteThread", "WriteProcessMemory", "VirtualAllocEx",
        "CreateToolhelp32Snapshot", "Process32", "ShellExecute", "WinExec",
    ),
    "api_file": ("CreateFile", "WriteFile", "CopyFile", "DeleteFile", "MoveFile", "FindFirstFile"),
    "api_dyn": ("LoadLibrary", "GetProcAddress"),
    "api_crypt": ("Crypt", "BCrypt"),
    "api_anti": ("IsDebuggerPresent", "CheckRemoteDebuggerPresent", "GetTickCount", "QueryPerformanceCounter", "Sleep"),
}
_LOCATIONS = {
    "kich_thuoc": "Entire file, measured in bytes",
    "so_section": "PE section table",
    "entropy_max": "Raw section bytes, maximum Shannon entropy",
    "entropy_tb": "Raw section bytes, unweighted mean Shannon entropy",
    "so_dll": "PE import directory, DLL descriptors",
    "so_import": "PE import directory, named and ordinal entries",
    "so_export": "PE export directory, symbols",
    "co_overlay": "pefile overlay start offset",
    "kich_thuoc_overlay": "From pefile overlay start offset through end of file",
    "co_tai_nguyen": "PE resource directory parsed by pefile",
    "so_chuoi": "Entire file, printable ASCII runs of at least six bytes",
    "so_url": "Printable ASCII runs matching the course URL expression",
    "so_duong_dan_reg": "Printable ASCII runs matching the course registry expressions",
    "section_la": "PE section table, names outside the course section list",
    **dict.fromkeys(_API_GROUPS, "PE import directory, names matching the course API group"),
}
FEATURE_NAMES = tuple(_LOCATIONS)


def entropy(data: bytes) -> float:
    """Compute Shannon entropy in bits per byte, with zero for an empty section."""
    if not data:
        return 0.0
    counts = Counter(data)
    frequencies = (counts[byte] / len(data) for byte in sorted(counts))
    return -sum((frequency * math.log2(frequency) for frequency in frequencies), 0.0)


def _count_strings(raw: bytes) -> tuple[int, int, int]:
    strings = urls = registry = 0
    for match in _ASCII_STRINGS.finditer(raw):
        start, end = match.span()
        strings += 1
        urls += _URL.search(raw, start, end) is not None
        registry += _REGISTRY.search(raw, start, end) is not None or raw.startswith(b"Software\\", start, end)
    return strings, urls, registry


def _parse_measured_directories(pe: pefile.PE) -> None:
    entries = pe.OPTIONAL_HEADER.DATA_DIRECTORY
    parsers = (
        ("IMPORT", 20, pe.parse_import_directory),
        ("EXPORT", 40, pe.parse_export_directory),
        ("RESOURCE", 16, pe.parse_resources_directory),
    )
    for name, header_size, parse in parsers:
        index = pefile.DIRECTORY_ENTRY[f"IMAGE_DIRECTORY_ENTRY_{name}"]
        if index >= len(entries) or not entries[index].VirtualAddress:
            continue
        entry = entries[index]
        rva = entry.VirtualAddress
        failure = f"Unreadable {name.lower()} directory at RVA 0x{rva:x}"
        try:
            header = pe.get_data(rva, header_size)
        except pefile.PEFormatError as error:
            raise pefile.PEFormatError(failure) from error
        if len(header) != header_size:
            raise pefile.PEFormatError(f"{failure} (truncated header)")

        # pefile can return partial results alongside a structural parsing warning.
        warning_start = len(pe.get_warnings())
        parsed = parse(rva, entry.Size)
        for warning in pe.get_warnings()[warning_start:]:
            if warning.startswith(_DIRECTORY_PARSE_FAILURES):
                raise pefile.PEFormatError(f"{failure}: {warning}")
        if parsed:
            setattr(pe, f"DIRECTORY_ENTRY_{name}", parsed)
        elif any(header):
            raise pefile.PEFormatError(failure)


def _measure(raw: bytes, pe: pefile.PE) -> tuple[dict, dict]:
    sections = pe.sections
    entropies = [entropy(section.get_data()) for section in sections] or [0.0]
    section_names = [section.Name.rstrip(b"\0") for section in sections]
    unusual_sections = [name for name in section_names if name not in _STANDARD_SECTIONS]
    dlls = getattr(pe, "DIRECTORY_ENTRY_IMPORT", [])
    imports = [(entry.name or b"").decode(errors="ignore") for dll in dlls for entry in dll.imports]
    exports = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
    overlay_start = pe.get_overlay_data_start_offset()
    strings, urls, registry = _count_strings(raw)
    features = {
        "kich_thuoc": len(raw),
        "so_section": len(sections),
        "entropy_max": round(max(entropies), 3),
        "entropy_tb": round(sum(entropies) / len(entropies), 3),
        "so_dll": len(dlls),
        "so_import": len(imports),
        "so_export": len(exports.symbols) if exports else 0,
        "co_overlay": int(overlay_start is not None),
        "kich_thuoc_overlay": len(raw) - overlay_start if overlay_start else 0,
        "co_tai_nguyen": int(hasattr(pe, "DIRECTORY_ENTRY_RESOURCE")),
        "so_chuoi": strings,
        "so_url": urls,
        "so_duong_dan_reg": registry,
        "section_la": len(unusual_sections),
    }
    matching_names = {
        key: [name for name in imports if any(token in name for token in group)]
        for key, group in _API_GROUPS.items()
    }
    features.update({key: len(names) for key, names in matching_names.items()})
    evidence = {name: {"value": value, "location": _LOCATIONS[name]} for name, value in features.items()}
    evidence["section_la"]["matches"] = [name.decode(errors="replace") for name in unusual_sections[:_EVIDENCE_LIMIT]]
    for key, names in matching_names.items():
        evidence[key]["matches"] = [name[:120] for name in names[:_EVIDENCE_LIMIT]]
    for key in ("co_overlay", "kich_thuoc_overlay"):
        evidence[key]["offset"] = overlay_start
    return features, evidence


def extract_features(path: Path, *, expected_sha256: str | None = None) -> dict:
    """Measure a bounded file buffer after checking the supplied manifest digest."""
    result = {
        "status": "parse_error",
        "sha256": None,
        "evidence": {},
        "warnings": [],
        "error": None,
        "schema_version": SCHEMA_VERSION,
    }
    try:
        info = path.stat()
        if not stat.S_ISREG(info.st_mode):
            return {**result, "status": "unsupported", "error": "Input must be a regular file"}
        if info.st_size > MAX_FILE_BYTES:
            return {**result, "status": "unsupported", "error": "Input exceeds the 20 MiB file limit"}
        with path.open("rb") as stream:
            raw = stream.read(MAX_FILE_BYTES + 1)
    except OSError as error:
        return {**result, "error": f"Cannot read input file: {error.strerror or type(error).__name__}"}
    if len(raw) > MAX_FILE_BYTES:
        return {**result, "status": "unsupported", "error": "Input exceeds the 20 MiB file limit"}
    result["sha256"] = sha256(raw).hexdigest()
    if expected_sha256 is not None and result["sha256"] != expected_sha256.lower():
        return {
            **result, "status": "hash_mismatch", "expected_sha256": expected_sha256,
            "error": "File SHA-256 differs from the approved manifest",
        }
    if not raw.startswith(b"MZ"):
        return {**result, "status": "unsupported", "error": "Input is missing the PE DOS signature"}

    try:
        with pefile.PE(data=raw, fast_load=True) as pe:
            if pe.PE_TYPE not in (pefile.OPTIONAL_HEADER_MAGIC_PE, pefile.OPTIONAL_HEADER_MAGIC_PE_PLUS):
                return {**result, "status": "unsupported", "error": "Only PE32 and PE32+ files are supported"}
            if len(pe.sections) != pe.FILE_HEADER.NumberOfSections:
                raise pefile.PEFormatError("Incomplete PE section table")
            for section in pe.sections:
                if section.SizeOfRawData and section.PointerToRawData + section.SizeOfRawData > len(raw):
                    raise pefile.PEFormatError("Section raw data extends past the end of the file")
            _parse_measured_directories(pe)
            features, evidence = _measure(raw, pe)
            warnings = [str(warning)[:240] for warning in pe.get_warnings()[:_EVIDENCE_LIMIT]]
    except (pefile.PEFormatError, ValueError, struct.error, IndexError) as error:
        return {**result, "error": f"Cannot parse PE: {error}"[:240]}
    return {**result, "status": "ok", "features": features, "evidence": evidence, "warnings": warnings}
