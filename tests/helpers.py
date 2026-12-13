import struct


def make_pe(*, pe32_plus: bool = False) -> bytes:
    """Build parser-only PE bytes with no entry point or executable sections."""
    image = bytearray(0x800)
    image[:2] = b"MZ"
    struct.pack_into("<I", image, 0x3C, 0x80)
    image[0x80:0x84] = b"PE\0\0"
    machine, optional_size = (0x8664, 240) if pe32_plus else (0x14C, 224)
    struct.pack_into("<HHIIIHH", image, 0x84, machine, 3, 0, 0, 0, optional_size, 0)

    optional = 0x98
    struct.pack_into("<H", image, optional, 0x20B if pe32_plus else 0x10B)
    if pe32_plus:
        struct.pack_into("<Q", image, optional + 24, 0x140000000)
    else:
        struct.pack_into("<I", image, optional + 28, 0x400000)
    struct.pack_into("<II", image, optional + 32, 0x1000, 0x200)
    struct.pack_into("<II", image, optional + 56, 0x4000, 0x200)
    struct.pack_into("<H", image, optional + 68, 3)
    directories = optional + (112 if pe32_plus else 96)
    struct.pack_into("<I", image, directories - 4, 16)
    struct.pack_into("<II", image, directories + 8, 0x2000, 40)

    sections = optional + optional_size
    struct.pack_into("<8sIIII12xI", image, sections, b".text", 0x200, 0x1000, 0x200, 0x200, 0x40000040)
    struct.pack_into("<8sIIII12xI", image, sections + 40, b".odd", 0x400, 0x2000, 0x400, 0x400, 0x40000040)
    struct.pack_into("<8sIIII12xI", image, sections + 80, b".bss", 0x200, 0x3000, 0, 0, 0x40000080)
    image[0x200:0x400] = bytes(range(256)) * 2

    struct.pack_into("<IIIII", image, 0x400, 0x2060, 0, 0, 0x2040, 0x2100)
    image[0x440:0x44C] = b"fixture.dll\0"
    names = [
        b"CreateFileW",
        b"PrefixRegOpenKeyExW",
        b"WinHttpSendRequest",
        b"CreateProcessW",
        b"GetProcAddress",
        b"BCryptGenRandom",
        b"SleepEx",
        b"DeleteFileW",
        *[f"NotSleep{i}".encode("ascii") for i in range(10)],
    ]
    thunk_format = "<Q" if pe32_plus else "<I"
    thunk_size = struct.calcsize(thunk_format)
    name_offset = 0x5B0
    thunks = []
    for name in names:
        thunks.append(0x2000 + name_offset - 0x400)
        image[name_offset + 2:name_offset + 2 + len(name)] = name
        name_offset += len(name) + 3
    thunks.append((1 << (8 * thunk_size - 1)) | 7)
    for index, thunk in enumerate(thunks):
        struct.pack_into(thunk_format, image, 0x460 + index * thunk_size, thunk)
        struct.pack_into(thunk_format, image, 0x500 + index * thunk_size, thunk)

    image.extend(
        b"\0http://demo.test.com\0HTTPS://UPPER.COM\0HKEY_TEST\0"
        b"prefixCurrentVersion\0Software\\Fixture\0Tiny!\0www.fixture.net"
    )
    return bytes(image)
