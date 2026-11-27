"""Detect native compiled binaries by magic bytes."""

BINARY_SIGNATURES = (
    # Native executable formats
    (b"\x7fELF", "ELF"),
    (b"\xfe\xed\xfa\xce", "Mach-O 32-bit"),
    (b"\xfe\xed\xfa\xcf", "Mach-O 64-bit"),
    (b"\xce\xfa\xed\xfe", "Mach-O 32-bit (reversed)"),
    (b"\xcf\xfa\xed\xfe", "Mach-O 64-bit (reversed)"),
    (b"\xca\xfe\xba\xbe", "Mach-O Universal / Java Class"),
    (b"MZ", "PE/DOS executable"),
    (b"NE", "Windows NE executable"),
    (b"LE", "Windows LE executable"),
    (b"LX", "Windows LX executable"),

    # Common archives / installers
    (b"PK\x03\x04", "ZIP/Office OOXML"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "OLE2/Legacy Office"),
    (b"Rar!\x1a\x07", "RAR"),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip"),
    (b"MSCF", "CAB archive"),
    (b"\x1f\x8b", "GZIP"),
    (b"BZh", "BZIP2"),
    (b"\xfd7zXZ\x00", "XZ"),
    (b"\x28\xb5\x2f\xfd", "Zstandard"),
    (b"\x04\x22\x4d\x18", "LZ4"),
    (b"\x78\x61\x72\x21", "XAR"),
    (b"hsqs", "SquashFS"),

    # Databases / system artifacts
    (b"SQLite format 3\x00", "SQLite"),
    (b"regf", "Windows Registry Hive"),
    (b"ElfFile\x00", "Windows EVTX"),
    (b"\xd4\xc3\xb2\xa1", "PCAP"),
    (b"\xa1\xb2\xc3\xd4", "PCAP"),
    (b"\x0a\x0d\x0d\x0a", "PCAPNG"),
    (b"\x03\xd9\xa2\x9a", "KeePass KDBX"),

    # Virtual disks / filesystem images
    (b"QFI\xfb", "QCOW2"),
    (b"KDMV", "VMDK"),
    (b"\x89HDF\r\n\x1a\n", "HDF5"),
)

def read_magic(data: bytes) -> str | None:
    if len(data) < 2:
        return None
    for magic, name in BINARY_SIGNATURES:
        if data[: len(magic)] == magic:
            return name
    return None
