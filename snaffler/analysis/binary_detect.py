"""Detect native compiled binaries and other non-text content, fast.

Skip decisions should be made with is_binary_content() — it's
format-agnostic and needs no signature list. BINARY_SIGNATURES /
read_magic() are kept only to label an already-flagged binary with a
human-readable type name for logging/output.
"""

from __future__ import annotations

# Bytes to sample when deciding if content is binary. Big enough to avoid
# false positives on short text, small enough that sniffing never
# meaningfully adds to read time.
SNIFF_SIZE = 512

# Below this ratio of printable bytes in the sample, treat as binary.
PRINTABLE_RATIO_THRESHOLD = 0.70

# Control chars that count as "printable" for text purposes.
_ALLOWED_CONTROL = frozenset({0x09, 0x0A, 0x0D})  # tab, LF, CR


def is_binary_content(data: bytes) -> bool:
    """Fast heuristic: is this sampled chunk binary rather than text?

    Pass a pre-sniffed chunk (e.g. the first SNIFF_SIZE bytes you already
    read for the file), not a whole file. Two tests, cheapest and
    highest-yield first:

    1. NUL byte anywhere in the sample -> binary. A single native
       bytes.__contains__ scan (memchr under the hood); catches the large
       majority of binary formats regardless of type, with no signature
       list to maintain.
    2. Fallback: if fewer than PRINTABLE_RATIO_THRESHOLD of the sampled
       bytes are printable ASCII or common whitespace, treat as binary.
       Catches formats that don't happen to put a NUL in the first bytes.
    """
    sample = data[:SNIFF_SIZE]
    if not sample:
        return False  # empty file: nothing to reject on content

    if b"\x00" in sample:
        return True

    printable = sum(
        1 for b in sample
        if b in _ALLOWED_CONTROL or 0x20 <= b < 0x7F
    )
    return (printable / len(sample)) < PRINTABLE_RATIO_THRESHOLD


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
    """Best-effort format name, for logging only.

    Call this after is_binary_content(data) is already True — it's not
    part of the skip decision, just a label for it.
    """
    if len(data) < 2:
        return None
    for magic, name in BINARY_SIGNATURES:
        if data[: len(magic)] == magic:
            return name
    return None
