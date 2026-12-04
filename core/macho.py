"""Mach-O reader/patcher: đọc header, tìm LC_ENCRYPTION_INFO(_64), zero cryptid,
liệt kê dylib được link, và quét string đáng ngờ trong binary.

Không cần otool/lipo — chạy thuần Python trên Linux/Windows/macOS.
"""
from __future__ import annotations

import os
import struct
from dataclasses import dataclass, field
from typing import Iterator

MH_MAGIC = 0xFEEDFACE
MH_MAGIC_64 = 0xFEEDFACF
FAT_MAGIC = 0xCAFEBABE
FAT_CIGAM = 0xBEBAFECA
FAT_MAGIC_64 = 0xCAFEBABF
FAT_CIGAM_64 = 0xBFBAFECA

LC_ENCRYPTION_INFO = 0x21
LC_ENCRYPTION_INFO_64 = 0x2C
LC_LOAD_DYLIB = 0xC
LC_LOAD_WEAK_DYLIB = 0x80000018
LC_REEXPORT_DYLIB = 0x8000001F
LC_LOAD_UPWARD_DYLIB = 0x80000023
LC_ID_DYLIB = 0xD
LC_RPATH = 0x8000001C
LC_SEGMENT = 0x1
LC_SEGMENT_64 = 0x19
LC_CODE_SIGNATURE = 0x1D

DYLIB_CMDS = {
    LC_LOAD_DYLIB: "load",
    LC_LOAD_WEAK_DYLIB: "weak",
    LC_REEXPORT_DYLIB: "reexport",
    LC_LOAD_UPWARD_DYLIB: "upward",
    LC_ID_DYLIB: "id",
}

ARCH_NAMES = {
    7: "i386",
    12: "armv7",
    16777222: "arm64e",
    16777223: "x86_64",
    16777228: "arm64",
}


@dataclass
class Slice:
    arch: str
    offset: int
    size: int
    is64: bool
    cryptid: int | None = None
    cryptid_field_offset: int | None = None  # offset tuyệt đối trong file
    cryptoff: int = 0
    cryptsize: int = 0
    dylibs: list[str] = field(default_factory=list)
    rpaths: list[str] = field(default_factory=list)


def _magic_at(data: bytes, off: int) -> int | None:
    if len(data) < off + 4:
        return None
    return struct.unpack_from("<I", data, off)[0]


def _arch_name(cputype: int) -> str:
    return ARCH_NAMES.get(cputype & 0xFFFFFFFF, str(cputype))


def slices_of(path: str) -> list[Slice]:
    """Trả về danh sách slice (fat hoặc thin) kèm thông tin encryption."""
    with open(path, "rb") as f:
        data = f.read()

    out: list[Slice] = []
    big = struct.unpack_from(">I", data, 0)[0]

    if big in (FAT_MAGIC, FAT_MAGIC_64):
        nfat = struct.unpack_from(">I", data, 4)[0]
        base = 8
        for i in range(nfat):
            if big == FAT_MAGIC:
                cputype, _sub, off, size, _align = struct.unpack_from(
                    ">iiIII", data, base + i * 20
                )
            else:
                cputype, _sub, off, size, _align, _res = struct.unpack_from(
                    ">iiQQII", data, base + i * 32
                )
            out.append(_parse_slice(data, off, size, cputype))
    else:
        out.append(_parse_slice(data, 0, len(data), -1))

    return [s for s in out if s is not None]


def _parse_slice(data: bytes, off: int, size: int, cputype: int) -> Slice | None:
    magic = _magic_at(data, off)
    if magic is None:
        return None
    if magic in (MH_MAGIC, MH_MAGIC_64):
        endian = "<"
    elif struct.unpack_from(">I", data, off)[0] in (MH_MAGIC, MH_MAGIC_64):
        endian = ">"
        magic = struct.unpack_from(">I", data, off)[0]
    else:
        return None

    is64 = magic == MH_MAGIC_64
    if cputype == -1:
        cputype = struct.unpack_from(endian + "i", data, off + 4)[0]

    header_size = 32 if is64 else 28
    ncmds = struct.unpack_from(endian + "I", data, off + 16)[0]
    sl = Slice(arch=_arch_name(cputype), offset=off, size=size, is64=is64)

    p = off + header_size
    for _ in range(ncmds):
        if p + 8 > off + size:
            break
        cmd, cmdsize = struct.unpack_from(endian + "II", data, p)
        if cmdsize < 8:
            break
        if cmd in (LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64):
            cryptoff, cryptsize, cryptid = struct.unpack_from(endian + "III", data, p + 8)
            sl.cryptoff = cryptoff
            sl.cryptsize = cryptsize
            sl.cryptid = cryptid
            sl.cryptid_field_offset = p + 16
        elif cmd in DYLIB_CMDS:
            name_off = struct.unpack_from(endian + "I", data, p + 8)[0]
            raw = data[p + name_off : p + cmdsize].split(b"\0")[0]
            if raw:
                sl.dylibs.append(raw.decode("utf-8", "replace"))
        elif cmd == LC_RPATH:
            name_off = struct.unpack_from(endian + "I", data, p + 8)[0]
            raw = data[p + name_off : p + cmdsize].split(b"\0")[0]
            if raw:
                sl.rpaths.append(raw.decode("utf-8", "replace"))
        p += cmdsize
    return sl


def scan_encryption(path: str) -> list[dict]:
    """Danh sách {arch, cryptid, cryptsize} — cryptid != 0 nghĩa là còn mã hoá FairPlay."""
    res = []
    for s in slices_of(path):
        res.append(
            {
                "arch": s.arch,
                "cryptid": s.cryptid,
                "cryptsize": s.cryptsize,
            }
        )
    return res


def patch_cryptid(path: str) -> int:
    """Zero toàn bộ field cryptid (dùng cho binary đã được dump/decrypt sẵn).

    CẢNH BÁO: nếu binary thật sự còn mã hoá (cryptsize > 0 và nội dung là rác),
    zero cryptid chỉ làm app crash chứ không giải mã được. Hàm này chỉ dọn cờ.
    Trả về số slice đã sửa.
    """
    sls = slices_of(path)
    if not sls:
        return 0
    patched = 0
    with open(path, "r+b") as f:
        for s in sls:
            if s.cryptid_field_offset is None or s.cryptid == 0:
                continue
            f.seek(s.cryptid_field_offset)
            f.write(b"\x00\x00\x00\x00")
            patched += 1
    return patched


def is_macho(path: str) -> bool:
    try:
        with open(path, "rb") as f:
            head = f.read(4)
        return len(head) == 4 and struct.unpack(">I", head)[0] in (
            MH_MAGIC,
            MH_MAGIC_64,
            FAT_MAGIC,
            FAT_MAGIC_64,
            FAT_CIGAM,
            FAT_CIGAM_64,
        ) or struct.unpack("<I", head)[0] in (MH_MAGIC, MH_MAGIC_64, FAT_MAGIC, FAT_MAGIC_64)
    except OSError:
        return False


SUSPICIOUS = [
    b"/Applications/Cydia.app",
    b"/Library/MobileSubstrate",
    b"/bin/bash",
    b"/usr/sbin/sshd",
    b"/etc/apt",
    b"/private/var/lib/apt",
    b"Cydia",
    b"Substrate",
    b"frida",
    b"FridaGadget",
    b"cycript",
    b"libhooker",
    b"jailbreak",
    b"isJailbroken",
    b"ptrace",
    b"__RESTRICT",
    b"get-task-allow",
    b"DYLD_INSERT_LIBRARIES",
    b"sysctl",
]

ANTICHEAT_HINTS = [
    b"anogs",
    b"TenProtect",
    b"ACE",
    b"tp2",
    b"xigncode",
    b"DataDome",
    b"integrity",
    b"signature_check",
    b"tamper",
]


def scan_strings(path: str, limit_hits: int = 60) -> dict:
    """Quét nhanh các string gợi ý jailbreak-detection / anti-cheat / URL."""
    hits = {"jailbreak": [], "anticheat": [], "urls": []}
    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError:
        return hits

    low = data.lower()
    for needle in SUSPICIOUS:
        if needle.lower() in low and len(hits["jailbreak"]) < limit_hits:
            hits["jailbreak"].append(needle.decode("utf-8", "replace"))
    for needle in ANTICHEAT_HINTS:
        if needle.lower() in low and len(hits["anticheat"]) < limit_hits:
            hits["anticheat"].append(needle.decode("utf-8", "replace"))

    # URL ngắn gọn (chỉ lấy http/https ascii)
    i = 0
    seen = set()
    while len(hits["urls"]) < 15:
        i = low.find(b"https://", i)
        if i < 0:
            break
        j = i
        while j < len(data) and 32 <= data[j] < 127 and j - i < 120:
            j += 1
        u = data[i:j].decode("ascii", "replace")
        if u not in seen and len(u) > 12:
            seen.add(u)
            hits["urls"].append(u)
        i = j if j > i else i + 8
    return hits
