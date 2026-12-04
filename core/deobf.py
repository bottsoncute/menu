"""Auto-unpack: bóc các lớp obfuscate Python thường gặp.

Xử lý được:
  • base85 / base64 / base32 / base16 → zlib / gzip / bz2 / lzma nhiều lớp
  • marshal.loads → code object → disassembly (đọc lại được logic)
  • stub exec kiểu `b85decode(...)` + `zlib.decompress` + `marshal.loads`
  • XOR 1 byte (brute 1..255, chọn kết quả giống source Python nhất)
  • .pyc (bỏ 16 byte header rồi marshal)

KHÔNG chạy code của người dùng — marshal.loads chỉ tạo code object, không exec.
"""
from __future__ import annotations

import base64
import bz2
import dis
import gzip
import importlib.util
import io
import lzma
import marshal
import re
import zlib

PYC_MAGIC = importlib.util.MAGIC_NUMBER

B64_RE = re.compile(r"""(?:b64decode|standard_b64decode)\(\s*[rb]?['"]([A-Za-z0-9+/=\s]{16,})['"]""")
B85_RE = re.compile(r"""(?:b85decode|a85decode)\(\s*[rb]?['"]([^'"]{16,})['"]""")
B32_RE = re.compile(r"""b32decode\(\s*[rb]?['"]([A-Z2-7=\s]{16,})['"]""")
HEXLIT_RE = re.compile(r"""(?:bytes\.fromhex|unhexlify)\(\s*['"]([0-9a-fA-F]{32,})['"]""")
XOR_KW = re.compile(r"""\^\s*(\d{1,3})""")
EXEC_STUB = re.compile(r"""exec\s*\(|\beval\s*\(""")


class UnpackResult:
    def __init__(self, kind: str, layers: list[str], payload: bytes | None = None,
                 code: object | None = None, text: str | None = None):
        self.kind = kind          # 'code' | 'source' | 'bytes'
        self.layers = layers
        self.payload = payload
        self.code = code
        self.text = text

    def __repr__(self) -> str:
        return f"<UnpackResult {self.kind} layers={self.layers}>"


def _try_decompress(cur: bytes) -> tuple[str, bytes] | None:
    for name, fn in (
        ("zlib", lambda d: zlib.decompress(d)),
        ("zlib-raw", lambda d: zlib.decompress(d, -15)),
        ("gzip", lambda d: gzip.decompress(d)),
        ("bz2", lambda d: bz2.decompress(d)),
        ("lzma", lambda d: lzma.decompress(d)),
    ):
        try:
            out = fn(cur)
            if out and out != cur:
                return name, out
        except Exception:
            continue
    return None


def deep_unpack(data: bytes, max_layers: int = 10) -> UnpackResult:
    """Bóc liên tiếp nén + marshal cho tới khi hết lớp."""
    layers: list[str] = []
    cur = data
    for _ in range(max_layers):
        if cur[:4] == PYC_MAGIC and len(cur) > 16:
            cur = cur[16:]
            layers.append("pyc-header")
        try:
            obj = marshal.loads(cur)
            if hasattr(obj, "co_code"):
                layers.append("marshal")
                return UnpackResult("code", layers, payload=cur, code=obj)
        except Exception:
            pass
        step = _try_decompress(cur)
        if not step:
            break
        layers.append(step[0])
        cur = step[1]
    try:
        text = cur.decode("utf-8")
        return UnpackResult("source", layers, payload=cur, text=text)
    except UnicodeDecodeError:
        return UnpackResult("bytes", layers, payload=cur)


def _xor_brute(data: bytes) -> bytes | None:
    """Thử XOR 1 byte, chọn kết quả trông giống source Python nhất."""
    best, best_score = None, 0
    for k in range(1, 256):
        cand = bytes(b ^ k for b in data)
        try:
            s = cand.decode("utf-8")
        except UnicodeDecodeError:
            continue
        score = sum(
            s.count(w) * 5 for w in ("def ", "import ", "return ", "self", "print(", "class ")
        )
        score += sum(1 for c in s if c.isprintable() or c in "\n\t")
        if score > best_score:
            best, best_score = cand, score
    return best if best_score > 20 else None


def extract_blobs(src: str) -> list[tuple[str, bytes]]:
    """Tìm mọi blob nhúng trong source (stub exec, base64, b85, hex, bytes literal)."""
    out: list[tuple[str, bytes]] = []

    for m in B85_RE.finditer(src):
        try:
            out.append(("b85", base64.b85decode("".join(m.group(1).split()))))
        except Exception:
            pass
    for m in B64_RE.finditer(src):
        try:
            out.append(("b64", base64.b64decode("".join(m.group(1).split()), validate=False)))
        except Exception:
            pass
    for m in B32_RE.finditer(src):
        try:
            out.append(("b32", base64.b32decode("".join(m.group(1).split()))))
        except Exception:
            pass
    for m in HEXLIT_RE.finditer(src):
        try:
            out.append(("hex", bytes.fromhex(m.group(1))))
        except Exception:
            pass
    # chuỗi literal rất dài (thường là blob của pyarmor/marshal)
    for m in re.finditer(r"""^[A-Za-z_][A-Za-z0-9_]*\s*=\s*['"]([A-Za-z0-9+/=\\|~`^!@#$%^&*()\-_+=\[\]{};:,.<>?/]{200,})['"]""",
                         src, re.MULTILINE):
        for dec, name in ((base64.b64decode, "b64"), (base64.b85decode, "b85"), (base64.b32decode, "b32")):
            try:
                out.append((name + "-literal", dec(m.group(1))))
                break
            except Exception:
                continue
    return out


def disassemble(code) -> str:
    buf = io.StringIO()
    dis.dis(code, file=buf, depth=10)
    return buf.getvalue()


def collect_consts(code) -> list[str]:
    found: list[str] = []

    def walk(c):
        for k in c.co_consts:
            if hasattr(k, "co_code"):
                walk(k)
            elif isinstance(k, (str, bytes)) and 2 < len(k) < 300:
                found.append(k if isinstance(k, str) else k.decode("utf-8", "replace"))
        for k in c.co_names:
            if isinstance(k, str):
                found.append(k)

    walk(code)
    return sorted(set(found))


LIT_RE = re.compile(r"""(?<![A-Za-z0-9_])['"]([A-Za-z0-9+/=~`^!@#$%^&*()\-_+\[\]{};:,.<>?/\\| ]{12,})['"]""")


def _printable(s: str) -> bool:
    return bool(s) and all(c.isprintable() or c in "\n\t" for c in s)


def _score(s: str) -> float:
    """Điểm 'giống text thật': chữ/số/space chiếm đa số, ký tự lạ bị phạt."""
    if not s:
        return -1e9
    n = len(s)
    good = sum(1 for c in s if c.isalnum() or c == " ")
    punct = sum(1 for c in s if c in "!?'\"`|\\{}[]<>#&*;$^~=")
    odd = sum(1 for c in s if not (c.isprintable() or c in "\n\t"))
    score = good / n * 100 - punct / n * 30 - odd * 60
    return score + (12 if " " in s and n > 6 else 0)


def _descramble(raw: bytes) -> str | None:
    """raw → str, chọn ứng viên tốt nhất trong: utf-8, XOR 1 byte, XOR tăng dần (key + i)."""
    best, best_score = None, -1e9
    cands = [raw]
    cands += [bytes(b ^ k for b in raw) for k in range(1, 256)]
    cands += [bytes(b ^ ((k + i) & 0xFF) for i, b in enumerate(raw)) for k in range(1, 256)]
    for c in cands:
        try:
            s = c.decode("utf-8")
        except UnicodeDecodeError:
            continue
        if not _printable(s):
            continue
        sc = _score(s)
        if sc > best_score:
            best, best_score = s, sc
    return best if best_score >= 75 else None


DECODER_DEF = re.compile(
    r"def\s+(\w+)\s*\(\s*\w+\s*\)\s*:[\s\S]{0,500}?\^\s*(\d{1,3})\s*\+\s*i", re.MULTILINE
)


def recover_strings_exact(src: str) -> list[str]:
    """Bóc chính xác khi file có hàm giải mã `c ^ K + i` — đọc luôn KEY từ source."""
    out: list[str] = []
    for m in DECODER_DEF.finditer(src):
        fn, key = m.group(1), int(m.group(2))
        for c in re.finditer(rf"""{re.escape(fn)}\(\s*['"]([^'"]+)['"]\s*\)""", src):
            lit = c.group(1)
            for dec in (base64.b85decode, base64.b64decode, base64.b32decode):
                try:
                    raw = dec(lit)
                except Exception:
                    continue
                try:
                    s = bytes(b ^ ((key + i) & 0xFF) for i, b in enumerate(raw)).decode("utf-8")
                except UnicodeDecodeError:
                    continue
                if _printable(s) and s not in out:
                    out.append(s)
                break
    return out


def recover_strings(src: str, limit: int = 300) -> list[str]:
    """Bóc string đã mã hoá kiểu `_0xfn('...b85...')` — thử b85/b64/b32 từng literal."""
    exact = recover_strings_exact(src)
    if exact:
        return exact
    out: list[str] = []
    seen: set[str] = set()
    for m in LIT_RE.finditer(src):
        lit = m.group(1)
        for dec in (base64.b85decode, base64.b64decode, base64.b32decode):
            try:
                raw = dec(lit)
            except Exception:
                continue
            s = _descramble(raw)
            if not s:
                continue
            if s in seen or s == lit:
                continue
            seen.add(s)
            out.append(s)
            break
        if len(out) >= limit:
            break
    return out


def analyze(text: str) -> dict:
    """Phân tích 1 file nguồn: có stub obf không, blob gì, có bóc được không."""
    report = {
        "is_stub": bool(EXEC_STUB.search(text)) and bool(re.search(r"(marshal|b85decode|b64decode|zlib)", text)),
        "blobs": 0,
        "results": [],
        "strings": [],
        "xor_key": None,
    }
    blobs = extract_blobs(text)
    report["blobs"] = len(blobs)

    for kind, data in blobs[:12]:
        r = deep_unpack(data, max_layers=10)
        if r.kind in ("code", "source"):
            report["results"].append(
                {
                    "from": kind,
                    "kind": r.kind,
                    "layers": r.layers,
                    "code": r.code if r.kind == "code" else None,
                    "text": r.text if r.kind == "source" else None,
                }
            )

    if not report["results"]:
        report["strings"] = recover_strings(text)
        if not report["strings"]:
            xs = _xor_brute(text.encode("utf-8", "surrogateescape"))
            if xs:
                report["xor_key"] = xs

    return report


def dump_payload(data: bytes) -> str:
    """Bóc bytes thô (từ file .pyc/.bin) → source nếu ra, ngược lại disassembly."""
    r = deep_unpack(data)
    if r.kind == "source" and r.text:
        return r.text
    if r.kind == "code" and r.code is not None:
        head = f"# layers: {' -> '.join(r.layers)}\n# consts: {', '.join(collect_consts(r.code)[:40])}\n\n"
        return head + disassemble(r.code)
    return f"# không bóc được thêm, layers={r.layers}, size={len(data)}"
