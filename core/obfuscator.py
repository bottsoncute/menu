"""Python obfuscator 3 cấp.

level 1: đổi tên biến/hàm cục bộ + mã hoá string literal
level 2: level 1 + chèn opaque statement + tách thành nhiều lớp
level 3: marshal bytecode → zlib → base64 → exec stub nhiều lớp (không còn AST đọc được)

Chỉ biến đổi cây AST, KHÔNG chạy code người dùng.
"""
from __future__ import annotations

import ast
import base64
import io
import marshal
import random
import string
import sys
import zlib

KEEP = {"self", "cls", "super", "__init__", "__name__", "__main__", "__doc__"}

BUILTINS = set(dir(__builtins__)) if not isinstance(__builtins__, dict) else set(__builtins__)


def _rand_name(rng: random.Random, used: set[str]) -> str:
    while True:
        n = "_0x" + "".join(rng.choice("0123456789abcdef") for _ in range(6))
        if n not in used and n not in KEEP and n not in BUILTINS:
            used.add(n)
            return n


def _module_level_names(tree: ast.Module) -> set[str]:
    """Tên khai báo ở cấp module — không bao giờ đổi để khỏi vỡ import từ file khác."""
    out: set[str] = set()

    def walk(node, depth=0):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                if depth == 0:
                    out.add(child.name)
                walk(child, depth + 1)
            elif isinstance(child, ast.Assign) and depth == 0:
                for t in child.targets:
                    for n in ast.walk(t):
                        if isinstance(n, ast.Name):
                            out.add(n.id)
            elif isinstance(child, (ast.Import, ast.ImportFrom)) and depth == 0:
                for a in child.names:
                    out.add((a.asname or a.name).split(".")[0])
            else:
                walk(child, depth)

    walk(tree)
    return out


class _Rename(ast.NodeTransformer):
    """Đổi tên biến cục bộ trong từng scope hàm, có xử lý closure."""

    def __init__(self, rng: random.Random, protected: set[str]):
        self.rng = rng
        self.used: set[str] = set(protected)
        self.protected = protected
        self.stack: list[dict[str, str]] = []

    # --- tiện ích ---
    def _lookup(self, name: str) -> str | None:
        for scope in reversed(self.stack):
            if name in scope:
                return scope[name]
        return None

    def _collect(self, node) -> dict[str, str]:
        defined: set[str] = set()
        globals_decl: set[str] = set()
        args = getattr(node, "args", None)
        if args:
            for a in list(args.posonlyargs) + list(args.args) + list(args.kwonlyargs):
                defined.add(a.arg)
            if args.vararg:
                defined.add(args.vararg.arg)
            if args.kwarg:
                defined.add(args.kwarg.arg)

        # không đi vào hàm/class con
        def walk(n, root=True):
            for c in ast.iter_child_nodes(n):
                if isinstance(c, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and not root:
                    continue
                if isinstance(c, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    continue
                if isinstance(c, (ast.Assign,)):
                    for t in c.targets:
                        for x in ast.walk(t):
                            if isinstance(x, ast.Name) and isinstance(x.ctx, ast.Store):
                                defined.add(x.id)
                elif isinstance(c, (ast.AugAssign, ast.AnnAssign, ast.For, ast.AsyncFor)):
                    tgt = getattr(c, "target", None)
                    if tgt is not None:
                        for x in ast.walk(tgt):
                            if isinstance(x, ast.Name):
                                defined.add(x.id)
                elif isinstance(c, ast.withitem):
                    if c.optional_vars is not None:
                        for x in ast.walk(c.optional_vars):
                            if isinstance(x, ast.Name):
                                defined.add(x.id)
                elif isinstance(c, ast.comprehension):
                    for x in ast.walk(c.target):
                        if isinstance(x, ast.Name):
                            defined.add(x.id)
                elif isinstance(c, ast.ExceptHandler) and c.name:
                    defined.add(c.name)
                elif isinstance(c, ast.Global):
                    globals_decl.update(c.names)
                elif isinstance(c, ast.Nonlocal):
                    globals_decl.update(c.names)
                walk(c, root=False)

        walk(node)
        defined -= globals_decl
        defined -= KEEP
        defined -= self.protected
        defined = {d for d in defined if d.isidentifier()}
        return {d: _rand_name(self.rng, self.used) for d in sorted(defined)}

    def _visit_def(self, node):
        m = self._collect(node)
        self.stack.append(m)
        try:
            if hasattr(node, "args"):
                node.args = self.visit(node.args)
            body = []
            for st in node.body:
                v = self.visit(st)
                body.append(v) if v is not None else None
            node.body = body
            if getattr(node, "decorator_list", None):
                node.decorator_list = [self.visit(d) for d in node.decorator_list]
            if getattr(node, "returns", None):
                node.returns = self.visit(node.returns)
        finally:
            self.stack.pop()
        return node

    def visit_FunctionDef(self, node):
        return self._visit_def(node)

    def visit_AsyncFunctionDef(self, node):
        return self._visit_def(node)

    def visit_ClassDef(self, node):
        m = self._collect(node)
        self.stack.append(m)
        try:
            node.bases = [self.visit(b) for b in node.bases]
            node.body = [self.visit(s) for s in node.body]
            node.decorator_list = [self.visit(d) for d in node.decorator_list]
        finally:
            self.stack.pop()
        return node

    def visit_Name(self, node):
        if isinstance(node.ctx, (ast.Load, ast.Store, ast.Del)):
            new = self._lookup(node.id)
            if new:
                node.id = new
        return node

    def visit_arg(self, node):
        new = self._lookup(node.arg)
        if new:
            node.arg = new
        return node

    def visit_Global(self, node):
        return node

    def visit_Nonlocal(self, node):
        return node


class _Strings(ast.NodeTransformer):
    """Mã hoá mọi string literal thành lời gọi hàm giải mã."""

    def __init__(self, rng: random.Random, decoder: str, key: int):
        self.rng = rng
        self.decoder = decoder
        self.key = key
        self._doc_positions: set[int] = set()

    def _encode(self, s: str) -> str:
        raw = s.encode("utf-8")
        enc = bytes(b ^ ((self.key + i) & 0xFF) for i, b in enumerate(raw))
        return base64.b85encode(enc).decode("ascii")

    def _is_docstring(self, node) -> bool:
        body = getattr(node, "body", None)
        if not body:
            return False
        first = body[0]
        return isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant) and isinstance(first.value.value, str)

    def generic_visit(self, node):
        # bỏ qua docstring của module/hàm/class
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            body = node.body
            head = []
            if body and isinstance(body[0], ast.Expr) and isinstance(getattr(body[0], "value", None), ast.Constant) \
                    and isinstance(body[0].value.value, str):
                head, body = [body[0]], body[1:]
            rest = [self.visit(st) for st in body]
            node.body = head + rest
            for f in ("decorator_list", "bases"):
                if hasattr(node, f):
                    setattr(node, f, [self.visit(x) for x in getattr(node, f)])
            return node
        return super().generic_visit(node)

    def visit_JoinedStr(self, node):
        # f-string: bỏ qua, unparse không nhận Call bên trong JoinedStr
        return node

    def visit_Constant(self, node):
        if isinstance(node.value, str) and node.value:
            return ast.Call(
                func=ast.Name(id=self.decoder, ctx=ast.Load()),
                args=[ast.Constant(value=self._encode(node.value))],
                keywords=[],
            )
        return node


DECODER_TMPL = '''
def {name}(d):
    import base64 as __b
    r = __b.b85decode(d)
    return bytes(c ^ (({key} + i) & 255) for i, c in enumerate(r)).decode("utf-8")
'''


def _decoder_src(name: str, key: int) -> str:
    return DECODER_TMPL.format(name=name, key=key)


def obfuscate_level1(src: str, seed: int | None = None) -> str:
    rng = random.Random(seed)
    tree = ast.parse(src)
    protected = _module_level_names(tree)
    tree = _Rename(rng, protected).visit(tree)
    dec = _rand_name(rng, protected | {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)})
    key = rng.randrange(1, 255)
    tree = _Strings(rng, dec, key).visit(tree)
    ast.fix_missing_locations(tree)
    body = ast.parse(_decoder_src(dec, key)).body + tree.body
    mod = ast.Module(body=body, type_ignores=[])
    ast.fix_missing_locations(mod)
    return ast.unparse(mod)


def _compile(src: str, name: str = "<obf>") -> bytes:
    return compile(src, name, "exec", dont_inherit=True, optimize=0)


def obfuscate_level3(src: str, seed: int | None = None, layers: int = 2) -> str:
    """marshal bytecode → zlib → base85, bọc nhiều lớp exec."""
    rng = random.Random(seed)
    code = _compile(src)
    payload = marshal.dumps(code)
    data = zlib.compress(payload, 9)
    for _ in range(max(1, layers) - 1):
        data = zlib.compress(data, 9)
    blob = base64.b85encode(data).decode("ascii")

    names = [_rand_name(rng, set()) for _ in range(4)]
    out = [
        "import base64 as %s, zlib as %s, marshal as %s" % (names[0], names[1], names[2]),
        "%s = %s.b85decode(%r)" % (names[3], names[0], blob),
        "for _0xi in range(%d):" % max(1, layers),
        "    %s = %s.decompress(%s)" % (names[3], names[1], names[3]),
        "%s = %s.loads(%s)" % (names[3], names[2], names[3]),
        "exec(%s, globals())" % names[3],
    ]
    return "\n".join(out) + "\n"


def obfuscate_level2(src: str, seed: int | None = None) -> str:
    """level 1 rồi bọc thêm 1 lớp marshal (vẫn chạy được, khó đọc hơn)."""
    inner = obfuscate_level1(src, seed)
    return obfuscate_level3(inner, seed, layers=2)


def obfuscate(src: str, level: int = 1, seed: int | None = None) -> str:
    if level <= 1:
        return obfuscate_level1(src, seed)
    if level == 2:
        return obfuscate_level2(src, seed)
    return obfuscate_level3(src, seed, layers=3)


def obfuscate_file(src_path: str, out_path: str, level: int = 1, seed: int | None = None) -> dict:
    with open(src_path, encoding="utf-8") as f:
        src = f.read()
    out = obfuscate(src, level, seed)
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(out)
    return {
        "in_bytes": len(src.encode()),
        "out_bytes": len(out.encode()),
        "level": level,
        "ratio": round(len(out.encode()) / max(1, len(src.encode())), 2),
    }
