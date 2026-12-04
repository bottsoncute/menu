"""Bộ xử lý IPA: giải nén, phân tích, bóc chữ ký, rebrand, đóng gói lại.

Chỉ dùng thư viện chuẩn của Python (zipfile, plistlib) + core.macho.
"""
from __future__ import annotations

import os
import plistlib
import shutil
import stat
import subprocess
import zipfile
from dataclasses import dataclass, field

from . import macho

SIG_FILES = {"_CodeSignature", "CodeResources", "SignedByEsign", "embedded.mobileprovision"}
SKIP_DIRS = {"__MACOSX"}


@dataclass
class BinaryInfo:
    path: str  # tương đối trong app bundle
    kind: str  # main | framework | appex | dylib
    slices: list[dict] = field(default_factory=list)


@dataclass
class BundleInfo:
    app_path: str
    bundle_id: str
    display_name: str
    executable: str
    version: str
    min_os: str
    binaries: list[BinaryInfo] = field(default_factory=list)
    extensions: list[str] = field(default_factory=list)
    size: int = 0

    @property
    def encrypted(self) -> list[BinaryInfo]:
        out = []
        for b in self.binaries:
            if any(s.get("cryptid") for s in b.slices):
                out.append(b)
        return out


class IpaTool:
    def __init__(self, ipa_path: str, workdir: str | None = None):
        self.ipa_path = os.path.abspath(ipa_path)
        self.workdir = os.path.abspath(workdir or (self.ipa_path + ".d"))
        self.payload = os.path.join(self.workdir, "Payload")

    # ---------- extract / pack ----------
    def extract(self) -> str:
        if os.path.isdir(self.workdir):
            shutil.rmtree(self.workdir)
        os.makedirs(self.workdir, exist_ok=True)
        with zipfile.ZipFile(self.ipa_path) as z:
            for info in z.infolist():
                top = info.filename.split("/")[0]
                if top in SKIP_DIRS:
                    continue
                z.extract(info, self.workdir)
                # giữ lại quyền thực thi
                mode = (info.external_attr >> 16) & 0o777
                if mode:
                    try:
                        os.chmod(os.path.join(self.workdir, info.filename), mode)
                    except OSError:
                        pass
        apps = [d for d in os.listdir(self.payload) if d.endswith(".app")] if os.path.isdir(self.payload) else []
        if not apps:
            raise ValueError("IPA không có Payload/*.app")
        return os.path.join(self.payload, apps[0])

    @property
    def app_path(self) -> str:
        apps = [d for d in os.listdir(self.payload) if d.endswith(".app")]
        return os.path.join(self.payload, apps[0])

    def pack(self, out_path: str) -> str:
        out_path = os.path.abspath(out_path)
        os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)
        if os.path.exists(out_path):
            os.remove(out_path)
        with zipfile.ZipFile(out_path, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as z:
            for dirpath, dirnames, filenames in os.walk(self.workdir):
                dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
                for fn in filenames:
                    full = os.path.join(dirpath, fn)
                    rel = os.path.relpath(full, self.workdir)
                    st = os.lstat(full)
                    zi = zipfile.ZipInfo(rel, date_time=(2024, 1, 1, 0, 0, 0))
                    zi.compress_type = zipfile.ZIP_DEFLATED
                    zi.external_attr = (stat.S_IMODE(st.st_mode) | stat.S_IFREG) << 16
                    with open(full, "rb") as src, z.open(zi, "w") as dst:
                        shutil.copyfileobj(src, dst, 1024 * 1024)
        return out_path

    # ---------- analyze ----------
    def info(self) -> BundleInfo:
        app = self.app_path
        plist_path = os.path.join(app, "Info.plist")
        with open(plist_path, "rb") as f:
            p = plistlib.load(f)
        exe = p.get("CFBundleExecutable", "")
        bi = BundleInfo(
            app_path=app,
            bundle_id=p.get("CFBundleIdentifier", ""),
            display_name=p.get("CFBundleDisplayName") or p.get("CFBundleName", ""),
            executable=exe,
            version=p.get("CFBundleShortVersionString", ""),
            min_os=p.get("MinimumOSVersion", ""),
        )

        main_exe = os.path.join(app, exe)
        if os.path.isfile(main_exe):
            bi.binaries.append(
                BinaryInfo(os.path.relpath(main_exe, app), "main", macho.scan_encryption(main_exe))
            )

        for root, dirs, files in os.walk(app):
            rel_root = os.path.relpath(root, app)
            if rel_root.startswith("Data") or rel_root.startswith("_CodeSignature"):
                continue
            for fn in files:
                full = os.path.join(root, fn)
                if fn.endswith((".dylib", ".so")):
                    bi.binaries.append(
                        BinaryInfo(os.path.relpath(full, app), "dylib", macho.scan_encryption(full))
                    )
                elif root.endswith((".framework", ".appex")) and not fn.startswith("."):
                    # binary chính của framework/appex trùng tên thư mục cha
                    parent = os.path.basename(root)
                    if fn == parent.rsplit(".", 1)[0]:
                        kind = "appex" if parent.endswith(".appex") else "framework"
                        bi.binaries.append(
                            BinaryInfo(os.path.relpath(full, app), kind, macho.scan_encryption(full))
                        )
            for d in list(dirs):
                if d.endswith(".appex"):
                    bi.extensions.append(os.path.relpath(os.path.join(root, d), app))

        total = 0
        for root, _d, files in os.walk(app):
            for fn in files:
                try:
                    total += os.path.getsize(os.path.join(root, fn))
                except OSError:
                    pass
        bi.size = total
        return bi

    # ---------- patch ----------
    def strip_signature(self) -> list[str]:
        """Xoá chữ ký cũ (ESign/App Store) để ký lại bằng cert của mình."""
        removed = []
        app = self.app_path
        for root, dirs, files in os.walk(app):
            for d in list(dirs):
                if d == "_CodeSignature":
                    shutil.rmtree(os.path.join(root, d), ignore_errors=True)
                    dirs.remove(d)
                    removed.append(os.path.relpath(os.path.join(root, d), app))
            for fn in files:
                if fn in SIG_FILES:
                    try:
                        os.remove(os.path.join(root, fn))
                        removed.append(os.path.relpath(os.path.join(root, fn), app))
                    except OSError:
                        pass
        return removed

    def patch_cryptids(self) -> dict[str, int]:
        """Zero cờ cryptid cho mọi binary đã decrypt (dọn dấu vết FairPlay)."""
        res = {}
        app = self.app_path
        for b in self.info().binaries:
            full = os.path.join(app, b.path)
            n = macho.patch_cryptid(full)
            if n:
                res[b.path] = n
        return res

    def rebrand(self, new_bundle_id: str, display_name: str | None = None) -> dict:
        """Đổi bundle id (+ tên hiển thị). Extension tự đổi theo tiền tố."""
        app = self.app_path
        old = self.info()
        changed = {"old_id": old.bundle_id, "new_id": new_bundle_id, "old_name": old.display_name}

        # app chính
        pth = os.path.join(app, "Info.plist")
        with open(pth, "rb") as f:
            p = plistlib.load(f)
        p["CFBundleIdentifier"] = new_bundle_id
        if display_name:
            p["CFBundleDisplayName"] = display_name
            p["CFBundleName"] = display_name
        self._write_plist(pth, p)

        # extension: com.old.x.push -> com.new.x.push
        for ext_rel in old.extensions:
            ep = os.path.join(app, ext_rel, "Info.plist")
            if not os.path.isfile(ep):
                continue
            with open(ep, "rb") as f:
                e = plistlib.load(f)
            eid = e.get("CFBundleIdentifier", "")
            if eid.startswith(old.bundle_id):
                e["CFBundleIdentifier"] = new_bundle_id + eid[len(old.bundle_id) :]
            self._write_plist(ep, e)
        return changed

    @staticmethod
    def _write_plist(path: str, obj: dict) -> None:
        fmt = plistlib.FMT_BINARY
        try:
            with open(path, "rb") as f:
                fmt = plistlib.FMT_BINARY if f.read(6) == b"bplist" else plistlib.FMT_XML
        except OSError:
            pass
        with open(path, "wb") as f:
            plistlib.dump(obj, f, fmt=fmt)

    # ---------- sign ----------
    def sign(self, p12: str, password: str, provision: str, zsign: str = "zsign") -> tuple[bool, str]:
        """Ký lại bằng zsign nếu có. Thiếu zsign thì trả về False kèm hướng dẫn."""
        zsign_path = shutil.which(zsign) or (zsign if os.path.isfile(zsign) else None)
        if not zsign_path:
            return False, "Không tìm thấy zsign — cài zsign rồi chạy lại, hoặc để máy iOS tự ký (ESign/Sideloadly/TrollStore)."
        out = self.ipa_path.replace(".ipa", "-signed.ipa")
        cmd = [zsign_path, "-k", p12, "-p", password, "-m", provision, "-o", out, "-z", "9", self.ipa_path]
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=1800)
        except subprocess.TimeoutExpired:
            return False, "zsign quá thời gian (30 phút)."
        if r.returncode != 0:
            return False, (r.stderr or r.stdout).strip()[:500]
        return True, out
