#!/usr/bin/env python3
"""ProCode Tool Bot — bot Telegram chuyên dụng đúng 4 mảng:

  1. viết / sửa code Python
  2. obfuscate Python (L1/L2/L3)
  3. deobfuscate / unpack (pyc, marshal, b64/b85/zlib chain, disassembly)
  4. phân tích + patch .ipa / binary iOS

Ngoài 4 mảng trên bot từ chối. Chỉ dùng thư viện chuẩn Python 3.10+.
"""
from __future__ import annotations

import json
import os
import queue
import shutil
import threading
import time
import traceback
import urllib.error
import urllib.request
import uuid
from pathlib import Path

from core import ai_scope, deobf, macho
from core.ipa_tool import IpaTool
from core.obfuscator import obfuscate_file


def load_token_json(path: str = "token.json") -> None:
    """token.json được ưu tiên hơn .env. Nhận cả key HOA và key thường."""
    if not os.path.isfile(path):
        return
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception as e:
        print("token.json lỗi:", e)
        return
    if not isinstance(data, dict):
        return
    for k, v in data.items():
        if isinstance(v, (dict, list)):
            continue
        key = str(k).strip().upper()
        if key == "TOKEN":
            key = "BOT_TOKEN"
        os.environ.setdefault(key, str(v))


def load_env(path: str = ".env") -> None:
    if not os.path.isfile(path):
        return
    for line in open(path, encoding="utf-8"):
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


load_token_json()   # ưu tiên: token.json
load_env()          # dự phòng: .env

TOKEN = os.environ.get("BOT_TOKEN", "")
API_BASE = os.environ.get("TG_API_BASE", "https://api.telegram.org").rstrip("/")
WORK = Path(os.environ.get("WORK_DIR", "./work")).resolve()
OUT = Path(os.environ.get("OUT_DIR", "./out")).resolve()
MAX_MB = int(os.environ.get("MAX_UPLOAD_MB", "0"))  # 0 = không chặn phía bot (chỉ còn trần Telegram)

WORK.mkdir(parents=True, exist_ok=True)
OUT.mkdir(parents=True, exist_ok=True)

MAX_Q = int(os.environ.get("MAX_QUERIES_PER_DAY", "0"))  # 0 = không giới hạn
QUOTA_FILE = WORK / "quota.json"
QUOTA_LOCK = threading.Lock()

PYJOBS: dict[str, Path] = {}
IPAS: dict[str, IpaTool] = {}
LAST_DIS: dict[int, str] = {}
Q: queue.Queue = queue.Queue()

HELP = (
    "<b>ProCode Tool Bot</b>\n"
    "Chỉ làm 4 việc:\n"
    "① code Python\n② obfuscate\n③ deobfuscate / unpack\n④ phân tích .ipa & binary\n\n"
    "<b>Cách dùng</b>\n"
    "• Gửi file <code>.py</code> → chọn Obf L1/L2/L3 hoặc Deobf\n"
    "• Gửi <code>.ipa</code> → phân tích / bóc chữ ký / đổi ID / đóng gói\n"
    "• Gửi <code>.pyc</code>, <code>.bin</code>, <code>.dylib</code> → bóc lớp / soi binary\n"
    "• Nhắn câu hỏi về code Python, obf, deobf, Mach-O → trả lời\n\n"
    "Lệnh: /obf /deobf /rebuild /ipa /help\n"
    "Ngoài 4 mảng trên bot sẽ từ chối."
)


# ---------------------------------------------------------------- telegram
def api(method: str, **params):
    req = urllib.request.Request(
        f"{API_BASE}/bot{TOKEN}/{method}",
        data=json.dumps(params).encode() if params else None,
        headers={"Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=180) as r:
            return json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"{method}: {e.code} {e.read().decode(errors='replace')[:200]}") from None


def send(chat_id: int, text: str, kb: dict | None = None) -> None:
    payload = {"chat_id": chat_id, "text": text[:4000], "parse_mode": "HTML"}
    if kb:
        payload["reply_markup"] = kb
    if len(text) > 4000:
        for i in range(0, len(text), 3800):
            payload["text"] = text[i : i + 3800]
            try:
                api("sendMessage", **payload)
            except Exception:
                pass
        return
    try:
        api("sendMessage", **payload)
    except Exception:
        traceback.print_exc()


def download(file_id: str, dest: Path) -> Path:
    fp = api("getFile", file_id=file_id)["result"]["file_path"]
    tmp = dest.with_suffix(dest.suffix + ".part")
    with urllib.request.urlopen(f"{API_BASE}/file/bot{TOKEN}/{fp}", timeout=900) as src, open(tmp, "wb") as dst:
        shutil.copyfileobj(src, dst, 1 << 20)
    tmp.rename(dest)
    return dest


def upload(chat_id: int, path: Path, caption: str) -> None:
    boundary = uuid.uuid4().hex
    body = WORK / f"up-{uuid.uuid4().hex}.tmp"
    try:
        with open(body, "wb") as bf:
            bf.write(f"--{boundary}\r\nContent-Disposition: form-data; name=\"chat_id\"\r\n\r\n{chat_id}\r\n".encode())
            bf.write(f"--{boundary}\r\nContent-Disposition: form-data; name=\"caption\"\r\n\r\n{caption}\r\n".encode())
            bf.write(
                (
                    f"--{boundary}\r\nContent-Disposition: form-data; name=\"document\"; "
                    f"filename=\"{path.name}\"\r\nContent-Type: application/octet-stream\r\n\r\n"
                ).encode()
            )
            with open(path, "rb") as f:
                shutil.copyfileobj(f, bf, 1 << 20)
            bf.write(b"\r\n")
            bf.write(f"--{boundary}--\r\n".encode())
        req = urllib.request.Request(
            f"{API_BASE}/bot{TOKEN}/sendDocument",
            data=open(body, "rb"),
            headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
            method="POST",
        )
        req.add_header("Content-Length", str(body.stat().st_size))
        with urllib.request.urlopen(req, timeout=3600) as r:
            json.loads(r.read().decode())
    except Exception as e:
        send(chat_id, f"⚠️ Gửi file lỗi: {e}")
    finally:
        try:
            req.data.close()
        except Exception:
            pass
        body.unlink(missing_ok=True)


# ---------------------------------------------------------------- formats
def py_kb(pid: str) -> dict:
    return {
        "inline_keyboard": [
            [
                {"text": "Obf L1", "callback_data": f"o1|{pid}"},
                {"text": "Obf L2", "callback_data": f"o2|{pid}"},
                {"text": "Obf L3", "callback_data": f"o3|{pid}"},
            ],
            [{"text": "🔓 Deobf / bóc lớp", "callback_data": f"de|{pid}"}],
        ]
    }


def ipa_kb(tid: str) -> dict:
    return {
        "inline_keyboard": [
            [{"text": "📊 Phân tích", "callback_data": f"ia|{tid}"}],
            [{"text": "🧹 Bóc chữ ký + vá cờ", "callback_data": f"ic|{tid}"}],
            [{"text": "📦 Đóng gói lại", "callback_data": f"ip|{tid}"}],
        ]
    }


def fmt_ipa(t: IpaTool, info) -> str:
    enc = info.encrypted
    head = (
        f"<b>{info.display_name}</b>  <code>{info.bundle_id}</code>\n"
        f"v{info.version} · iOS {info.min_os}+ · {info.size/1048576:.0f} MB · {len(info.binaries)} binary\n"
    )
    if enc:
        head += "🔴 còn mã hoá FairPlay: " + ", ".join(b.path for b in enc[:4]) + "\n→ cần dump từ máy jailbreak."
    else:
        head += "✅ arm64 đã decrypt — patch/repack được."
    if info.extensions:
        head += "\nExtensions: " + ", ".join(info.extensions)
    return head


# ---------------------------------------------------------------- handlers
def handle_py(chat_id: int, pid: str, action: str) -> None:
    src = PYJOBS.get(pid)
    if not src or not src.exists():
        send(chat_id, "File .py không còn, gửi lại nhé.")
        return

    if action.startswith("o"):
        level = int(action[1])
        send(chat_id, f"🔧 Obfuscate cấp {level}...")
        out = OUT / f"{src.stem}_obf{level}.py"
        r = obfuscate_file(str(src), str(out), level)
        send(chat_id, f"✅ {r['in_bytes']}B → {r['out_bytes']}B (x{r['ratio']})")
        upload(chat_id, out, f"{src.stem} · obf L{level}")
        return

    if action == "de":
        send(chat_id, "🔓 Đang bóc lớp...")
        text = src.read_text(encoding="utf-8", errors="replace")
        rep = deobf.analyze(text)
        if not rep["results"]:
            if rep.get("strings"):
                out = OUT / f"{src.stem}_strings.txt"
                out.write_text("\n".join(rep["strings"]), encoding="utf-8")
                send(
                    chat_id,
                    f"✅ Bóc được {len(rep['strings'])} string đã mã hoá. Source vẫn đọc được, chỉ string bị giấu:\n"
                    + "".join(f"  • {s[:80]}\n" for s in rep["strings"][:15]),
                )
                upload(chat_id, out, "strings đã giải mã")
                return
            if rep["xor_key"]:
                out = OUT / f"{src.stem}_unxor.py"
                out.write_bytes(rep["xor_key"])
                send(chat_id, "✅ Bóc được 1 lớp XOR:")
                upload(chat_id, out, "unxored")
            else:
                send(chat_id, "❌ Không thấy lớp obf nào nhận diện được (có thể là PyArmor/Nuitka — cần xử lý riêng).")
            return

        lines = []
        dis_text = ""
        for r in rep["results"]:
            lines.append(f"• {r['from']} → {' → '.join(r['layers'])}")
            if r["code"] is not None:
                dis_text = deobf.disassemble(r["code"])
                consts = deobf.collect_consts(r["code"])
                lines.append(f"  consts: {', '.join(consts[:20])}")
            elif r["text"]:
                dis_text = r["text"]
        LAST_DIS[chat_id] = dis_text
        out = OUT / f"{src.stem}_deobf.txt"
        out.write_text(dis_text, encoding="utf-8")
        send(chat_id, "✅ Bóc được:\n" + "\n".join(lines) + "\n\nGửi disassembly bên dưới. Dùng /rebuild để AI dựng lại source.")
        upload(chat_id, out, "deobf result")


def handle_ipa(chat_id: int, tid: str, action: str) -> None:
    t = IPAS.get(tid)
    if not t:
        send(chat_id, "Job IPA không còn, gửi lại file.")
        return
    if action == "ia":
        send(chat_id, fmt_ipa(t, t.info()))
    elif action == "ic":
        send(chat_id, "🧹 Đang bóc chữ ký + dọn cờ...")
        n = len(t.strip_signature())
        p = t.patch_cryptids()
        send(chat_id, f"Xoá {n} mục chữ ký, zero {sum(p.values())} slice. Bấm Đóng gói để xuất file.")
    elif action == "ip":
        send(chat_id, "📦 Đang đóng gói...")
        out = OUT / (Path(t.ipa_path).stem + "_mod.ipa")
        t.pack(str(out))
        mb = out.stat().st_size / 1048576
        if mb > 45 and API_BASE == "https://api.telegram.org":
            send(chat_id, f"File {mb:.0f} MB vượt giới hạn 50 MB của Bot API công khai — xem README mục Bot API server.")
        else:
            upload(chat_id, out, "repacked")


def ingest(chat_id: int, doc: dict) -> None:
    name = doc.get("file_name", "file.bin")
    size_mb = doc.get("file_size", 0) / 1048576
    public_api = API_BASE == "https://api.telegram.org"
    hard_cap = 20 if public_api else 2000  # trần cứng của Telegram
    if MAX_MB > 0 and size_mb > MAX_MB:
        send(chat_id, f"File {size_mb:.0f} MB vượt mức MAX_UPLOAD_MB={MAX_MB} của bot.")
        return
    if size_mb > hard_cap:
        send(
            chat_id,
            f"File {size_mb:.0f} MB vượt trần {hard_cap} MB của Telegram ở chế độ hiện tại.\n"
            + ("→ chạy bot với `telegram-bot-api --local` để lên 2000 MB (README mục 7)."
               if public_api else "→ 2000 MB là mức cao nhất Telegram cho phép."),
        )
        return
    send(chat_id, f"📥 Tải {name} ({size_mb:.1f} MB)...")
    dest = WORK / f"{uuid.uuid4().hex[:8]}_{os.path.basename(name)}"
    download(doc["file_id"], dest)
    low = name.lower()

    if low.endswith(".py"):
        if dest.stat().st_size > 5 * 1024 * 1024:
            send(chat_id, "File .py quá 5 MB, không xử lý.")
            return
        pid = uuid.uuid4().hex[:8]
        PYJOBS[pid] = dest
        send(chat_id, f"🐍 <code>{name}</code> ({dest.stat().st_size/1024:.0f} KB)", py_kb(pid))
        return

    if low.endswith(".ipa"):
        send(chat_id, "🔧 Giải nén & đọc Mach-O...")
        try:
            t = IpaTool(str(dest), workdir=str(WORK / dest.stem))
            t.extract()
            info = t.info()
        except Exception as e:
            send(chat_id, f"❌ Không mở được IPA: {e}")
            return
        tid = uuid.uuid4().hex[:8]
        IPAS[tid] = t
        send(chat_id, fmt_ipa(t, info), ipa_kb(tid))
        return

    if low.endswith((".pyc", ".pyd", ".so", ".dylib", ".bin")):
        r = deobf.dump_payload(dest.read_bytes())
        LAST_DIS[chat_id] = r
        out = OUT / (dest.stem + "_unpack.txt")
        out.write_text(r, encoding="utf-8")
        send(chat_id, f"✅ Bóc xong, {len(r.splitlines())} dòng. Gửi file bên dưới.")
        upload(chat_id, out, "unpacked")
        return

    # binary lạ: nhận diện + string
    head = dest.read_bytes()[:64]
    kind = "Mach-O" if head[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe") else (
        "ELF" if head[:4] == b"\x7fELF" else ("PE" if head[:2] == b"MZ" else "unknown"))
    s = macho.scan_strings(str(dest)) if kind == "Mach-O" else {"anticheat": [], "jailbreak": [], "urls": []}
    msg = f"<code>{name}</code>\nĐịnh dạng: <b>{kind}</b> · {size_mb:.1f} MB"
    if kind == "Mach-O":
        sl = macho.scan_encryption(str(dest))
        msg += "\ncryptid: " + ", ".join(f"{x['arch']}={x['cryptid']}" for x in sl)
        if s["anticheat"]:
            msg += "\nanti-cheat: " + ", ".join(s["anticheat"][:5])
    send(chat_id, msg)


def _today() -> str:
    return time.strftime("%Y-%m-%d", time.gmtime(time.time() + 8 * 3600))  # giờ VN


def quota_take(uid: int) -> tuple[bool, int]:
    """Trừ 1 lượt hỏi AI. Trả (được_phép, còn_lại). MAX_QUERIES_PER_DAY=0 → không giới hạn."""
    if MAX_Q <= 0:
        return True, -1
    with QUOTA_LOCK:
        data = {}
        if QUOTA_FILE.exists():
            try:
                data = json.loads(QUOTA_FILE.read_text())
            except Exception:
                data = {}
        rec = data.get(str(uid)) or {}
        if rec.get("day") != _today():
            rec = {"day": _today(), "n": 0}
        if rec["n"] >= MAX_Q:
            return False, 0
        rec["n"] += 1
        data[str(uid)] = rec
        QUOTA_FILE.write_text(json.dumps(data))
        return True, MAX_Q - rec["n"]


def on_text(chat_id: int, text: str) -> None:
    ok, left = quota_take(chat_id)
    if not ok:
        send(chat_id, f"⏳ Hết {MAX_Q} lượt hỏi AI hôm nay rồi. Mai 0h (giờ VN) reset.\n"
                      "Obf / deobf / phân tích file thì vẫn dùng thoải mái, không tính lượt.")
        return
    send(chat_id, "🤖 ...")
    try:
        reply = ai_scope.ask(text)
        if left >= 0:
            reply += f"\n\n<i>(còn {left}/{MAX_Q} lượt hôm nay)</i>"
        send(chat_id, reply)
    except Exception as e:
        send(chat_id, f"⚠️ AI lỗi: {e}")


# ---------------------------------------------------------------- worker
def worker() -> None:
    while True:
        chat_id, key, action = Q.get()
        try:
            if action in ("o1", "o2", "o3", "de"):
                handle_py(chat_id, key, action)
            elif action in ("ia", "ic", "ip"):
                handle_ipa(chat_id, key, action)
            elif action == "rebuild":
                dis = LAST_DIS.get(chat_id, "")
                if not dis:
                    send(chat_id, "Chưa có disassembly nào. Gửi file obf để bóc trước.")
                elif not quota_take(chat_id)[0]:
                    send(chat_id, f"⏳ Hết {MAX_Q} lượt AI hôm nay. Mai 0h (giờ VN) reset.")
                else:
                    send(chat_id, "🧠 AI đang dựng lại source...")
                    send(chat_id, ai_scope.rebuild_from_disasm(dis))
        except Exception as e:
            traceback.print_exc()
            send(chat_id, f"❌ Lỗi: {e}")
        Q.task_done()


def on_update(u: dict) -> None:
    if "message" in u:
        m = u["message"]
        chat_id = m["chat"]["id"]

        if "document" in m:
            ingest(chat_id, m["document"])
            return

        text = (m.get("text") or "").strip()
        if not text:
            return
        if not text.startswith("/"):
            on_text(chat_id, text)
            return

        cmd, _, rest = text.partition(" ")
        cmd = cmd.split("@")[0].lower()

        if cmd in ("/start", "/help"):
            send(chat_id, HELP)
        elif cmd == "/rebuild":
            Q.put((chat_id, "", "rebuild"))
        elif cmd in ("/obf", "/deobf", "/ipa"):
            rp = m.get("reply_to_message") or {}
            doc = rp.get("document")
            if not doc:
                send(chat_id, "Reply vào file cần xử lý.")
            else:
                ingest(chat_id, doc)
        else:
            send(chat_id, "Lệnh không có trong phạm vi bot. /help")

    elif "callback_query" in u:
        cq = u["callback_query"]
        chat_id = cq["message"]["chat"]["id"]
        try:
            api("answerCallbackQuery", callback_query_id=cq["id"])
        except Exception:
            pass
        act, _, key = cq.get("data", "").partition("|")
        if act in ("o1", "o2", "o3", "de", "ia", "ic", "ip"):
            Q.put((chat_id, key, act))


def main() -> None:
    if not TOKEN:
        raise SystemExit("Thiếu BOT_TOKEN trong .env")
    threading.Thread(target=worker, daemon=True).start()
    print("ProCode Tool Bot up:", API_BASE)
    offset = 0
    while True:
        try:
            r = api("getUpdates", offset=offset, timeout=50, allowed_updates=["message", "callback_query"])
            for u in r.get("result", []):
                offset = u["update_id"] + 1
                try:
                    on_update(u)
                except Exception:
                    traceback.print_exc()
        except Exception as e:
            print("poll:", e)
            time.sleep(3)


if __name__ == "__main__":
    main()
