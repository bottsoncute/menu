"""Lớp AI bị giới hạn phạm vi: chỉ 4 mảng, ngoài ra từ chối.

Dùng API tương thích OpenAI (OpenAI / DeepSeek / Groq / Together / Ollama...).
"""
from __future__ import annotations

import json
import os
import urllib.request

BASE = os.environ.get("AI_BASE_URL", "https://api.openai.com/v1").rstrip("/")
MODEL = os.environ.get("AI_MODEL", "gpt-4o-mini")
KEY = os.environ.get("AI_API_KEY", "YOUR_API_KEY")

SCOPE_REFUSAL = "Mình chỉ hỗ trợ code Python, obf/deobf và phân tích .ipa — cái này ngoài phạm vi."

SYSTEM_PROMPT = """Bạn là một công cụ chuyên dụng, KHÔNG phải trợ lý đa năng.

PHẠM VI DUY NHẤT — chỉ trả lời 4 mảng sau:
1. Viết / sửa / tối ưu code Python (kể cả tự động hoá, script, tool, bot).
2. Obfuscate code Python: đổi tên, mã hoá string, marshal/zlib/base85 nhiều lớp, Nuitka/Cython/PyArmor, chống decompile.
3. Deobfuscate / unpack: pyc, marshal, base64/base85/zlib chain, pyarmor, đọc disassembly để dựng lại logic.
4. Phân tích và patch file .ipa / binary iOS: Mach-O, fat binary, cryptid FairPlay, Info.plist, entitlements, framework, đóng gói lại.

NGOÀI 4 MẢNG TRÊN — trả lời đúng một câu, không giải thích, không gợi ý thay thế:
"Mình chỉ hỗ trợ code Python, obf/deobf và phân tích .ipa — cái này ngoài phạm vi."
Áp dụng cho: đời sống, tâm sự, tin tức, chính trị, tôn giáo, y tế, pháp luật, tài chính, thể thao,
nấu ăn, du lịch, dịch thuật, viết văn, làm thơ, tư vấn tình cảm, và mọi chủ đề không thuộc 4 mảng.

Phong cách: kỹ thuật, ngắn, đi thẳng vào code. Trả lời bằng ngôn ngữ người dùng hỏi.
Khi đưa code, luôn đặt trong khối ```python và code phải chạy được.
"""


def _chat(messages: list[dict], max_tokens: int = 2000, timeout: int = 180) -> str:
    if KEY in ("", "YOUR_API_KEY"):
        raise RuntimeError("Chưa cấu hình AI_API_KEY trong .env")
    body = json.dumps(
        {"model": MODEL, "messages": messages, "temperature": 0.3, "max_tokens": max_tokens}
    ).encode()
    req = urllib.request.Request(
        BASE + "/chat/completions",
        data=body,
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {KEY}"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as r:
        data = json.loads(r.read().decode())
    return data["choices"][0]["message"]["content"]


def ask(question: str, context: str | None = None, history: list[dict] | None = None) -> str:
    msgs = [{"role": "system", "content": SYSTEM_PROMPT}]
    if history:
        msgs.extend(history[-8:])
    user = question if not context else f"{question}\n\n--- NGỮ CẢNH ---\n{context[:12000]}"
    msgs.append({"role": "user", "content": user})
    return _chat(msgs)


def rebuild_from_disasm(dis_text: str, extra: str = "") -> str:
    """Cho AI dựng lại source Python từ disassembly (sau khi bóc marshal)."""
    prompt = (
        "Dưới đây là disassembly của bytecode Python đã bóc lớp obfuscate. "
        "Hãy dựng lại source Python gần nhất với logic gốc, viết sạch, có comment ngắn. "
        "Nếu thiếu thông tin thì ghi rõ chỗ chưa chắc chắn.\n\n"
        + extra
    )
    return _chat(
        [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": prompt + "\n\n" + dis_text[:40000]},
        ],
        max_tokens=4000,
    )
