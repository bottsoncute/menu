# ProCode Tool Bot

Bot Telegram **chuyên dụng, giới hạn phạm vi**. Chỉ làm 4 việc, ngoài ra từ chối:

1. Viết / sửa / tối ưu code Python
2. Obfuscate Python (3 cấp)
3. Deobfuscate / unpack (pyc, marshal, b64/b85/zlib chain, disassembly)
4. Phân tích + patch `.ipa` / binary iOS (Mach-O)

Phạm vi được khoá ở **system prompt** (`core/ai_scope.py`) — câu hỏi ngoài 4 mảng
bot trả đúng một câu từ chối, không lan man.

```
procode_bot/
├── bot.py               # bot Telegram (long-polling, stdlib)
├── core/
│   ├── ai_scope.py      # AI bị giới hạn phạm vi (OpenAI-compatible)
│   ├── obfuscator.py    # obf L1/L2/L3
│   ├── deobf.py         # auto-unpack + disassembly + string recovery
│   ├── macho.py         # đọc/patch Mach-O, quét string, cryptid
│   └── ipa_tool.py      # IPA: extract / strip / rebrand / pack / sign
├── token.json.example
├── .env.example
├── run.sh
└── README.md
```

## 1. Cài đặt

```bash
cp token.json.example token.json     # điền BOT_TOKEN (+ AI_API_KEY nếu dùng AI)
./run.sh                             # hoặc: python3 bot.py
```

Cấu hình đọc **token.json trước**, thiếu gì mới lấy từ `.env`. File `token.json`:

```json
{
  "BOT_TOKEN": "123456789:AAH...",
  "TG_API_BASE": "",
  "AI_API_KEY": "YOUR_API_KEY",
  "AI_BASE_URL": "https://api.openai.com/v1",
  "AI_MODEL": "gpt-4o-mini",
  "MAX_QUERIES_PER_DAY": 0,
  "MAX_UPLOAD_MB": 0
}
```

`MAX_QUERIES_PER_DAY` = 0 → không giới hạn lượt AI. `MAX_UPLOAD_MB` = 0 → bot không chặn file.

Không cần `pip install`. Python 3.10+.

## 2. Dùng

| Gửi gì | Bot làm |
|---|---|
| file `.py` | hiện nút **Obf L1 / L2 / L3 / Deobf** |
| file `.ipa` | phân tích (cryptid, framework, extension) → bóc chữ ký → đóng gói |
| `.pyc`, `.bin`, `.dylib`, `.so` | bóc lớp / nhận diện Mach-O-ELF-PE + quét string |
| câu hỏi text | AI trả lời **trong phạm vi 4 mảng** |

Lệnh: `/help` `/obf` `/deobf` `/rebuild` `/ipa`

**`/rebuild`** — sau khi bóc được disassembly, AI dựng lại source Python gần nhất với logic gốc.

## 3. Obfuscate 3 cấp

| Cấp | Kỹ thuật | Chặn được |
|---|---|---|
| L1 | đổi tên biến/hàm → `_0x…`, string → base85 + XOR | đọc lướt, grep string |
| L2 | L1 + marshal → zlib → base85 | `decompyle3`, `uncompyle6` |
| L3 | marshal 3 lớp, stub `exec` tên ngẫu nhiên | gần hết, chỉ còn bytecode thô |

## 4. Deobfuscate làm được gì

- Nhận diện stub `b85decode → zlib → marshal → exec`, bóc ngược tới code object.
- `.pyc` → bỏ header → marshal → **disassembly đầy đủ** + danh sách const/string đã giải mã.
- String bị XOR (1 byte, hoặc kiểu `key + i`) → brute + chấm điểm, chọn plaintext đúng.
- Kết quả đưa cho `/rebuild` để AI dựng lại source.

## 5. Giới hạn thật (đọc để khỏi mất thời gian)

- **PyArmor** (bản thương mại) và **Nuitka** (dịch ra `.so`/máy) **không** bóc tự động được —
  phải phân tích động (debugger, hook `exec`, dump lúc runtime). Bot báo đúng là không nhận diện được
  chứ không bịa kết quả.
- **FairPlay**: file `.ipa` lấy từ App Store còn `cryptid=1` trên slice arm64 thì **không giải mã offline được** —
  key nằm trong secure enclave, phải dump từ máy jailbreak (frida-ios-dump / bagbak).
  File đã decrypt sẵn thì bot bóc chữ ký, vá cờ, đổi ID, đóng gói, ký lại được ngay.
- **Không có obfuscate Python nào "không thể mở"**. L3 làm chi phí gỡ tăng vọt, nhưng bytecode
  vẫn nằm trong file. Muốn hơn: Nuitka / Cython / đẩy logic lên server.

## 6. Giới hạn lượt hỏi (tuỳ chọn)

```
MAX_QUERIES_PER_DAY=0     # 0 = không giới hạn (mặc định)
```

Đặt `=5` thì mỗi user hỏi AI được 5 câu/ngày, reset 0h giờ VN, bot báo còn lại sau mỗi câu.
**Chỉ tính lượt gọi AI** (chat + `/rebuild`) — obf, deobf, phân tích `.ipa` chạy local nên **không tính lượt**.
Bộ đếm lưu ở `work/quota.json`.

## 7. Bot API & file lớn

Bot API công khai giới hạn **tải về 20 MB**, **gửi đi 50 MB**. IPA game thường 200–400 MB:

```bash
telegram-bot-api --api-id=<ID> --api-hash=<HASH> --local --http-port=8081 --dir=/var/lib/telegram-bot-api
# token.json
"TG_API_BASE": "http://127.0.0.1:8081"
```

## 8. Trần file thật của Telegram

| Cách chạy | Tải về | Gửi đi |
|---|---|---|
| Bot API công khai | **20 MB** | **50 MB** |
| `telegram-bot-api --local` | **2000 MB** | **2000 MB** |

Đây là **giới hạn cứng của Telegram**, không chỉnh được bằng code bot. Muốn hơn 2 GB thì phải
dựng endpoint upload riêng (nginx + `client_max_body_size`, hoặc S3) rồi bot gửi link tải,
chứ không đi qua Telegram được.

## 9. AI

Mặc định gọi endpoint tương thích OpenAI. Điền `AI_API_KEY` của **bạn** vào `token.json`
(OpenAI / DeepSeek / Groq / Together / Ollama local đều được). Repo không kèm key nào.
