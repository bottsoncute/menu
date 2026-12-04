# ProCode Tool Bot

Bot Telegram chuyên dụng, giới hạn trong 4 việc:

1. Viết, sửa và tối ưu code Python
2. Obfuscate Python (L1/L2/L3)
3. Deobfuscate / unpack (pyc, marshal, b64/b85/zlib chain, disassembly)
4. Phân tích và xử lý `.ipa` / binary iOS (Mach-O)

## Cài đặt và cấu hình

Bot chỉ đọc cấu hình từ biến môi trường và file `.env`; `token.json` không còn được sử dụng.

```bash
cp .env.example .env
```

Mở `.env`, điền token Telegram của bạn vào `BOT_TOKEN`. Nếu dùng tính năng AI, điền `AI_API_KEY`. Sau đó chạy:

```bash
./run.sh
```

`run.sh` sẽ tạo `.env` từ `.env.example` nếu chưa có và dừng để bạn điền thông tin. Có thể chạy trực tiếp `python3 bot.py`; khi đó `bot.py` tự đọc `.env` trước khi nạp cấu hình AI.

Không commit `.env` hoặc token thật. `.gitignore` loại `.env` và các file runtime khỏi Git.

Các biến cấu hình:

| Biến | Mặc định | Mô tả |
|---|---|---|
| `BOT_TOKEN` | — | Token Telegram bắt buộc |
| `TG_API_BASE` | `https://api.telegram.org` | API Telegram; đặt URL local nếu chạy Bot API server |
| `AI_API_KEY` | — | API key AI, tùy chọn |
| `AI_BASE_URL` | `https://api.openai.com/v1` | Endpoint OpenAI-compatible |
| `AI_MODEL` | `gpt-4o-mini` | Tên model |
| `MAX_QUERIES_PER_DAY` | `0` | Giới hạn lượt AI mỗi ngày; `0` = không giới hạn |
| `MAX_UPLOAD_MB` | `0` | Giới hạn file đầu vào; `0` = không giới hạn phía bot |
| `WORK_DIR` | `./work` | Thư mục làm việc |
| `OUT_DIR` | `./out` | Thư mục đầu ra |

Python 3.10+; bot Telegram dùng thư viện chuẩn Python.

## Sử dụng

| Gửi gì | Bot làm |
|---|---|
| File `.py` | Hiện nút Obf L1/L2/L3 hoặc Deobf |
| File `.ipa` | Phân tích, bóc chữ ký, xử lý và đóng gói |
| `.pyc`, `.bin`, `.dylib`, `.so` | Bóc lớp / nhận diện Mach-O, ELF, PE |
| Câu hỏi text | AI trả lời trong phạm vi 4 mảng (cần cấu hình AI) |

Lệnh: `/help`, `/obf`, `/deobf`, `/rebuild`, `/ipa`.

## Obfuscate / deobfuscate

| Cấp | Kỹ thuật |
|---|---|
| L1 | Đổi tên biến/hàm, string base85 + XOR |
| L2 | L1 + marshal → zlib → base85 |
| L3 | Marshal nhiều lớp, stub `exec` |

Hỗ trợ nhận diện stub `b85decode → zlib → marshal → exec`, `.pyc` và chuỗi XOR phổ biến. PyArmor/Nuitka và FairPlay-encrypted IPA không thể tự động giải mã offline trong mọi trường hợp.

## Giới hạn Telegram

Bot API công khai thường giới hạn tải file 20 MB và gửi file 50 MB. Với file lớn, có thể chạy `telegram-bot-api --local` và đặt `TG_API_BASE` trong `.env`, ví dụ:

```dotenv
TG_API_BASE=http://127.0.0.1:8081
```

Giới hạn tối đa phụ thuộc Telegram Bot API server.

## AI

AI dùng endpoint tương thích OpenAI. Có thể cấu hình OpenAI, DeepSeek, Groq, Together hoặc Ollama bằng `AI_BASE_URL`, `AI_MODEL` và `AI_API_KEY`. Repo không chứa API key.
