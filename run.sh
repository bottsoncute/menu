#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"
if [ ! -f token.json ] && [ ! -f .env ]; then
  cp token.json.example token.json
  echo "Đã tạo token.json — mở ra điền BOT_TOKEN rồi chạy lại."
  exit 1
fi
mkdir -p work out
exec python3 bot.py
