#!/usr/bin/env python3
"""Dùng local, không cần Telegram.

  python3 cli.py obf    code.py -o code_obf.py -l 3 --test
  python3 cli.py deobf  code_obf.py -o result.txt
  python3 cli.py info   app.ipa
  python3 cli.py clean  app.ipa -o app_mod.ipa --id com.vd.app "TÊN"
"""
from __future__ import annotations

import argparse
import os
import sys

from core import deobf, macho
from core.ipa_tool import IpaTool
from core.obfuscator import obfuscate_file


def cmd_obf(a) -> None:
    r = obfuscate_file(a.py, a.out, a.level, a.seed)
    print(f"level={r['level']}  {r['in_bytes']}B → {r['out_bytes']}B  (x{r['ratio']})")
    print(f"out: {a.out}")
    if a.test:
        import subprocess

        p = subprocess.run([sys.executable, a.out], capture_output=True, text=True)
        print("--- chạy thử ---")
        print((p.stdout or p.stderr).rstrip())


def cmd_deobf(a) -> None:
    data = open(a.file, "rb").read()
    if a.file.endswith(".py"):
        rep = deobf.analyze(data.decode("utf-8", "replace"))
        if rep["results"]:
            r = rep["results"][0]
            print("layers:", " → ".join(r["layers"]))
            text = deobf.disassemble(r["code"]) if r["code"] is not None else (r["text"] or "")
            consts = deobf.collect_consts(r["code"]) if r["code"] is not None else []
            if consts:
                print("consts:", ", ".join(consts[:40]))
        elif rep["strings"]:
            print("string giải mã được:", rep["strings"])
            text = "\n".join(rep["strings"])
        elif rep["xor_key"]:
            print("bóc XOR 1 lớp")
            text = rep["xor_key"].decode("utf-8", "replace")
        else:
            print("không nhận diện được lớp obf nào")
            return
    else:
        text = deobf.dump_payload(data)
        print(text.splitlines()[0] if text else "rỗng")

    if a.out:
        open(a.out, "w", encoding="utf-8").write(text)
        print(f"out: {a.out} ({len(text.splitlines())} dòng)")
    else:
        print(text)


def cmd_info(a) -> None:
    t = IpaTool(a.ipa, workdir=a.workdir or (a.ipa + ".d"))
    t.extract()
    i = t.info()
    print(f"bundle_id : {i.bundle_id}")
    print(f"name      : {i.display_name}")
    print(f"version   : {i.version} (min iOS {i.min_os})")
    print(f"size      : {i.size/1048576:.1f} MB")
    print(f"extensions: {', '.join(i.extensions) or '-'}")
    enc = i.encrypted
    print("encrypted :", "YES -> " + ", ".join(b.path for b in enc) if enc else "no (đã decrypt)")
    for b in i.binaries:
        print("  ", b.kind, b.path, " ".join(f"{s['arch']}={s['cryptid']}" for s in b.slices))


def cmd_clean(a) -> None:
    t = IpaTool(a.ipa, workdir=a.workdir or (a.ipa + ".d"))
    t.extract()
    print(f"in : {t.info().bundle_id}")
    print(f"strip: {len(t.strip_signature())} mục chữ ký")
    print(f"cryptid zero: {sum(t.patch_cryptids().values())} slice")
    if a.id:
        ch = t.rebrand(a.id, a.name)
        print(f"rebrand: {ch['old_id']} -> {ch['new_id']}")
    out = t.pack(a.out)
    print(f"out: {out} ({os.path.getsize(out)/1048576:.1f} MB)")


def main() -> None:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("obf")
    p.add_argument("py")
    p.add_argument("-o", "--out", required=True)
    p.add_argument("-l", "--level", type=int, default=3, choices=[1, 2, 3])
    p.add_argument("--seed", type=int)
    p.add_argument("--test", action="store_true")
    p.set_defaults(func=cmd_obf)

    p = sub.add_parser("deobf")
    p.add_argument("file")
    p.add_argument("-o", "--out")
    p.set_defaults(func=cmd_deobf)

    p = sub.add_parser("info")
    p.add_argument("ipa")
    p.add_argument("--workdir")
    p.set_defaults(func=cmd_info)

    p = sub.add_parser("clean")
    p.add_argument("ipa")
    p.add_argument("-o", "--out", required=True)
    p.add_argument("--id")
    p.add_argument("--name")
    p.add_argument("--workdir")
    p.set_defaults(func=cmd_clean)

    a = ap.parse_args()
    a.func(a)


if __name__ == "__main__":
    main()
