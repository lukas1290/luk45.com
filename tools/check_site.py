#!/usr/bin/env python3
"""
Checks that index.html tells the truth about the files it offers.

    python -I tools/check_site.py          # report; exit 1 if anything is wrong
    python -I tools/check_site.py --fix    # rewrite every listed SHA-256 and size from the files themselves

- every local link (href/src) points at a file that exists;
- every <... data-for="apk/x.apk">sha256</...> matches the file's SHA-256;
- every <... data-size-for="apk/x.apk">1.4 MB</...> matches the file's size (MiB to one decimal, or whole KiB);
- every file in apk/ and source/ is linked from the page (nothing published that the page doesn't list),
  and has its checksum on the page.
"""
from __future__ import annotations

import hashlib
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PAGE = ROOT / "index.html"
DOWNLOAD_DIRS = ("apk", "source")

HASH_RX = re.compile(r'(data-for="([^"]+)">)([0-9a-f]{64})(<)')
SIZE_RX = re.compile(r'(data-size-for="([^"]+)">)([^<]*)(<)')
LINK_RX = re.compile(r'\b(?:href|src)="([^"#:?]+)(?:[?#][^"]*)?"')


def sha256(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def size_text(n: int) -> str:
    return f"{n / 1048576:.1f} MB" if n >= 1048576 else f"{round(n / 1024)} KB"


def main(fix: bool) -> int:
    html = PAGE.read_text(encoding="utf-8")
    problems: list[str] = []

    def file_for(rel: str) -> Path | None:
        p = ROOT / rel
        if not p.is_file():
            problems.append(f"{rel}: listed on the page but the file doesn't exist")
            return None
        return p

    def fix_hash(m: re.Match) -> str:
        p = file_for(m.group(2))
        if p is None:
            return m.group(0)
        actual = sha256(p)
        if actual != m.group(3):
            if not fix:
                problems.append(f"{m.group(2)}: page says sha256 {m.group(3)[:12]}…, file is {actual[:12]}…")
            else:
                print(f"fixed sha256 of {m.group(2)}")
        return m.group(1) + actual + m.group(4)

    def fix_size(m: re.Match) -> str:
        p = file_for(m.group(2))
        if p is None:
            return m.group(0)
        actual = size_text(p.stat().st_size)
        if actual != m.group(3):
            if not fix:
                problems.append(f"{m.group(2)}: page says {m.group(3)}, file is {actual}")
            else:
                print(f"fixed size of {m.group(2)}: {m.group(3)} -> {actual}")
        return m.group(1) + actual + m.group(4)

    new = HASH_RX.sub(fix_hash, html)
    new = SIZE_RX.sub(fix_size, new)

    links = set(LINK_RX.findall(new))
    for rel in sorted(links):
        if not (ROOT / rel).exists():
            problems.append(f"broken link: {rel}")
    hashed = {m.group(2) for m in HASH_RX.finditer(new)}
    for d in DOWNLOAD_DIRS:
        for p in sorted((ROOT / d).glob("*")) if (ROOT / d).is_dir() else []:
            rel = p.relative_to(ROOT).as_posix()
            if rel not in links:
                problems.append(f"{rel}: published (in {d}/) but not linked from the page")
            if rel not in hashed:
                problems.append(f"{rel}: no SHA-256 for it on the page")

    if fix and new != html:
        PAGE.write_text(new, encoding="utf-8", newline="\n")
    for p in problems:
        print("!!", p)
    if not problems:
        print(f"OK: {len(hashed)} checksums, {len(SIZE_RX.findall(new))} sizes and {len(links)} local links match the files.")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main("--fix" in sys.argv[1:]))
