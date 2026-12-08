#!/usr/bin/env python3
"""
Release check for luk45.com: everything in this repository is published to the whole world.

Scans what is about to be published (APKs, source archives, Windows builds, the site itself) for anything
that could identify or endanger the owner: personal names, emails, home paths, machine names, private
network addresses, precise locations, passwords, API keys, tokens, private keys, keystores, databases,
saved settings, and photo metadata (EXIF / GPS).

It looks inside every layer: APKs and zips (recursively), gzip files, the string tables of Android .dex
files, binary resources and native libraries (UTF-8 and UTF-16 strings), and image metadata.

    python -I tools/release_check.py                # everything the site publishes (git-tracked + staged + untracked)
    python -I tools/release_check.py apk/x.apk dir  # just these
    python -I tools/release_check.py --history     # also every file ever committed, commit messages and authors

Personal patterns (the owner's names, handles, machine name, home area...) are NOT in this public file.
They live in `.release-check.private` (git-ignored), one Python regex per line; the check refuses to pass
without it. Known-safe hits (for example an email inside a third-party licence) go in
`tools/release-allowlist.txt`, which is public, so it must never contain anything personal.

Exit code 0 = clean, 1 = findings to review (or the private pattern file is missing).
"""
from __future__ import annotations

import gzip
import hashlib
import io
import os
import re
import shutil
import struct
import subprocess
import sys
import zipfile
from dataclasses import dataclass
from fnmatch import fnmatch
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PRIVATE_FILE = ROOT / ".release-check.private"
ALLOWLIST_FILE = ROOT / "tools" / "release-allowlist.txt"

ARCHIVES = (".apk", ".zip", ".jar", ".aar", ".aab", ".apks", ".xapk")
TEXT_EXT = {
    ".kt", ".kts", ".java", ".gradle", ".xml", ".json", ".js", ".mjs", ".ts", ".html", ".htm", ".css", ".md",
    ".txt", ".properties", ".pro", ".cfg", ".ini", ".toml", ".yaml", ".yml", ".py", ".bat", ".cmd", ".ps1",
    ".sh", ".csv", ".svg", ".c", ".cc", ".cpp", ".h", ".hpp", ".cmake", ".gitignore", ".parm", ".lock",
    ".textproto", ".version", ".pyi", ".rst", ".in", ".spec", ".iml", ".editorconfig", ".log", ".env",
}
MAX_NESTED = 400 * 1024 * 1024

# ---------------------------------------------------------------------------------------------- rules

# Files that must never be published, wherever they appear (directory parts are matched too).
FORBIDDEN_NAMES = {
    "local.properties": "local machine paths (sdk.dir)",
    "keystore.properties": "signing passwords",
    "signing.properties": "signing passwords",
    "google-services.json": "Firebase project keys",
    "GoogleService-Info.plist": "Firebase project keys",
    ".env": "environment secrets",
    "secrets.properties": "secrets",
    "credentials.json": "credentials",
    "token.json": "tokens",
    "id_rsa": "SSH private key", "id_ed25519": "SSH private key", "id_ecdsa": "SSH private key",
    ".netrc": "credentials", ".npmrc": "registry tokens", ".pypirc": "registry tokens",
    "core_memory.json": "personal assistant memory", "memory.json": "personal assistant memory",
    "user.json": "saved user settings (review: must be neutral defaults)",
    "nova_config.json": "personal configuration",
    "settings.local.json": "local Claude Code settings",
}
FORBIDDEN_GLOBS = {
    "*.jks": "signing keystore", "*.keystore": "signing keystore", "*.p12": "certificate/key store",
    "*.pfx": "certificate/key store", "*.pem": "key or certificate", "*.key": "private key",
    "*.db": "database", "*.sqlite": "database", "*.sqlite3": "database", "*.db-journal": "database",
    "*.realm": "database", "*.hprof": "memory dump", "*.dmp": "memory dump", "*.log": "log file",
    "*.npz": "biometric / face data", "*.onnx": "model file (check where it came from)",
    "*.pkl": "Python pickle (holds absolute paths; can run code when loaded)", "*.pickle": "Python pickle",
    "*.pyc": "Python bytecode (holds absolute paths)", "*.bak": "backup file", "*.tmp": "temporary file",
}
FORBIDDEN_DIRS = {
    ".git": "git history", ".idea": "IDE workspace (paths, usernames)", ".gradle": "Gradle cache",
    ".kotlin": "Kotlin cache", "build": "build output", ".venv": "Python environment", "venv": "Python environment",
    "__pycache__": "Python cache (absolute paths)", ".pytest_cache": "test cache", ".claude": "Claude Code settings",
    "ClaudeContext": "AI working notes", "captures": "Android Studio captures", ".cxx": "native build cache",
    "chats": "chat history", "cache": "cached data", "logs": "logs",
}

@dataclass
class Rule:
    id: str
    regex: re.Pattern
    why: str

def rx(p: str, flags=0) -> re.Pattern:
    return re.compile(p, flags)

GENERIC_RULES = [
    Rule("email", rx(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}"), "email address"),
    Rule("home-path", rx(r"(?i)(?:[A-Z]:[\\/]{1,2}(?:Users|Documents and Settings)[\\/]{1,2}[^\\/\s\"'<>|]+|/Users/[^/\s\"'<>]+|/home/[^/\s\"'<>]+)"), "a personal home folder path"),
    Rule("appdata", rx(r"(?i)\bAppData[\\/]"), "a personal AppData path"),
    Rule("onedrive", rx(r"(?i)OneDrive[\\/ -]"), "a personal OneDrive path"),
    Rule("private-ip", rx(r"(?<![\d.])(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3})(?![\d.])"), "a private network address (home LAN / VPN)"),
    Rule("google-api-key", rx(r"AIza[0-9A-Za-z_\-]{35}"), "a Google API key"),
    Rule("openai-style-key", rx(r"\bsk-(?:or-v1-|proj-|ant-)?[A-Za-z0-9_\-]{20,}"), "an API secret key (OpenAI / OpenRouter / Anthropic style)"),
    Rule("github-token", rx(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})"), "a GitHub token"),
    Rule("slack-token", rx(r"\bxox[abprs]-[A-Za-z0-9-]{10,}"), "a Slack token"),
    Rule("aws-key", rx(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "an AWS key"),
    Rule("private-key", rx(r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----"), "a private key"),
    Rule("jwt", rx(r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"), "a JWT (e.g. a Home Assistant token)"),
    Rule("bearer", rx(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=\-]{16,}"), "a bearer token"),
    Rule("assigned-secret", rx(r"(?i)\b(?:password|passwd|pwd|passphrase|secret|api[_-]?key|apikey|access[_-]?token|auth[_-]?token|client[_-]?secret|store[_-]?password|key[_-]?password)\b[\"']?\s*[:=]\s*[\"'][^\"'\s]{4,}[\"']"), "a hard-coded password / key / token"),
    Rule("url-credentials", rx(r"\b[a-z][a-z0-9+.\-]*://[^/\s:@\"']+:[^/\s@\"']+@"), "credentials inside a URL"),
    Rule("long-hex-secret", rx(r"(?i)\b(?:token|secret|key|password|signature)\b[^\n]{0,20}\b[0-9a-f]{32,}\b"), "a long hex secret next to a secret-like word"),
    Rule("phone-number", rx(r"(?<![\w.])\+\d{1,3}[ \-]?\(?\d{1,4}\)?[ \-]?\d{3,4}[ \-]?\d{3,4}(?![\w.])"), "a phone number"),
    Rule("wifi", rx(r"(?i)\b(?:ssid|wifi[_ ]?password|psk)\b\s*[:=]\s*[\"'][^\"']+[\"']"), "Wi-Fi details"),
]

PRIVATE_ALLOW: list[re.Pattern] = []

def load_private_rules() -> list[Rule] | None:
    """One regex per line. `allow: <regex>` lines (also private) permit matched text that was reviewed and is safe,
    e.g. a city centre's coordinates in a city list."""
    if not PRIVATE_FILE.exists():
        return None
    rules = []
    for n, line in enumerate(PRIVATE_FILE.read_text(encoding="utf-8").splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("allow:"):
            PRIVATE_ALLOW.append(rx(line[6:].strip(), re.IGNORECASE))
            continue
        if line.startswith("rewrite:"):  # used by tools/make_source.py, not a pattern
            continue
        rules.append(Rule(f"PRIVATE#{n}", rx(line, re.IGNORECASE), "matches a personal pattern from .release-check.private"))
    return rules

def load_allowlist() -> list[tuple[str, str, str]]:
    """Lines: `rule-id <TAB> match text (fnmatch glob) [<TAB> path glob] [<TAB> sha256=<hex of the file>]`.
    A sha256 pins the entry to the exact file content that was reviewed: if the file changes, it's flagged again.
    Private rules can't be allowlisted here (use `allow:` lines in the private file)."""
    out = []
    if ALLOWLIST_FILE.exists():
        for line in ALLOWLIST_FILE.read_text(encoding="utf-8").splitlines():
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            parts = [x.strip() for x in line.split("\t") if x.strip()]
            if len(parts) >= 2:
                sha = next((x[7:].lower() for x in parts[2:] if x.startswith("sha256=")), None)
                path = next((x for x in parts[2:] if not x.startswith("sha256=")), "*")
                out.append((parts[0], parts[1], path, sha))
    return out

# ---------------------------------------------------------------------------------------------- findings

@dataclass
class Finding:
    rule: str
    where: str
    match: str
    context: str
    why: str

class Scanner:
    def __init__(self, rules: list[Rule], allow: list[tuple[str, str, str, str | None]]):
        self.rules = rules
        self.allow = allow
        self.findings: list[Finding] = []
        self.allowed = 0
        self.files = 0
        self.notes: list[str] = []

    def add(self, rule: str, where: str, match: str, context: str, why: str, sha: str | None = None):
        if rule.startswith("PRIVATE"):
            if any(a.fullmatch(match) for a in PRIVATE_ALLOW):
                self.allowed += 1
                return
        else:
            for r, m, p, h in self.allow:
                if r == rule and fnmatch(match, m) and fnmatch(where.replace("\\", "/"), p) and (h is None or h == sha):
                    self.allowed += 1
                    return
        self.findings.append(Finding(rule, where, match, context, why))

    # ------------------------------------------------------------------ text
    def scan_text(self, where: str, text: str):
        for lineno, line in enumerate(text.splitlines(), 1):
            if len(line) > 4000:  # minified / data lines: scan in windows
                chunks = [(i, line[i:i + 4200]) for i in range(0, len(line), 4000)]
            else:
                chunks = [(0, line)]
            for _, chunk in chunks:
                for rule in self.rules:
                    for m in rule.regex.finditer(chunk):
                        a, b = max(0, m.start() - 50), min(len(chunk), m.end() + 50)
                        self.add(rule.id, f"{where}:{lineno}", m.group(0), chunk[a:b].strip(), rule.why)

    def scan_strings(self, where: str, strings):
        for s in strings:
            for rule in self.rules:
                for m in rule.regex.finditer(s):
                    a, b = max(0, m.start() - 50), min(len(s), m.end() + 50)
                    self.add(rule.id, where, m.group(0), s[a:b].strip(), rule.why)

    # ------------------------------------------------------------------ names
    def check_name(self, where: str, name: str, data: bytes | None = None):
        sha = hashlib.sha256(data).hexdigest() if data is not None else None
        pinned = name + (f"  (sha256={sha})" if sha else "")
        parts = re.split(r"[\\/]", name.rstrip("/\\"))
        base = parts[-1]
        for d in parts[:-1]:
            if d in FORBIDDEN_DIRS and parts[0] != "META-INF":  # APKs keep build metadata under META-INF/com/android/build
                self.add("forbidden-dir", where, d, name, FORBIDDEN_DIRS[d])
                return
        if base in FORBIDDEN_NAMES:
            self.add("forbidden-file", where, base, pinned, FORBIDDEN_NAMES[base], sha)
        for g, why in FORBIDDEN_GLOBS.items():
            if fnmatch(base.lower(), g):
                self.add("forbidden-file", where, base, pinned, why, sha)
        for rule in self.rules:  # personal names in file names
            if rule.id.startswith("PRIVATE") or rule.id in ("home-path", "email"):
                for m in rule.regex.finditer(name):
                    if rule.id == "home-path" and m.group(0).startswith("/") and m.start() != 0:
                        continue  # a relative path through a folder named home/Users (a Kotlin package), not a home folder
                    self.add(rule.id, where, m.group(0), name, rule.why + " (in a file name)")

    # ------------------------------------------------------------------ dispatch
    def scan_bytes(self, where: str, name: str, data: bytes, depth: int = 0):
        self.files += 1
        self.check_name(where, name, data)
        low = name.lower()
        ext = os.path.splitext(low)[1]
        if low.endswith(ARCHIVES) or (data[:4] == b"PK\x03\x04" and ext not in (".docx", ".xlsx")):
            if depth > 6:
                self.notes.append(f"{where}: archive nested too deep, not opened")
                return
            try:
                z = zipfile.ZipFile(io.BytesIO(data))
            except zipfile.BadZipFile:
                self.scan_binary(where, data)
                return
            for info in z.infolist():
                if info.is_dir():
                    self.check_name(f"{where}!{info.filename}", info.filename)
                    continue
                if info.file_size > MAX_NESTED:
                    self.notes.append(f"{where}!{info.filename}: too large to open ({info.file_size} bytes)")
                    continue
                self.scan_bytes(f"{where}!{info.filename}", info.filename, z.read(info), depth + 1)
            if z.comment:
                self.scan_strings(f"{where} (zip comment)", [z.comment.decode("utf-8", "replace")])
            return
        if ext == ".gz" or data[:2] == b"\x1f\x8b":
            try:
                inner = gzip.decompress(data)
                self.scan_bytes(f"{where}(gunzip)", name[:-3] if ext == ".gz" else name + ".raw", inner, depth + 1)
                return
            except OSError:
                pass
        if data[:4] == b"dex\n":
            self.scan_strings(where, dex_strings(data))
            return
        if data[:3] == b"\xff\xd8\xff":
            self.scan_jpeg(where, data)
        elif data[:8] == b"\x89PNG\r\n\x1a\n":
            self.scan_png(where, data)
        elif data[:4] == b"RIFF" and data[8:12] == b"WEBP":
            self.scan_webp(where, data)
        if ext in TEXT_EXT or (ext == "" and is_probably_text(data)):
            try:
                self.scan_text(where, data.decode("utf-8"))
                return
            except UnicodeDecodeError:
                pass
        self.scan_binary(where, data)

    def scan_binary(self, where: str, data: bytes):
        strings = [m.group(0).decode("latin-1") for m in re.finditer(rb"[\x20-\x7e\t]{4,}", data)]
        strings += [m.group(0).decode("utf-16-le") for m in re.finditer(rb"(?:[\x20-\x7e]\x00){4,}", data)]
        # UTF-8 with accents (names such as ć / é in a binary)
        strings += [m.group(0).decode("utf-8", "replace") for m in re.finditer(rb"(?:[\x20-\x7e]|[\xc2-\xdf][\x80-\xbf]){4,}", data) if re.search(rb"[\xc2-\xdf]", m.group(0))]
        self.scan_strings(where, strings)

    # ------------------------------------------------------------------ images
    def scan_jpeg(self, where: str, data: bytes):
        i = 2
        while i + 4 <= len(data) and data[i] == 0xFF:
            marker = data[i + 1]
            if marker in (0xD9, 0xDA):
                break
            seg_len = struct.unpack(">H", data[i + 2:i + 4])[0]
            seg = data[i + 4:i + 2 + seg_len]
            if marker == 0xE1 and seg.startswith(b"Exif\x00\x00"):
                tags = exif_tags(seg[6:])
                if tags:
                    gps = "GPS" in tags
                    self.add("image-gps" if gps else "image-exif", where, ", ".join(sorted(tags)), "JPEG EXIF metadata",
                             "photo location (GPS) in the image" if gps else "camera / author / date metadata in the image")
            elif marker == 0xE1 and b"http://ns.adobe.com/xap/1.0/" in seg[:40]:
                self.add("image-xmp", where, "XMP", seg[:200].decode("latin-1", "replace"), "XMP metadata in the image")
                self.scan_strings(where + " (XMP)", [seg.decode("utf-8", "replace")])
            elif marker == 0xFE:
                self.scan_strings(where + " (JPEG comment)", [seg.decode("latin-1")])
                self.add("image-comment", where, seg[:60].decode("latin-1", "replace"), "", "a comment in the image")
            i += 2 + seg_len

    def scan_png(self, where: str, data: bytes):
        i = 8
        while i + 8 <= len(data):
            n, kind = struct.unpack(">I4s", data[i:i + 8])
            body = data[i + 8:i + 8 + n]
            if kind in (b"tEXt", b"iTXt", b"zTXt", b"eXIf"):
                text = body.decode("latin-1", "replace")
                if kind == b"eXIf":
                    tags = exif_tags(body)
                    self.add("image-gps" if "GPS" in tags else "image-exif", where, ", ".join(sorted(tags)) or "eXIf", "PNG eXIf", "metadata in the image")
                else:
                    key = text.split("\x00", 1)[0]
                    if key not in ("Software",) or "Users" in text:
                        self.add("image-text", where, key, text[:120], "a text chunk in the image")
                    self.scan_strings(where + f" (PNG {kind.decode()})", [text])
            if kind == b"IEND":
                break
            i += 12 + n

    def scan_webp(self, where: str, data: bytes):
        i = 12
        while i + 8 <= len(data):
            kind, n = data[i:i + 4], struct.unpack("<I", data[i + 4:i + 8])[0]
            if kind in (b"EXIF", b"XMP "):
                self.add("image-exif", where, kind.decode(), "WebP metadata chunk", "metadata in the image")
            i += 8 + n + (n & 1)


def is_probably_text(data: bytes) -> bool:
    head = data[:4096]
    return bool(head) and b"\x00" not in head and sum(c < 9 or 13 < c < 32 for c in head) < len(head) * 0.02


def dex_strings(data: bytes) -> list[str]:
    size, off = struct.unpack("<II", data[56:64])
    out = []
    for k in range(size):
        (p,) = struct.unpack("<I", data[off + 4 * k: off + 4 * k + 4])
        while data[p] & 0x80:  # skip the ULEB128 length
            p += 1
        p += 1
        end = data.index(b"\x00", p)
        out.append(data[p:end].decode("utf-8", "replace"))
    return out


def exif_tags(tiff: bytes) -> set[str]:
    """Names of the identifying tags present in an EXIF (TIFF) block."""
    names = {0x8825: "GPS", 0x010F: "Make", 0x0110: "Model", 0x0131: "Software", 0x013B: "Artist",
             0x8298: "Copyright", 0x9003: "DateTimeOriginal", 0x0132: "DateTime", 0xA430: "CameraOwnerName",
             0xA431: "BodySerialNumber", 0x9C9D: "XPAuthor", 0x9286: "UserComment", 0x010E: "ImageDescription"}
    try:
        bo = "<" if tiff[:2] == b"II" else ">"
        (ifd,) = struct.unpack(bo + "I", tiff[4:8])
        found = set()
        seen = set()
        stack = [ifd]
        while stack:
            ifd = stack.pop()
            if ifd in seen or ifd + 2 > len(tiff):
                continue
            seen.add(ifd)
            (count,) = struct.unpack(bo + "H", tiff[ifd:ifd + 2])
            for e in range(count):
                tag, _, _, val = struct.unpack(bo + "HHII", tiff[ifd + 2 + 12 * e: ifd + 14 + 12 * e])
                if tag in names:
                    found.add(names[tag])
                if tag == 0x8769:  # Exif sub-IFD
                    stack.append(val)
            nxt_off = ifd + 2 + 12 * count
            if nxt_off + 4 <= len(tiff):
                (nxt,) = struct.unpack(bo + "I", tiff[nxt_off:nxt_off + 4])
                if nxt:
                    stack.append(nxt)
        return found
    except (struct.error, IndexError):
        return {"unreadable EXIF"}

# ---------------------------------------------------------------------------------------------- apk facts

def find_build_tool(name: str) -> str | None:
    sdk = os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT") or \
        os.path.join(os.environ.get("LOCALAPPDATA", ""), "Android", "Sdk")
    bt = Path(sdk) / "build-tools"
    if not bt.is_dir():
        return None
    for v in sorted(bt.iterdir(), reverse=True):
        for cand in (v / name, v / (name + ".exe"), v / (name + ".bat")):
            if cand.exists():
                return str(cand)
    return None


def find_java() -> str | None:
    """apksigner is a Java tool. Git Bash often has no java on PATH, so look where JDKs usually are."""
    home = os.environ.get("JAVA_HOME")
    cands = [Path(home) / "bin" / "java.exe", Path(home) / "bin" / "java"] if home else []
    on_path = shutil.which("java")
    if on_path:
        return on_path
    cands += sorted(Path.home().glob(".jdks/*/bin/java.exe"), reverse=True) + sorted(Path.home().glob(".jdks/*/bin/java"), reverse=True)
    cands.append(Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Android" / "Android Studio" / "jbr" / "bin" / "java.exe")
    return next((str(c) for c in cands if c.is_file()), None)


def apk_facts(scanner: Scanner, path: Path):
    aapt2 = find_build_tool("aapt2")
    if not aapt2:
        scanner.add("not-checked", str(path), "aapt2", "", "aapt2 not found (Android SDK build-tools): the manifest was NOT checked")
    if aapt2:
        out = subprocess.run([aapt2, "dump", "badging", str(path)], capture_output=True, text=True).stdout
        pkg = re.search(r"package: name='([^']+)' versionCode='(\d+)' versionName='([^']*)'", out)
        print(f"  {path.name}: {pkg.group(1)} {pkg.group(3)} (build {pkg.group(2)})" if pkg else f"  {path.name}")
        if "application-debuggable" in out:
            scanner.add("debuggable", str(path), "android:debuggable=true", "",
                        "debug build: anyone can attach a debugger; publish a release build",
                        hashlib.sha256(path.read_bytes()).hexdigest())
        scanner.scan_strings(f"{path} (manifest)", out.splitlines())
    jar, java = find_build_tool("lib/apksigner.jar"), find_java()
    if not (jar and java):
        scanner.add("not-checked", str(path), "apksigner", "",
                    "apksigner.jar or a Java runtime not found: the signature and certificate were NOT checked")
        return
    proc = subprocess.run([java, "-jar", jar, "verify", "--print-certs", str(path)], capture_output=True, text=True)
    out = proc.stdout
    if proc.returncode != 0 or "certificate DN" not in out:
        scanner.add("not-checked", str(path), "apksigner", (proc.stderr or out).strip()[:300],
                    "apksigner could not verify this APK: the signature and certificate were NOT checked")
        return
    for digest in re.findall(r"certificate SHA-256 digest: ([0-9a-f]+)", out):
        print(f"      signing certificate sha256: {digest}  (an update must keep this)")
    for dn in re.findall(r"certificate DN: (.*)", out):
        print(f"      signed by: {dn}")
        scanner.scan_strings(f"{path} (signing certificate)", [dn])
        if dn.strip() != "C=US, O=Android, CN=Android Debug":
            scanner.add("signer", str(path), dn, "", "review: the signing certificate's name is public")

# ---------------------------------------------------------------------------------------------- main

def default_targets() -> list[Path]:
    """Everything that would be published: tracked, staged and untracked-but-not-ignored files."""
    out = subprocess.run(["git", "ls-files", "-co", "--exclude-standard", "-z"], cwd=ROOT, capture_output=True)
    return [ROOT / p for p in out.stdout.decode("utf-8").split("\0") if p]


def scan_history(scanner: Scanner):
    """Every file version ever committed (all branches): a deleted file is still public in the history."""
    objs = subprocess.run(["git", "rev-list", "--all", "--objects"], cwd=ROOT, capture_output=True, text=True).stdout
    seen = set()
    for line in objs.splitlines():
        sha, _, path = line.partition(" ")
        if not path or sha in seen:
            continue
        kind = subprocess.run(["git", "cat-file", "-t", sha], cwd=ROOT, capture_output=True, text=True).stdout.strip()
        if kind != "blob":
            continue
        seen.add(sha)
        data = subprocess.run(["git", "cat-file", "blob", sha], cwd=ROOT, capture_output=True).stdout
        commits = subprocess.run(["git", "log", "--all", "--format=%h", "--find-object=" + sha], cwd=ROOT,
                                 capture_output=True, text=True).stdout.split()
        where = f"history:{path}@{','.join(commits[:3]) or sha[:8]}"
        if path.lower().endswith(".apk"):
            print(f"  (history) {path} in {', '.join(commits[:3])}")
        scanner.scan_bytes(where, path, data)
    msgs = subprocess.run(["git", "log", "--all", "--format=%H%n%an <%ae>%n%cn <%ce>%n%B"], cwd=ROOT,
                          capture_output=True, text=True).stdout
    scanner.scan_text("history:commit-messages-and-authors", msgs)


def main(argv: list[str]) -> int:
    history = "--history" in argv
    argv = [a for a in argv if a != "--history"]
    private = load_private_rules()
    if private is None:
        print(f"!! {PRIVATE_FILE.name} is missing: the owner's personal patterns can't be checked. Create it (see CLAUDE.md).")
        private = []
        missing_private = True
    else:
        missing_private = False
    scanner = Scanner(GENERIC_RULES + private, load_allowlist())
    targets = [Path(a) for a in argv] if argv else default_targets()
    files: list[Path] = []
    for t in targets:
        if t.is_dir():
            files += [p for p in t.rglob("*") if p.is_file()]
            for d in [p for p in t.rglob("*") if p.is_dir()]:
                scanner.check_name(str(d), str(d.relative_to(t)) + "/")
        elif t.is_file():
            files.append(t)
        else:
            print(f"!! not found: {t}")
    if any(f.suffix.lower() == ".apk" for f in files):
        print("APKs:")
    for f in files:
        rel = os.path.relpath(f, ROOT) if str(f).startswith(str(ROOT)) else str(f)
        if f.suffix.lower() == ".apk":
            apk_facts(scanner, f)
        scanner.scan_bytes(rel, rel, f.read_bytes())
    if history:
        print("Scanning the git history (every committed file version, commit messages and author lines)...")
        scan_history(scanner)

    print(f"\nScanned {scanner.files} files ({len(files)} top-level), {len(scanner.rules) - len(GENERIC_RULES)} personal patterns, "
          f"{scanner.allowed} allow-listed hits.")
    for n in scanner.notes:
        print("note:", n)
    if not scanner.findings:
        print("CLEAN: nothing personal or secret found." if not missing_private else "No generic findings, but the personal patterns were NOT checked.")
        return 1 if missing_private else 0
    by_rule: dict[str, list[Finding]] = {}
    for f in scanner.findings:
        by_rule.setdefault(f.rule, []).append(f)
    print(f"\n{len(scanner.findings)} FINDINGS to review:\n")
    for rule, fs in sorted(by_rule.items()):
        print(f"[{rule}] {fs[0].why}: {len(fs)}")
        uniq: dict[tuple[str, str], Finding] = {}
        for f in fs:
            uniq.setdefault((f.match, f.where.split(":")[0]), f)
        for f in list(uniq.values())[:60]:
            print(f"    {f.where}\n        match: {f.match!r}\n        near:  {f.context[:160]!r}")
        if len(uniq) > 60:
            print(f"    ... and {len(uniq) - 60} more")
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
