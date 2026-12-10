#!/usr/bin/env python3
"""Secret scan with a pinned gitleaks, for the pre-commit hook and for CI.

Modes:
  --staged    scan the staged changes (the pre-commit hook)
  --history   scan the whole git history of the checkout (CI, with fetch-depth 0)

The gitleaks release is pinned by version and by sha256 per platform. It is downloaded once into a cache,
verified against the pin on every run, and only then run. A download that does not match is never run.
Findings are printed as rule, file and line only; the matched text is never shown.

Exit codes: 0 clean (or scan skipped offline in --staged mode), 1 finding or scan failure, 2 usage error.
Standard library only. Runs on macOS, Linux and Windows.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import platform
import subprocess  # noqa: S404
import sys
import tarfile
import tempfile
import urllib.request
import zipfile
from pathlib import Path

VERSION = "8.30.1"
BASE_URL = f"https://github.com/gitleaks/gitleaks/releases/download/v{VERSION}"

# (system, machine) -> (asset name, sha256). Hashes come from the release's gitleaks_<version>_checksums.txt.
PINS = {
    ("darwin", "arm64"): (
        f"gitleaks_{VERSION}_darwin_arm64.tar.gz",
        "b40ab0ae55c505963e365f271a8d3846efbc170aa17f2607f13df610a9aeb6a5",
    ),
    ("darwin", "x64"): (
        f"gitleaks_{VERSION}_darwin_x64.tar.gz",
        "dfe101a4db2255fc85120ac7f3d25e4342c3c20cf749f2c20a18081af1952709",
    ),
    ("linux", "arm64"): (
        f"gitleaks_{VERSION}_linux_arm64.tar.gz",
        "e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080",
    ),
    ("linux", "x64"): (
        f"gitleaks_{VERSION}_linux_x64.tar.gz",
        "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb",
    ),
    ("windows", "x64"): (
        f"gitleaks_{VERSION}_windows_x64.zip",
        "d29144deff3a68aa93ced33dddf84b7fdc26070add4aa0f4513094c8332afc4e",
    ),
}

DOWNLOAD_TIMEOUT = 120
SCAN_TIMEOUT = 600
MAX_ARCHIVE_BYTES = 64 * 1024 * 1024
MAX_BINARY_BYTES = 128 * 1024 * 1024


class ScanError(Exception):
    pass


def platform_key(system: str | None = None, machine: str | None = None) -> tuple[str, str]:
    """Normalise to the names the pin table uses."""
    system = (system or platform.system()).lower()
    machine = (machine or platform.machine()).lower()
    arch = {"x86_64": "x64", "amd64": "x64", "aarch64": "arm64", "arm64": "arm64"}.get(machine, machine)
    return system, arch


def pin_for(system: str | None = None, machine: str | None = None) -> tuple[str, str]:
    key = platform_key(system, machine)
    if key not in PINS:
        raise ScanError(f"no pinned gitleaks for {key[0]} {key[1]}")
    return PINS[key]


def cache_dir(env: dict[str, str] | None = None) -> Path:
    env = os.environ if env is None else env
    if env.get("GOBLIN_CACHE_DIR"):
        base = Path(env["GOBLIN_CACHE_DIR"])
    elif env.get("LOCALAPPDATA"):
        base = Path(env["LOCALAPPDATA"]) / "goblin"
    else:
        base = Path(env.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "goblin"
    return base / "gitleaks" / VERSION


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def verified_archive(data: bytes, expected: str) -> bytes:
    """Return the bytes only if they match the pin."""
    if len(data) > MAX_ARCHIVE_BYTES:
        raise ScanError("the gitleaks archive is larger than the cap; refusing it")
    if sha256_hex(data) != expected:
        raise ScanError("the gitleaks archive does not match the pinned sha256; refusing to run it")
    return data


def extract_binary(archive: bytes, asset: str) -> bytes:
    """Read the one `gitleaks` member out of a verified archive, never touching any other path."""
    wanted = "gitleaks.exe" if asset.endswith(".zip") else "gitleaks"
    if asset.endswith(".zip"):
        with zipfile.ZipFile(io.BytesIO(archive)) as zf:
            info = next((i for i in zf.infolist() if i.filename == wanted), None)
            if info is None or info.file_size > MAX_BINARY_BYTES:
                raise ScanError("the archive has no usable gitleaks binary")
            return zf.read(info)
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tf:
        member = next((m for m in tf.getmembers() if m.name == wanted and m.isfile()), None)
        if member is None or member.size > MAX_BINARY_BYTES:
            raise ScanError("the archive has no usable gitleaks binary")
        handle = tf.extractfile(member)
        if handle is None:
            raise ScanError("the archive has no usable gitleaks binary")
        return handle.read()


def download(url: str) -> bytes:
    if not url.startswith("https://"):
        raise ScanError("refusing a non-https download")
    req = urllib.request.Request(url, headers={"User-Agent": "goblin-secret-scan"})  # noqa: S310
    try:
        with urllib.request.urlopen(req, timeout=DOWNLOAD_TIMEOUT) as resp:  # noqa: S310
            data = resp.read(MAX_ARCHIVE_BYTES + 1)
    except OSError as exc:
        raise OfflineError(f"could not download gitleaks: {exc.__class__.__name__}") from exc
    return data


class OfflineError(ScanError):
    pass


def ensure_binary(cache: Path, system: str | None = None, machine: str | None = None) -> Path:
    asset, expected = pin_for(system, machine)
    exe = cache / ("gitleaks.exe" if asset.endswith(".zip") else "gitleaks")
    archive_path = cache / asset
    if exe.is_file() and archive_path.is_file():
        # The cached archive is re-hashed every run; a swapped binary next to it is replaced.
        try:
            verified_archive(archive_path.read_bytes(), expected)
            if sha256_hex(exe.read_bytes()) == sha256_hex(extract_binary(archive_path.read_bytes(), asset)):
                return exe
        except ScanError:
            pass
    cache.mkdir(parents=True, exist_ok=True)
    data = verified_archive(download(f"{BASE_URL}/{asset}"), expected)
    binary = extract_binary(data, asset)
    archive_path.write_bytes(data)
    tmp = exe.with_name(exe.name + ".part")
    tmp.write_bytes(binary)
    tmp.chmod(0o755)
    os.replace(tmp, exe)
    return exe


def findings_summary(report_json: str) -> list[str]:
    """One `rule file:line` line per finding. The matched text and the secret are never included."""
    try:
        items = json.loads(report_json or "[]")
    except json.JSONDecodeError as exc:
        raise ScanError("the gitleaks report is not valid JSON") from exc
    if not isinstance(items, list):
        raise ScanError("the gitleaks report is not a list")
    lines = []
    for item in items:
        if not isinstance(item, dict):
            continue
        rule = str(item.get("RuleID", "?"))
        path = str(item.get("File", "?"))
        line = str(item.get("StartLine", "?"))
        lines.append(f"{rule} {path}:{line}")
    return lines


# Used when the project has no .gitleaks.toml: the default rules plus one narrow exception. The installer's record,
# .goblin/install.json, pairs file names such as secret_scan.py with sha256 digests, which the generic-api-key rule
# reads as a key. Only a 64-hex-digit value in that one file is allowed, so any other text there is still scanned.
BUILTIN_CONFIG = r"""
[extend]
useDefault = true

[[allowlists]]
description = "sha256 digests in the GOBLIN install record"
condition = "AND"
paths = ['''(^|/)\.goblin/install\.json$''']
regexes = ['''\b[0-9a-f]{64}\b''']
"""


def build_argv(exe: Path, mode: str, report: Path, config: Path | None) -> list[str]:
    argv = [str(exe), "git"]
    if mode == "staged":
        argv += ["--pre-commit", "--staged"]
    argv += ["--redact", "--no-banner", "--no-color", "--report-format", "json", "--report-path", str(report)]
    if config is not None:
        argv += ["--config", str(config)]
    return argv


def repo_root() -> Path:
    out = subprocess.run(  # noqa: S603
        ["git", "rev-parse", "--show-toplevel"],  # noqa: S607
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if out.returncode != 0:
        raise ScanError("not inside a git repository")
    return Path(out.stdout.strip())


def scan(mode: str, strict: bool) -> int:
    root = repo_root()
    try:
        exe = ensure_binary(cache_dir())
    except OfflineError as exc:
        if strict or mode != "staged":
            print(f"secret-scan: {exc}. The scan did not run.", file=sys.stderr)
            return 1
        print(f"secret-scan: {exc}. The staged changes were NOT scanned; CI still scans.", file=sys.stderr)
        return 0
    except ScanError as exc:
        if not strict and "no pinned gitleaks" in str(exc) and mode == "staged":
            print(f"secret-scan: {exc}; scan skipped. CI still scans.", file=sys.stderr)
            return 0
        print(f"secret-scan: {exc}.", file=sys.stderr)
        return 1
    project_config = root / ".gitleaks.toml"
    with tempfile.TemporaryDirectory() as tmp:
        report = Path(tmp) / "report.json"
        if project_config.is_file():
            config = project_config  # the project's own rules win; it must allow the install record itself
        else:
            config = Path(tmp) / "gitleaks.toml"
            config.write_text(BUILTIN_CONFIG, encoding="utf-8")
        argv = build_argv(exe, mode, report, config)
        try:
            done = subprocess.run(  # noqa: S603
                argv, cwd=root, capture_output=True, text=True, timeout=SCAN_TIMEOUT, check=False
            )
        except subprocess.TimeoutExpired:
            print("secret-scan: gitleaks timed out; the changes were not scanned.", file=sys.stderr)
            return 1
        text = report.read_text(encoding="utf-8") if report.is_file() else ""
    if done.returncode == 0:
        return 0
    if done.returncode == 1 and text.strip():
        try:
            found = findings_summary(text)
        except ScanError as exc:
            print(f"secret-scan: {exc}.", file=sys.stderr)
            return 1
        if found:
            print(
                "secret-scan: what looks like a secret was found (rule file:line; the text is not shown):",
                file=sys.stderr,
            )
            for line in found:
                print(f"  {line}", file=sys.stderr)
            print(
                "secret-scan: remove it and rotate it if it was ever pushed. A false positive goes in .gitleaks.toml.",
                file=sys.stderr,
            )
            return 1
    print(f"secret-scan: gitleaks failed (exit {done.returncode}); the changes were not scanned.", file=sys.stderr)
    return 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Scan for secrets with a pinned gitleaks.")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--staged", action="store_true", help="scan the staged changes")
    group.add_argument("--history", action="store_true", help="scan the whole git history")
    parser.add_argument("--strict", action="store_true", help="fail instead of skipping when gitleaks is unavailable")
    parser.add_argument("--dry-run", action="store_true", help="show the pin and cache path; download and run nothing")
    args = parser.parse_args(argv)
    mode = "staged" if args.staged else "history"
    if args.dry_run:
        try:
            asset, expected = pin_for()
        except ScanError as exc:
            print(f"secret-scan (dry run): {exc}")
            return 0
        print(f"secret-scan (dry run): mode={mode} asset={asset} sha256={expected} cache={cache_dir()}")
        return 0
    try:
        return scan(mode, args.strict)
    except ScanError as exc:
        print(f"secret-scan: {exc}.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
