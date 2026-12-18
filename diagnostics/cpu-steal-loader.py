#!/usr/bin/env python3
"""Run the verified CPU diagnostic from one exact server-tools/main commit."""

import hashlib
from http.client import HTTPException
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from urllib.request import HTTPRedirectHandler, Request, build_opener


REPOSITORY = "InkoParadox/server-tools"
MAIN = f"https://api.github.com/repos/{REPOSITORY}/git/ref/heads/main"
RAW = f"https://raw.githubusercontent.com/{REPOSITORY}"
SCRIPT = "diagnostics/cpu-steal.sh"
SUMS = "SHA256SUMS"


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def fetch(url, limit):
    request = Request(url, headers={"User-Agent": "server-tools-cpu-steal-loader"})
    with build_opener(NoRedirect()).open(request, timeout=20) as response:
        data = response.read(limit + 1)
        if len(data) > limit:
            raise ValueError("download exceeds size limit")
        length = response.headers.get("Content-Length")
        if length is not None and int(length) != len(data):
            raise ValueError("incomplete download")
    return data


def report(label, color, message):
    print(f"\033[{color}m{label}\033[0m {message}", file=sys.stderr, flush=True)


def run():
    ref = json.loads(fetch(MAIN, 64 * 1024))
    if not isinstance(ref, dict) or ref.get("ref") != "refs/heads/main":
        raise ValueError("expected refs/heads/main")
    commit_data = ref.get("object")
    if not isinstance(commit_data, dict) or commit_data.get("type") != "commit":
        raise ValueError("main does not reference a commit")
    commit = commit_data.get("sha")
    if not isinstance(commit, str) or not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError("invalid main commit SHA")

    base = f"{RAW}/{commit}"
    script = fetch(f"{base}/{SCRIPT}", 1024 * 1024)
    manifest = fetch(f"{base}/{SUMS}", 64 * 1024).decode("ascii")
    entry = re.compile(rf"([0-9a-fA-F]{{64}}) [ *]{re.escape(SCRIPT)}")
    expected = []
    for line in manifest.splitlines():
        match = entry.fullmatch(line)
        if match:
            expected.append(match[1].lower())
    if len(expected) != 1:
        raise ValueError(f"expected one SHA-256 entry for {SCRIPT}")
    digest = hashlib.sha256(script).hexdigest()
    if digest != expected[0]:
        raise ValueError(f"{SCRIPT} SHA-256 mismatch")

    with tempfile.TemporaryDirectory(prefix="server-tools-cpu-") as folder:
        path = Path(folder) / Path(SCRIPT).name
        path.write_bytes(script)
        subprocess.run(["bash", "-n", str(path)], check=True)
        report("VERIFIED", "1;92", f"commit={commit} SHA256={digest}")
        return subprocess.run(["bash", str(path)], check=False).returncode


def main():
    try:
        return run()
    except (OSError, HTTPException, ValueError, subprocess.CalledProcessError) as error:
        report("STOP", "0;31", str(error))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
