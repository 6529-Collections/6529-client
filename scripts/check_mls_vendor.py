#!/usr/bin/env python3
"""Checks vendored code against its public source, byte for byte.

Reads every vendor/*.pin (the MLS device, the web's encrypted-media code),
fetches the source tree at each pinned commit from the GitHub API (no clone),
and compares git blob ids with the local files.
A pinned directory must match exactly: no file missing, added or changed.
Uses GITHUB_TOKEN when set (rate limits). Exit 0 on a match, 1 otherwise.
"""
import glob
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def fetch_json(req, waits=(5, 15, 30)):
    """GETs JSON. An upstream outage (5xx, 429, a network error or timeout:
    large recursive trees sometimes answer 503/504) is retried after each wait;
    any other answer, such as a 404 for a wrong pin, fails at once."""
    for wait in (*waits, None):
        try:
            return json.load(urllib.request.urlopen(req, timeout=60))
        except urllib.error.HTTPError as e:
            if wait is None or (e.code < 500 and e.code != 429):
                raise
            reason = f"HTTP {e.code}"
        except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
            if wait is None:
                raise
            reason = type(e).__name__
        print(f"{reason} from the GitHub API; retrying in {wait}s", file=sys.stderr)
        time.sleep(wait)


def blob_id(path):
    out = subprocess.run(["git", "hash-object", path], cwd=ROOT, capture_output=True, text=True, check=True)
    return out.stdout.strip()


def check(pin_path):
    pin = {"dir": [], "file": []}
    for line in open(pin_path, encoding="utf-8"):
        parts = line.split()
        if not parts or parts[0].startswith("#"):
            continue
        if parts[0] in ("repo", "commit"):
            pin[parts[0]] = parts[1]
        else:
            pin[parts[0]].append((parts[1], parts[2]))
    url = f"https://api.github.com/repos/{pin['repo']}/git/trees/{pin['commit']}?recursive=1"
    req = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json", "User-Agent": "6529-client"})
    if os.environ.get("GITHUB_TOKEN"):
        req.add_header("Authorization", f"Bearer {os.environ['GITHUB_TOKEN']}")
    tree = fetch_json(req)
    if tree.get("truncated"):
        print("the source tree listing was truncated", file=sys.stderr)
        return 1
    blobs = {e["path"]: e["sha"] for e in tree["tree"] if e["type"] == "blob"}
    problems = []
    for src, dst in pin["file"]:
        if src not in blobs:
            problems.append(f"{src}: not in the source")
        elif blob_id(dst) != blobs[src]:
            problems.append(f"{dst}: differs from {src}")
    for src, dst in pin["dir"]:
        want = {p[len(src) + 1:]: s for p, s in blobs.items() if p.startswith(src + "/")}
        have = {}
        for base, _, files in os.walk(os.path.join(ROOT, dst)):
            for f in files:
                rel = os.path.relpath(os.path.join(base, f), os.path.join(ROOT, dst)).replace(os.sep, "/")
                have[rel] = blob_id(os.path.join(dst, rel))
        for rel in sorted(set(want) | set(have)):
            if rel not in have:
                problems.append(f"{dst}/{rel}: missing")
            elif rel not in want:
                problems.append(f"{dst}/{rel}: not in the source")
            elif have[rel] != want[rel]:
                problems.append(f"{dst}/{rel}: differs")
    name = os.path.basename(pin_path)
    if problems:
        print(f"{name}: vendored files drifted from their source:", *problems, sep="\n  ")
        return 1
    print(f"{name}: matches {pin['repo']}@{pin['commit'][:12]} ({len(blobs)} source blobs checked against)")
    return 0


def main():
    pins = sorted(glob.glob(os.path.join(ROOT, "vendor", "*.pin")))
    if not pins:
        print("no vendor/*.pin files", file=sys.stderr)
        return 1
    return max(check(p) for p in pins)


if __name__ == "__main__":
    sys.exit(main())
