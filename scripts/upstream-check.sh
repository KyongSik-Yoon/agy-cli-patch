#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BASELINE_JSON="$ROOT_DIR/scripts/upstream-baseline.json"
RELEASES_URL="${AGY_RELEASES_URL:-https://antigravity.google/api/releases.json}"

MODE_JSON=0
MODE_GH_OUTPUT=0
MODE_EXIT_CODE=0
LOCAL_ONLY=0

for arg in "$@"; do
  case "$arg" in
    --json) MODE_JSON=1 ;;
    --github-output) MODE_GH_OUTPUT=1 ;;
    --exit-code) MODE_EXIT_CODE=1 ;;
    --local-only) LOCAL_ONLY=1 ;;
    -h|--help)
      cat <<'EOF'
Usage: ./scripts/upstream-check.sh [--json] [--github-output] [--exit-code] [--local-only]

Checks the latest Antigravity CLI (agy) version against scripts/upstream-baseline.json.
Uses the official releases JSON endpoint (with mise / local agy binary fallback).

Options:
  --json           Print machine-readable JSON output
  --github-output  Append outputs to $GITHUB_OUTPUT (for GitHub Actions)
  --exit-code      Exit with code 10 if a newer agy version is available, 0 otherwise
  --local-only     Compare only against the locally installed agy binary (no network)
EOF
      exit 0
      ;;
    *)
      echo "Unknown option: $arg" >&2
      exit 2
      ;;
  esac
done

exec python3 - "$BASELINE_JSON" "$RELEASES_URL" "$MODE_JSON" "$MODE_GH_OUTPUT" "$MODE_EXIT_CODE" "$LOCAL_ONLY" <<'PY'
import json
import os
import re
import shutil
import subprocess
import sys
import urllib.request

baseline_json, releases_url, mode_json, mode_gh_output, mode_exit_code, local_only = sys.argv[1:]
mode_json = mode_json == "1"
mode_gh_output = mode_gh_output == "1"
mode_exit_code = mode_exit_code == "1"
local_only = local_only == "1"

def parse_ver(v: str):
    parts = [int(x) for x in re.split(r"[^0-9]+", v.strip()) if x]
    return tuple(parts) if parts else (0,)

def read_baseline_version():
    if os.path.exists(baseline_json):
        try:
            d = json.load(open(baseline_json, "r", encoding="utf-8"))
            if d.get("verified_agy_version"):
                return str(d["verified_agy_version"])
        except Exception:
            pass
    return "0.0.0"

def detect_local_agy():
    agy = shutil.which("agy")
    if not agy:
        return ""
    try:
        out = subprocess.check_output([agy, "--version"], stderr=subprocess.STDOUT, text=True, timeout=5).strip()
        m = re.search(r'(\d+\.\d+\.\d+)', out)
        return m.group(1) if m else ""
    except Exception:
        return ""

def fetch_latest_from_api():
    req = urllib.request.Request(releases_url, headers={"User-Agent": "agy-cli-patch-upstream-check"})
    with urllib.request.urlopen(req, timeout=15) as resp:
        raw = resp.read().decode("utf-8", "replace")
    data = json.loads(raw)
    versions = []
    def collect(node):
        if isinstance(node, dict):
            for k in ("version", "tag_name", "latest", "latest_version"):
                v = node.get(k)
                if isinstance(v, str):
                    m = re.search(r'(\d+\.\d+\.\d+)', v)
                    if m:
                        versions.append(m.group(1))
            for v in node.values():
                collect(v)
        elif isinstance(node, list):
            for item in node:
                collect(item)
    collect(data)
    if not versions:
        raise RuntimeError("No semver version found in releases JSON")
    versions.sort(key=parse_ver)
    return versions[-1]

def fetch_latest_from_mise():
    if not shutil.which("mise"):
        return ""
    try:
        out = subprocess.check_output(["mise", "ls-remote", "agy"], stderr=subprocess.DEVNULL, text=True, timeout=15)
        vers = [m.group(1) for m in re.finditer(r'\b(\d+\.\d+\.\d+)\b', out)]
        if vers:
            vers.sort(key=parse_ver)
            return vers[-1]
    except Exception:
        pass
    return ""

current_ver = read_baseline_version()
local_ver = detect_local_agy()
latest_ver = ""
source = ""

if not local_only:
    try:
        latest_ver = fetch_latest_from_api()
        source = "releases_api"
    except Exception as e:
        print(f"[WARN] releases API check failed ({e}); trying mise/local fallback", file=sys.stderr)
        latest_ver = fetch_latest_from_mise()
        if latest_ver:
            source = "mise_remote"

if not latest_ver:
    latest_ver = local_ver
    source = "local_binary"

if not latest_ver:
    print("[ERROR] Could not determine latest agy version from API, mise, or local binary", file=sys.stderr)
    sys.exit(1)

update_available = parse_ver(latest_ver) > parse_ver(current_ver)

result = {
    "baseline_version": current_ver,
    "latest_version": latest_ver,
    "local_version": local_ver,
    "source": source,
    "update_available": update_available,
}

if mode_gh_output:
    gh_out = os.environ.get("GITHUB_OUTPUT")
    lines = [
        f"baseline_version={current_ver}",
        f"latest_version={latest_ver}",
        f"source={source}",
        f"update_available={'true' if update_available else 'false'}",
    ]
    if gh_out:
        with open(gh_out, "a", encoding="utf-8") as f:
            for ln in lines:
                f.write(ln + "\n")
    else:
        for ln in lines:
            print(ln)

if mode_json:
    print(json.dumps(result, ensure_ascii=False, indent=2))
elif not mode_gh_output:
    state = "UPDATE AVAILABLE" if update_available else "UP TO DATE"
    print(f"[{state}] baseline={current_ver} latest={latest_ver} source={source}")
    if update_available:
        print("  next: ./scripts/upstream-verify.sh")

if mode_exit_code and update_available:
    sys.exit(10)
PY
