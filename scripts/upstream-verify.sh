#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BASELINE_PUBLIC_JSON="$ROOT_DIR/scripts/upstream-baseline.json"
CACHE_DIR="${AGY_UPSTREAM_CACHE_DIR:-$HOME/.cache/agy-cli-patch/upstream-baselines}"

BIN_PATH=""
BASE_VERSION=""
REPORT_PATH=""
SAVE_BASELINE=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --bin)
      BIN_PATH="${2:-}"
      shift 2
      ;;
    --base)
      BASE_VERSION="${2:-}"
      shift 2
      ;;
    --report)
      REPORT_PATH="${2:-}"
      shift 2
      ;;
    --init-baseline|--save-baseline)
      SAVE_BASELINE=1
      shift
      ;;
    -h|--help)
      cat <<'EOF'
Usage: ./scripts/upstream-verify.sh [options]

Runs agy-cli-patch --doctor and --dry-run against the target agy binary without writing to it,
stores detailed local diagnostics (offsets/doctor log) under ~/.cache/agy-cli-patch/upstream-baselines/<ver>/,
compares patch compatibility against the previous baseline, and prints a Markdown report.

Options:
  --bin <path>         Path to agy/antigravity binary (auto-detected if omitted)
  --base <version>     Compare against a specific cached baseline version
  --report <path>      Also write the Markdown report to <path>
  --save-baseline      Update scripts/upstream-baseline.json (safe public metadata only, no raw offsets)
  --init-baseline      Alias for --save-baseline
EOF
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

PATCHER="$ROOT_DIR/target/release/agy-cli-patch"
if [[ ! -x "$PATCHER" ]]; then
  echo "[1/2] Building agy-cli-patch (release)..." >&2
  cargo build --release --manifest-path "$ROOT_DIR/Cargo.toml" >/dev/null
fi

mkdir -p "$CACHE_DIR"

DOCTOR_ARGS=("--doctor")
DRY_ARGS=("-p" "all,patch-info" "--dry-run")
if [[ -n "$BIN_PATH" ]]; then
  DOCTOR_ARGS=("--bin" "$BIN_PATH" "--doctor")
  DRY_ARGS=("--bin" "$BIN_PATH" "-p" "all,patch-info" "--dry-run")
fi

echo "[2/2] Running non-destructive --doctor and --dry-run verification..." >&2
set +e
DOCTOR_OUT="$("$PATCHER" "${DOCTOR_ARGS[@]}" 2>&1)"
DOCTOR_RC=$?
DRY_OUT="$("$PATCHER" "${DRY_ARGS[@]}" 2>&1)"
DRY_RC=$?
set -e

python3 - "$ROOT_DIR" "$CACHE_DIR" "$BASELINE_PUBLIC_JSON" "$BASE_VERSION" "$REPORT_PATH" "$SAVE_BASELINE" "$DOCTOR_RC" "$DRY_RC" "$DOCTOR_OUT" "$DRY_OUT" <<'PY'
import json
import os
import platform
import re
import sys
from datetime import datetime, timezone

(
    root_dir,
    cache_dir,
    public_json_path,
    base_version_arg,
    report_path,
    save_baseline_str,
    doctor_rc_str,
    dry_rc_str,
    doctor_out,
    dry_out,
) = sys.argv[1:]
save_baseline = save_baseline_str == "1"
doctor_rc = int(doctor_rc_str)
dry_rc = int(dry_rc_str)

# Read patcher version from Cargo.toml
patcher_ver = "unknown"
cargo_toml = os.path.join(root_dir, "Cargo.toml")
if os.path.exists(cargo_toml):
    m = re.search(r'^version\s*=\s*"([^"]+)"', open(cargo_toml, "r", encoding="utf-8").read(), re.M)
    if m:
        patcher_ver = m.group(1)

# Parse doctor output (strip ANSI codes just in case)
clean_doc = re.sub(r'\x1b\[[0-9;]*m', '', doctor_out)
clean_dry = re.sub(r'\x1b\[[0-9;]*m', '', dry_out)

ver_m = re.search(r'\(버전\s+([0-9]+\.[0-9]+\.[0-9]+[^)]*)\)', clean_doc)
agy_ver = ver_m.group(1).strip() if ver_m else "unknown"

fmt_m = re.search(r'패치 진단 \(([^)]+)\)', clean_doc)
bin_format = fmt_m.group(1).strip() if fmt_m else f"{platform.system()}/{platform.machine()}"

patches = {}
for m in re.finditer(r'^\s*-\s*\[([a-z0-9-]+)\]\s+(.+)$', clean_doc, re.M):
    pid = m.group(1)
    status_raw = m.group(2).strip()
    # "필요 없음": agy 가 스스로 고쳐 적용하지 않는 패치 (실패 아님)
    ok = status_raw.startswith(("적용 가능", "필요 없음"))
    patches[pid] = {
        "ok": ok,
        "status": "ok" if ok else "failed",
        "detail": status_raw,
    }

total = len(patches)
ok_count = sum(1 for v in patches.values() if v["ok"])
failed_ids = sorted(k for k, v in patches.items() if not v["ok"])

# Save detailed diagnostics (including offsets) ONLY to untracked local cache
snap_dir = os.path.join(cache_dir, agy_ver)
os.makedirs(snap_dir, exist_ok=True)
with open(os.path.join(snap_dir, "doctor.txt"), "w", encoding="utf-8") as f:
    f.write(clean_doc)
with open(os.path.join(snap_dir, "dry-run.txt"), "w", encoding="utf-8") as f:
    f.write(clean_dry)
with open(os.path.join(snap_dir, "patches.json"), "w", encoding="utf-8") as f:
    json.dump(patches, f, ensure_ascii=False, indent=2, sort_keys=True)

# Safe public baseline (NO raw offsets or private local paths)
public_meta = {
    "patcher_version": patcher_ver,
    "verified_agy_version": agy_ver,
    "binary_format": bin_format,
    "patches_total": total,
    "patches_ok": ok_count,
    "failed_patches": failed_ids,
    "patch_ids": sorted(patches.keys()),
    "dry_run_ok": dry_rc == 0,
    "updated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
}
with open(os.path.join(snap_dir, "meta.json"), "w", encoding="utf-8") as f:
    json.dump(public_meta, f, ensure_ascii=False, indent=2)

def parse_ver(v: str):
    parts = [int(x) for x in re.split(r"[^0-9]+", v) if x]
    return tuple(parts) if parts else (0,)

base_ver = base_version_arg.strip()
if not base_ver and os.path.exists(public_json_path):
    try:
        prev_pub = json.load(open(public_json_path, "r", encoding="utf-8"))
        cand = str(prev_pub.get("verified_agy_version") or "")
        if cand and cand != agy_ver and os.path.isdir(os.path.join(cache_dir, cand)):
            base_ver = cand
    except Exception:
        pass
if not base_ver:
    cached = [
        d for d in os.listdir(cache_dir)
        if d != agy_ver and os.path.isdir(os.path.join(cache_dir, d)) and os.path.exists(os.path.join(cache_dir, d, "patches.json"))
    ]
    if cached:
        cached.sort(key=parse_ver)
        base_ver = cached[-1]

lines = []
lines.append(f"# agy-cli-patch Upstream Compatibility Report (`agy {agy_ver}`)")
lines.append("")
lines.append(f"- **Patcher Version**: `v{patcher_ver}`")
lines.append(f"- **Target `agy` Version**: `{agy_ver}` (`{bin_format}`)")
lines.append(f"- **Doctor Result**: `{ok_count}/{total}` applicable (exit={doctor_rc}), `--dry-run` exit={dry_rc}")
lines.append(f"- **Local Snapshot**: `{snap_dir}`")
lines.append("")

if failed_ids:
    lines.append("## Regressed / Unmatched Patches")
    lines.append("")
    for pid in failed_ids:
        lines.append(f"- `{pid}`: {patches[pid]['detail']}")
    lines.append("")

if not base_ver or not os.path.isdir(os.path.join(cache_dir, base_ver)):
    lines.append("## Baseline Initialized")
    lines.append("")
    lines.append(f"Saved `agy {agy_ver}` ({ok_count}/{total} patches applicable) as the initial local baseline.")
else:
    prev_patches = json.load(open(os.path.join(cache_dir, base_ver, "patches.json"), "r", encoding="utf-8"))
    lines.append(f"## Diff vs Baseline `agy {base_ver}`")
    lines.append("")
    changes = []
    for pid in sorted(set(prev_patches.keys()) | set(patches.keys())):
        old_ok = prev_patches.get(pid, {}).get("ok")
        new_ok = patches.get(pid, {}).get("ok")
        if old_ok != new_ok:
            changes.append(f"- `{pid}`: `{old_ok}` -> `{new_ok}` ({patches.get(pid, {}).get('detail', 'removed')})")
    if changes:
        lines.extend(changes)
    else:
        lines.append("- No compatibility regressions detected across all tracked patches.")
lines.append("")

if save_baseline:
    with open(public_json_path, "w", encoding="utf-8") as f:
        json.dump(public_meta, f, ensure_ascii=False, indent=2)
        f.write("\n")
    lines.append(f"> Updated public baseline metadata: `{public_json_path}`")

report_text = "\n".join(lines) + "\n"
with open(os.path.join(cache_dir, f"report-{agy_ver}.md"), "w", encoding="utf-8") as f:
    f.write(report_text)
if report_path:
    with open(report_path, "w", encoding="utf-8") as f:
        f.write(report_text)

print(report_text, end="")
if doctor_rc != 0 or ok_count < total:
    sys.exit(1)
PY
