#!/usr/bin/env bash
set -euo pipefail

# Supply a guard-only worktree based on the production commit and the M2 worktree.
proof=${1:?production proof worktree required}
candidate=${2:?M2 candidate worktree required}
: "${CARGO_TARGET_DIR:?set the shared Cargo target directory}"
production_decoder_version=$(sed -n 's/^version = "\([^"]*\)"$/\1/p' "$proof/OIRAN/live-probe/Cargo.toml")
test -n "$production_decoder_version"
grep -Fqx "const AGGREGATE_EVENT_DECODER_VERSION: &str = \"$production_decoder_version\";" \
    "$candidate/OIRAN/live-probe/src/lib.rs"
root=$(mktemp -d)
trap 'rm -rf -- "$root"' EXIT
export OIRAN_M2_INVARIANCE_ROOT="$root"
guard=tests::m2::single_probe_without_config_is_byte_identical

unset OIRAN_M2_BASELINE
if cargo test --locked --manifest-path "$proof/OIRAN/Cargo.toml" -p oiran-api --lib "$guard" -- --exact --nocapture >"$root/proof.log" 2>&1; then
    cat "$root/proof.log"
    echo "Expected the production proof to reject the configuration assertion" >&2
    exit 1
fi
python3 - "$root" <<'PY'
import json
import re
import sys
from pathlib import Path

root = Path(sys.argv[1])
log = (root / "proof.log").read_text()
assert "configured mode must read its file" in log, log
matches = re.findall(r"^M2_INVARIANCE fragments=(\[.*\]) callflows=(\[.*\])$", log, re.M)
assert len(matches) == 1, "expected a single production fingerprint"
fragments, callflows = map(json.loads, matches[0])
(root / "expected.json").write_text(json.dumps({"fragments": fragments, "callflows": callflows}))
PY
OIRAN_M2_BASELINE="$root/expected.json" cargo test --locked --manifest-path "$candidate/OIRAN/Cargo.toml" -p oiran-api --lib "$guard" -- --exact 2>&1 | tee "$root/candidate.log"
grep -Fq 'test result: ok. 1 passed;' "$root/candidate.log"
