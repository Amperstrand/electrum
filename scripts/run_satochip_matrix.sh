#!/usr/bin/env bash
# Run the Satochip test suites against emulated applet versions, one after the other.
#
# Each version starts with a new simulator JVM, a factory-fresh card, and gets:
#   1. the user stories, Story 0 to 3, observed, with storyboards;
#   2. the integration suite, destructive tests included, again on a fresh card.
# The tests only ever see the emulated card: the runner stops if a reader other
# than the emulator's is visible.
#
# Usage:
#   scripts/run_satochip_matrix.sh                      every version with classes
#   scripts/run_satochip_matrix.sh v0.14-0.2 0.9-0.1    only these versions
#   scripts/run_satochip_matrix.sh --skip-stories ...   or --skip-integration ...
#   scripts/run_satochip_matrix.sh --outdir DIR ...     default /tmp/electrum-satochip-matrix/<time>
#
# Needs SATOCHIP_PYTHON, the venv's python, and what satochip_sim.sh needs
# (SATOCHIP_SIM_SSH); the pipeline is brought up if it is not running.
# Per version in <outdir>/<version>/: stories.{log,xml}, integration.{log,xml},
# storyboards/.  <outdir>/summary.txt holds the table of all of them.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SIM="$HERE/satochip_sim.sh"
TESTS="electrum/plugins/satochip/tests"
OUT="${SATOCHIP_MATRIX_OUTDIR:-/tmp/electrum-satochip-matrix/$(date +%Y%m%d_%H%M%S)}"
RUN_STORIES=1
RUN_INTEGRATION=1
VERSIONS=()
while [ $# -gt 0 ]; do
    case "$1" in
        --skip-stories) RUN_STORIES=0 ;;
        --skip-integration) RUN_INTEGRATION=0 ;;
        --outdir) OUT="${2:?--outdir needs a directory}"; shift ;;
        -h|--help)
            sed -n '2,20p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
            exit 0 ;;
        -*) echo "run_satochip_matrix: unknown option $1" >&2; exit 2 ;;
        *) VERSIONS+=("$1") ;;
    esac
    shift
done
[ -n "${SATOCHIP_PYTHON:-}" ] || { echo "run_satochip_matrix: set SATOCHIP_PYTHON to the venv's python" >&2; exit 2; }
[ ${#VERSIONS[@]} -gt 0 ] || mapfile -t VERSIONS < <("$SIM" versions)

cd "$HERE/.."
"$SIM" env >/dev/null 2>&1 || "$SIM" up v0.16-0.1 >/dev/null
eval "$("$SIM" env)"
export PCSCLITE_CSOCK_NAME
"$SATOCHIP_PYTHON" - <<'PY' || { echo "run_satochip_matrix: refusing to run" >&2; exit 1; }
from smartcard.System import readers
others = [str(r) for r in readers() if not str(r).startswith("SatochipSim")]
if others:
    raise SystemExit("readers other than the emulator's are visible: %s" % others)
PY

mkdir -p "$OUT"
log() { echo "run_satochip_matrix: $*"; }
# A fresh card: the applet is installed again; the tests start once a reader
# has it back.
wait_for_new_card() {
    "$SIM" fresh > /dev/null
    for _ in $(seq 1 60); do
        if env "PCSCLITE_CSOCK_NAME=$PCSCLITE_CSOCK_NAME" "$SATOCHIP_PYTHON" - <<'CARD' 2>/dev/null
from smartcard.System import readers
for reader in readers():
    try:
        reader.createConnection().connect()
        raise SystemExit(0)
    except Exception:
        pass
raise SystemExit(1)
CARD
        then
            return 0
        fi
        sleep 0.5
    done
    log "no card came back after 30 s"
}
log "results in $OUT"

for v in "${VERSIONS[@]}"; do
    d="$OUT/$v"
    rm -rf "$d"
    mkdir -p "$d"
    log "=== applet $v"
    if ! "$SIM" switch "$v" > "$d/sim.log" 2>&1; then
        log "$v: simulator did not start (see $d/sim.log)"
        continue
    fi
    common=("PCSCLITE_CSOCK_NAME=$PCSCLITE_CSOCK_NAME" "SATOCHIP_SIM_CONTROL=$SATOCHIP_SIM_CONTROL"
            QT_QPA_PLATFORM=offscreen "PYTHONPATH=$PWD")
    if [ "$RUN_STORIES" = 1 ]; then
        env "${common[@]}" SATOCHIP_OBSERVE_GUI=1 "SATOCHIP_ARTIFACT_DIR=$d/storyboards" \
            "$SATOCHIP_PYTHON" -m pytest -q --tb=short -p no:cacheprovider -rfEs \
            --run-user-stories --allow-destructive-card-tests \
            --junitxml="$d/stories.xml" "$TESTS/test_satochip_user_stories.py" \
            > "$d/stories.log" 2>&1 || log "$v: stories failed (see $d/stories.log)"
    fi
    if [ "$RUN_INTEGRATION" = 1 ]; then
        wait_for_new_card    # a fresh card for the suite
        env "${common[@]}" "$SATOCHIP_PYTHON" -m pytest -q --tb=short -p no:cacheprovider -rfEs \
            --allow-destructive-card-tests \
            --junitxml="$d/integration.xml" "$TESTS/test_satochip_integration.py" \
            > "$d/integration.log" 2>&1 || log "$v: integration suite failed (see $d/integration.log)"
    fi
done

"$SATOCHIP_PYTHON" - "$OUT" <<'PY' > "$OUT/summary.txt"
"""One table: per applet version the stories and the integration suite."""
import pathlib
import sys
import xml.etree.ElementTree as ET

out = pathlib.Path(sys.argv[1])
print("applet      | stories (pass/fail/skip) | integration (pass/fail/skip) | failed tests")
for d in sorted(out.iterdir(), key=lambda p: [int(x) if x.isdigit() else x for x in p.name.replace("-v", "-0.").split("-")]):
    if not d.is_dir():
        continue
    cells, failed = [], []
    for suite in ("stories", "integration"):
        xml = d / (suite + ".xml")
        if not xml.exists():
            cells.append("-")
            continue
        cases = ET.parse(xml).getroot().iter("testcase")
        passed = failed_n = skipped = 0
        for case in cases:
            if case.find("failure") is not None or case.find("error") is not None:
                failed_n += 1
                node = case.find("failure")
                if node is None:
                    node = case.find("error")
                failed.append("%s.%s: %s" % (suite, case.get("name"), (node.get("message") or "").splitlines()[0][:110]))
            elif case.find("skipped") is not None:
                skipped += 1
            else:
                passed += 1
        cells.append("%d/%d/%d" % (passed, failed_n, skipped))
    print("%-11s | %-25s | %s" % (d.name, cells[0], cells[1]))
    for line in failed:
        print("            | %s" % line)
PY
cat "$OUT/summary.txt"
