#!/usr/bin/env bash
#
# Run the Satochip user stories and build a storyboard for each one:
# captioned screenshots, storyboard.html, and (needs ffmpeg) storyboard.mp4/.gif.
#
# Usage:
#   ./scripts/run_user_stories_visual.sh [OPTIONS] [EXTRA_PYTEST_ARGS...]
#
# Options:
#   --real        Run against the card behind PCSCLITE_CSOCK_NAME instead of a
#                 mock card.  Goes through the safety gate below.
#   --no-video    Screenshots and storyboard.html only, no mp4/gif.
#   --list        Only list the readers seen through the socket and exit.
#   --help        Show this help.
#
# Default (mock) needs no card, reader, pcscd or simulator; the stories walk the
# whole lifecycle (factory reset -> setup -> PIN block -> PUK recovery) on a
# software card that also plays the card removals.
#
# Safety gate for --real:
#   - PCSCLITE_CSOCK_NAME must be set by the caller and exist.  It is never
#     auto-detected here.
#   - The readers seen through that socket are listed, and the run stops if one
#     matches SATOCHIP_FORBID_READER (default: "Gemalto").
#   The stories are destructive: they reset the card and exhaust its PIN.
#
# Environment:
#   PYTHON                 Python interpreter with the test dependencies.
#   SATOCHIP_ARTIFACT_DIR  Where to put the run directory (default /tmp/satochip_storyboards).
#   SATOCHIP_FORBID_READER Reader name pattern that must be absent in --real mode.
#   SATOCHIP_ASSUME_FACTORY_RESET=1
#                          (for --real) accept an already factory-fresh card as the
#                          result of Story 0 instead of resetting it.
#
# Needs no X server: frames are renders of the Qt widgets (offscreen platform).

set -u

python="${PYTHON:-python3}"
mode="mock"
video="1"
list_only="0"
extra=()

while [[ $# -gt 0 ]]; do
    case "$1" in
        --real) mode="real"; shift ;;
        --no-video) video="0"; shift ;;
        --list) list_only="1"; shift ;;
        --help|-h)
            sed -n '2,/^$/p' "$0" | sed -e 's/^# \{0,1\}//'
            exit 0
            ;;
        *) extra+=("$1"); shift ;;
    esac
done

if [[ "$mode" == "real" ]]; then
    if [[ -z "${PCSCLITE_CSOCK_NAME:-}" ]]; then
        echo "REFUSED: --real needs PCSCLITE_CSOCK_NAME set explicitly (never auto-detected)." >&2
        exit 2
    fi
    if [[ ! -S "$PCSCLITE_CSOCK_NAME" ]]; then
        echo "REFUSED: PCSCLITE_CSOCK_NAME=$PCSCLITE_CSOCK_NAME is not a socket." >&2
        exit 2
    fi
else
    # Nothing can be auto-detected behind the mock's back.
    export PCSCLITE_CSOCK_NAME="/nonexistent"
fi
export PCSCLITE_CSOCK_NAME

echo "Readers seen through $PCSCLITE_CSOCK_NAME:"
readers="$("$python" - <<'PY' 2>/dev/null
from smartcard.System import readers
for reader in readers():
    print(reader)
PY
)"
if [[ -n "$readers" ]]; then
    echo "$readers" | sed 's/^/  /'
else
    echo "  (none)"
fi

if [[ "$mode" == "real" ]]; then
    forbidden="${SATOCHIP_FORBID_READER:-Gemalto}"
    if echo "$readers" | grep -qi -- "$forbidden"; then
        echo "REFUSED: a reader matching '$forbidden' is visible on this socket." >&2
        echo "         The stories are destructive; point PCSCLITE_CSOCK_NAME at a test card." >&2
        exit 2
    fi
fi

if [[ "$list_only" == "1" ]]; then
    exit 0
fi

export QT_QPA_PLATFORM="${QT_QPA_PLATFORM:-offscreen}"
export SATOCHIP_OBSERVE_GUI=1
if [[ "$video" == "1" ]]; then
    export SATOCHIP_RECORD_SCREEN=1
else
    unset SATOCHIP_RECORD_SCREEN
fi
export SATOCHIP_ARTIFACT_DIR="${SATOCHIP_ARTIFACT_DIR:-/tmp/satochip_storyboards}"
mkdir -p "$SATOCHIP_ARTIFACT_DIR"

tests="electrum/plugins/satochip/tests"
args=("$tests/test_satochip_user_stories.py" --run-user-stories --allow-destructive-card-tests -s)
if [[ "$mode" == "mock" ]]; then
    args+=(--use-mock-card)
fi

echo
echo "Mode: $mode   artifacts: $SATOCHIP_ARTIFACT_DIR   video: $video"
echo

sentinel="$(mktemp)"
"$python" -m pytest -v --tb=short -p no:cacheprovider "${args[@]}" "${extra[@]}"
code=$?

echo
echo "Storyboards written during this run:"
find "$SATOCHIP_ARTIFACT_DIR" -name storyboard.html -newer "$sentinel" 2>/dev/null | sort | sed 's/^/  /'
rm -f "$sentinel"

exit $code
