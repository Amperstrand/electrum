#!/usr/bin/env bash
# satochip_sim.sh — one Satochip applet version in the emulator, behind pcscd.
#
#   satochip_sim.sh up [version]      start tunnel, pcscd and the simulator
#   satochip_sim.sh switch <version>  run another applet version (factory-fresh)
#   satochip_sim.sh fresh             install the running applet again
#   satochip_sim.sh power <command>   unplug | replug | cycle | fresh | ping
#   satochip_sim.sh deploy            copy the simulator files to SATOCHIP_SIM_SSH
#   satochip_sim.sh versions          applet versions that have compiled classes
#   satochip_sim.sh status
#   satochip_sim.sh env               export lines for the test run
#   satochip_sim.sh down
#
# The tests run against the pcscd socket that `env` prints, exactly as against
# a real reader. `env` also names a power-control endpoint (SATOCHIP_SIM_CONTROL)
# that lets the tests play the user's part on the emulated card: remove it,
# reinsert it, which is how an applet older than 0.16 is reset to factory.
#
# Needs on this machine: docker and a vpcd pcscd driver; on SATOCHIP_SIM_SSH:
# specter-javacard (simulator.jar, build/classes) and java (javac once).
#
# Everything is configurable through SATOCHIP_SIM_* variables, see below.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

SSH_HOST="${SATOCHIP_SIM_SSH:-}"
# Expanded on the simulator host, so $HOME is that host's.
SIM_ROOT="${SATOCHIP_SIM_ROOT:-\$HOME/src/specter-javacard}"
DEPLOY="${SATOCHIP_SIM_DEPLOY:-\$HOME/.cache/electrum-satochip-sim}"
WORK="${SATOCHIP_SIM_WORK:-${TMPDIR:-/tmp}/electrum-satochip-sim}"
PORT="${SATOCHIP_SIM_PORT:-35982}"
CTRL="${SATOCHIP_SIM_CTRL:-6671}"          # power control, both hosts
JVM_PORT="${SATOCHIP_SIM_JVM_PORT:-6670}"  # simulator JVM, APDU stream
JVM_CTRL="${SATOCHIP_SIM_JVM_CTRL:-6672}"  # simulator JVM, control port
TMUX="${SATOCHIP_SIM_TMUX:-electrum-satochip-sim}"
CONTAINER="${SATOCHIP_SIM_CONTAINER:-electrum-satochip-pcscd-sim}"
# The label lets this machine's docker guard stop the container again.
LABEL="${SATOCHIP_SIM_DOCKER_LABEL-ai-legion.lane=electrum-satochip}"
IMAGE="${SATOCHIP_SIM_IMAGE:-ubuntu:24.04}"
VPCD_DRIVER="${SATOCHIP_VPCD_DRIVER:-/usr/local/lib/pcsc/drivers/serial/libifdvpcd-amperstrand.so}"
AID="${SATOCHIP_SIM_AID:-5361746F43686970}"   # "SatoChip"
PYTHON="${SATOCHIP_PYTHON:-${VIRTUAL_ENV:+$VIRTUAL_ENV/bin/python}}"
PYTHON="${PYTHON:-python3}"                    # needs pyscard to verify the reader
PORT_HEX="${SATOCHIP_SIM_PORT_HEX:-$(printf '0x%04X' "$PORT")}"
CTL="$WORK/ssh.ctl"

die() { echo "satochip_sim: $*" >&2; exit 1; }
log() { echo "satochip_sim: $*"; }
need_ssh() { [ -n "$SSH_HOST" ] || die "set SATOCHIP_SIM_SSH (user@host with specter-javacard and java)"; }
# One command on the simulator host, through the tunnel's master when it exists.
rsh() { ssh -o BatchMode=yes -o ConnectTimeout=10 -S "$CTL" "$SSH_HOST" "$@"; }

port_busy() { ss -tlnH 2>/dev/null | awk '{print $4}' | grep -Eq "[:.]$1\$"; }
have_pyscard() { "$PYTHON" -c 'import smartcard' >/dev/null 2>&1; }

tunnel_up() {
    need_ssh
    mkdir -p "$WORK"
    if ssh -S "$CTL" -O check "$SSH_HOST" 2>/dev/null; then
        return
    fi
    port_busy "$CTRL" && die "port $CTRL is in use on this machine (SATOCHIP_SIM_CTRL)"
    ssh -M -S "$CTL" -fN -o ControlPersist=yes -o ExitOnForwardFailure=yes \
        -o ServerAliveInterval=15 -o ServerAliveCountMax=3 \
        -R "127.0.0.1:$PORT:127.0.0.1:$PORT" \
        -L "127.0.0.1:$CTRL:127.0.0.1:$CTRL" "$SSH_HOST" \
        || die "ssh tunnel to $SSH_HOST failed"
    # ExitOnFailure does not cover a rejected port forwarding.
    if ! rsh "ss -tlnH | awk '{print \$4}' | grep -Eq '[:.]$PORT\$'"; then
        die "port $PORT is in use on $SSH_HOST, the reverse forwarding failed"
    fi
}

deploy_sim() {
    rsh "D=$DEPLOY; mkdir -p \"\$D/src\" \"\$D/out\""
    rsh "cat > $DEPLOY/src/PowerSimCli.java" < "$HERE/satochip_sim/PowerSimCli.java"
    rsh "cat > $DEPLOY/vicc.py" < "$HERE/satochip_sim/vicc.py"
    rsh bash -s -- "$SIM_ROOT" "$DEPLOY" <<'REMOTE'
set -e
R="$1"; D="$2"
SRC="$D/src/PowerSimCli.java"; OUT="$D/out/satochip/sim/PowerSimCli.class"
[ -f "$R/simulator.jar" ] || { echo "satochip_sim: $R/simulator.jar not found (SATOCHIP_SIM_ROOT)" >&2; exit 1; }
if [ ! -f "$OUT" ] || [ "$SRC" -nt "$OUT" ]; then
    command -v javac >/dev/null || { echo "satochip_sim: javac not found on the simulator host" >&2; exit 1; }
    javac -cp "$R/simulator.jar" -d "$D/out" "$SRC"
fi
REMOTE
}

# Prints "<class dir> <applet class>" for an applet version, or nothing.
resolve_version() {
    rsh bash -s -- "$SIM_ROOT" "$1" <<'REMOTE'
R="$1"; v="${2#v}"; C="$R/build/classes"
case "$v" in
    /*) d="$v" ;;
    *)  d=""
        for cand in "Farm-sato-v$v" "Farm-sato-v${v//./-}" "Satochip-v$v" "$v" "v$v"; do
            [ -d "$C/$cand/org/satochip/applet" ] && { d="$C/$cand"; break; }
        done ;;
esac
[ -n "$d" ] && [ -f "$d/org/satochip/applet/CardEdge.class" -o -f "$d/org/satochip/applet/Satochip.class" ] || exit 1
if [ -f "$d/org/satochip/applet/Satochip.class" ]; then cls=org.satochip.applet.Satochip; else cls=org.satochip.applet.CardEdge; fi
echo "$d $cls"
REMOTE
}

list_versions() {
    need_ssh
    rsh bash -s -- "$SIM_ROOT" <<'REMOTE'
C="$1/build/classes"
for d in "$C"/Farm-sato-v* "$C"/Satochip-v*; do
    [ -d "$d/org/satochip/applet" ] || continue
    b="$(basename "$d")"; b="${b##*-v}"
    IFS=. read -r a mi p t <<<"$(printf '%s' "$b" | tr '-' '.')"
    if [ -n "$p" ]; then out="$a.$mi-$p.$t"; else out="$a.$mi"; fi
    echo "$a $mi ${p:-0} ${t:-0} $out"
done | sort -n -k1,4 | awk '{print $5}' | awk '!seen[$0]++'
REMOTE
}

start_sim() {
    local classdir="$1" applet="$2"
    # The bracket keeps the pattern from matching this very command line.
    rsh "tmux -L $TMUX kill-server 2>/dev/null; pkill -f '[s]atochip.sim.PowerSimCli' 2>/dev/null; true"
    for _ in 1 2 3 4 5 6 7 8 9 10; do
        rsh "ss -tlnH | awk '{print \$4}' | grep -Eq '[:.]($JVM_PORT|$JVM_CTRL)\$'" || break
        sleep 1
    done
    rsh "D=$DEPLOY; : > \"\$D/vicc.log\"; cat > \"\$D/start-vicc.sh\"" <<REMOTE
#!/usr/bin/env bash
# Generated by satochip_sim.sh; do not edit.
R=$SIM_ROOT
D=$DEPLOY
exec env JAVACARD_ROOT="\$R" python3 "\$D/vicc.py" \\
    --vpcd-host 127.0.0.1 --vpcd-port $PORT --sim-port $JVM_PORT \\
    --aid $AID --applet "\$2" --classdir "\$1" \\
    --java-cmd "java -cp \$D/out:\$R/simulator.jar satochip.sim.PowerSimCli" \\
    --sim-control-port $JVM_CTRL --control-port $CTRL 2>&1 | tee -a "\$D/vicc.log"
REMOTE
    sleep 1
    rsh "tmux -L $TMUX new-session -d -s sim \"bash $DEPLOY/start-vicc.sh '$classdir' '$applet'\"" \
        || die "could not start the simulator on $SSH_HOST"
    for _ in $(seq 1 120); do
        if rsh "grep -q 'power control on' $DEPLOY/vicc.log" 2>/dev/null; then
            return
        fi
        sleep 0.5
    done
    rsh "tail -n 15 $DEPLOY/vicc.log" || true
    die "the simulator did not come up (see $DEPLOY/vicc.log on $SSH_HOST)"
}

start_pcscd() {
    [ -f "$VPCD_DRIVER" ] || die "vpcd driver not found at $VPCD_DRIVER (SATOCHIP_VPCD_DRIVER)"
    command -v docker >/dev/null || die "docker not found"
    if docker ps -a --format '{{.Names}}' | grep -qx "$CONTAINER"; then
        die "container $CONTAINER exists already: satochip_sim.sh down first"
    fi
    port_busy "$PORT" && die "port $PORT is in use on this machine (another pcscd/vpcd?)"
    mkdir -p "$WORK/run"
    rm -f "$WORK"/run/*
    cat > "$WORK/vpcd.conf" <<EOF
FRIENDLYNAME     SatochipSim
DEVICENAME       /dev/null:$PORT_HEX
LIBPATH          $VPCD_DRIVER
CHANNELID        $PORT_HEX
EOF
    local label=()
    [ -n "$LABEL" ] && label=(--label "$LABEL")
    docker run -d --rm --name "$CONTAINER" "${label[@]}" --network host \
        -v "$WORK/run:/run/pcscd" \
        -v "$WORK/vpcd.conf:/etc/vpcd.conf:ro" \
        -v "$VPCD_DRIVER:$VPCD_DRIVER:ro" \
        "$IMAGE" bash -lc \
        'apt-get update -qq >/dev/null && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq pcscd >/dev/null && exec pcscd -f -i --disable-polkit -c /etc/vpcd.conf' \
        > /dev/null || die "could not start pcscd"
    if ! have_pyscard; then
        log "NOTE: $PYTHON has no pyscard (set SATOCHIP_PYTHON): the reader is not verified"
        for _ in $(seq 1 120); do
            [ -S "$WORK/run/pcscd.comm" ] && break
            sleep 1
        done
        sleep 5
        return
    fi
    for _ in $(seq 1 150); do
        if list_readers >/dev/null 2>&1; then
            return
        fi
        sleep 1
    done
    docker logs --tail 20 "$CONTAINER" 2>&1 | sed 's/^/satochip_sim: pcscd: /' >&2 || true
    die "pcscd did not list the reader in time"
}

list_readers() {
    have_pyscard || return 2
    PCSCLITE_CSOCK_NAME="$WORK/run/pcscd.comm" "$PYTHON" - <<'PY' 2>/dev/null
from smartcard.System import readers
names = [str(r) for r in readers()]
if not names:
    raise SystemExit(1)
for name in names:
    print(name)
PY
}

wait_for_card() {
    have_pyscard || return 0
    for _ in $(seq 1 60); do
        if PCSCLITE_CSOCK_NAME="$WORK/run/pcscd.comm" "$PYTHON" - <<'PY' 2>/dev/null
import sys
from smartcard.System import readers

for reader in readers():
    if "SatochipSim" not in str(reader):
        continue
    try:
        reader.createConnection().connect()
        sys.exit(0)
    except Exception:
        pass
sys.exit(1)
PY
        then
            return
        fi
        sleep 1
    done
    die "the emulated card never appeared in the reader"
}

power() {
    local command="${1:-ping}"
    exec 3<>"/dev/tcp/127.0.0.1/$CTRL" || die "power control is not reachable (satochip_sim.sh up first)"
    printf '%s\n' "$command" >&3
    local reply
    IFS= read -r reply <&3 || reply=""
    exec 3>&- || true
    echo "$reply"
    case "$reply" in
        OK*) ;;
        *) die "power command '$command' failed: ${reply:-no reply}" ;;
    esac
}

cmd="${1:-}"
case "$cmd" in
    up)
        version="${2:-v0.16-0.1}"
        tunnel_up
        deploy_sim
        resolved="$(resolve_version "$version")" || true
        [ -n "$resolved" ] || die "no compiled applet for $version (satochip_sim.sh versions)"
        # shellcheck disable=SC2086
        start_sim $resolved
        start_pcscd
        wait_for_card
        echo "$version" > "$WORK/version"
        log "applet $version is up; readers:"
        list_readers | sed 's/^/  /'
        ;;
    switch)
        version="${2:?usage: satochip_sim.sh switch <version>}"
        [ -f "$WORK/vpcd.conf" ] || die "nothing is up"
        resolved="$(resolve_version "$version")" || true
        [ -n "$resolved" ] || die "no compiled applet for $version (satochip_sim.sh versions)"
        # shellcheck disable=SC2086
        start_sim $resolved
        wait_for_card
        echo "$version" > "$WORK/version"
        log "applet $version is up"
        ;;
    fresh|ping|unplug|replug|cycle)
        power "$cmd"
        ;;
    power)
        power "${2:?usage: satochip_sim.sh power <unplug|replug|cycle|fresh|ping>}"
        ;;
    deploy)
        tunnel_up
        deploy_sim
        log "simulator files deployed to $SSH_HOST"
        ;;
    versions)
        list_versions
        ;;
    status)
        if [ -f "$WORK/vpcd.conf" ]; then
            log "work dir $WORK, applet $(cat "$WORK/version" 2>/dev/null || echo '?')"
        else
            log "not up"
        fi
        if [ -n "$SSH_HOST" ] && ssh -S "$CTL" -O check "$SSH_HOST" 2>/dev/null; then
            log "tunnel to $SSH_HOST is up"
        else
            log "no tunnel"
        fi
        if docker ps --format '{{.Names}}' 2>/dev/null | grep -qx "$CONTAINER"; then
            log "pcscd container $CONTAINER is running"
        else
            log "no pcscd container"
        fi
        if [ -f "$WORK/vpcd.conf" ] && list_readers >/dev/null 2>&1; then
            list_readers | sed 's/^/  reader: /'
        fi
        ;;
    env)
        [ -f "$WORK/vpcd.conf" ] || die "nothing is up"
        echo "export PCSCLITE_CSOCK_NAME='$WORK/run/pcscd.comm'"
        echo "export SATOCHIP_SIM_CONTROL='127.0.0.1:$CTRL'"
        echo "# applet version: $(cat "$WORK/version" 2>/dev/null || echo '?')"
        ;;
    down)
        if [ -n "$SSH_HOST" ]; then
            rsh "tmux -L $TMUX kill-server 2>/dev/null; pkill -f '[s]atochip.sim.PowerSimCli' 2>/dev/null; true" || true
            ssh -S "$CTL" -O exit "$SSH_HOST" 2>/dev/null || true
        fi
        if docker ps -a --format '{{.Names}}' 2>/dev/null | grep -qx "$CONTAINER"; then
            docker stop "$CONTAINER" > /dev/null
            for _ in $(seq 1 20); do
                docker ps -a --format '{{.Names}}' | grep -qx "$CONTAINER" || break
                sleep 0.5
            done
        fi
        rm -rf "$WORK"
        log "down"
        ;;
    *)
        sed -n '2,22p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
        exit 1
        ;;
esac
