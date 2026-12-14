#!/usr/bin/env python3
"""vicc — serve a jCardSim applet to pcscd through a vpcd slot (L2 tier).

Power-aware variant for the Electrum Satochip tests. It is a copy of
tests/tests/util/vicc.py from specter-javacard (MIT License, Copyright (c)
2020 cryptoadvance) with these additions:

  - --java-cmd runs another simulator server than "java -jar simulator.jar",
    typically PowerSimCli (see PowerSimCli.java next to this file)
  - --sim-control-port is that server's control port
  - --control-port listens for the part a user plays with a real card. One
    line command per connection, answered with "OK ..." or "ERR ...":
        ping     liveness
        unplug   the card leaves the reader: the vpcd slot is ejected and the
                 simulator JVM gets a power cycle (transient memory cleared,
                 applet and persistent state kept)
        replug   the card is back: the slot is attached again
        cycle    unplug, then replug after a short pause
        fresh    the applet is installed again (factory-fresh), then cycle

The bridge the M2 matrix was missing: pcscd -> libifdvpcd-amperstrand.so
(vpcd listener) -> THIS adapter -> jcsimcli (simulator.jar) -> real applet
classes. The host client stack then talks to the simulator through the
SAME pcscd API it uses for the real CardMan reader.

vpcd wire facts (bench-proven references, ccid-eofeject #261 tiers a/b:
tests/hardware/nfc/vpicc_table.py, host/vjavacard VpcdBridge.java):
  - frame = 2-byte big-endian length + payload
  - 1-byte controls: ONLY Get ATR (0x04) is answered, with the ATR bytes.
    OFF (0x00) / ON (0x01) / RESET (0x02) are one-way announcements —
    answering RESET queues an extra ATR that desyncs the next transmit's
    status word (the SW=1084 class, bolty-rs #226), and a 0-length frame
    means "ICC absent" and ejects the slot. Silence must be TRUE silence.
  - len > 1 = C-APDU -> exactly one R-APDU frame back
  - we are the TCP CLIENT (vpcd listens); reconnect ~0.5 s on error; an
    idle socket is NOT an error (post-pcscd-restart transmit-dead-window
    mitigation — a real card stays silent while attached, so do we)
  - the slot is single-client: never run two adapters against one port

jcsimcli side: raw lock-step APDU stream on its TCP port (no framing —
see util/simulator.py: sendall(capdu), recv(rapdu)). We drain until the
socket goes quiet so multi-segment responses reassemble.

Card-state note: the applet instance lives in the JVM for the adapter's
lifetime; a pcscd power cycle alone does NOT reset it and jcardsim 2.2.2's
resetRuntime() leaves the runtime unusable (bench-verified 2026-10-22 in
the vjavacard lane). Clients re-SELECT after (re)connect, which is all the
ISO model guarantees anyway. With the stock jcsimcli, kill the adapter for
a factory-fresh applet. PowerSimCli can do better: Simulator.reset() zeroes
the CLEAR_ON_RESET transient memory and keeps everything else, which is
what a real card keeps across a power cycle, and "fresh" installs the applet
again.
"""
import argparse
import os
import queue as _queue
import shlex
import signal
import socket
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
JAVACARD_ROOT = os.environ.get("JAVACARD_ROOT") or os.path.abspath(
    os.path.join(HERE, "..", "..", ".."))
SIM_JAR = os.environ.get("SIM_JAR") or os.path.join(JAVACARD_ROOT, "simulator.jar")
CLASSES_ROOT = os.environ.get("CLASSES_ROOT") or os.path.join(
    JAVACARD_ROOT, "build", "classes")

# T=1 J3R180 shape — the ATR proven against libifdvpcd-amperstrand.so +
# pcscd in the eofeject vjavacard lane (clients connect T=1, matching
# util/card.py's default).
DEFAULT_ATR_HEX = "3B858131FE458073C8211084"

VICC_OFF = 0x00
VICC_ON = 0x01
VICC_RESET = 0x02
VICC_ATR = 0x04

DEBUG = bool(os.environ.get("VICC_DEBUG"))


def log(msg):
    print("%s vicc: %s" % (time.strftime("%H:%M:%S"), msg), flush=True)


class JCardSim:
    """Owns the jcsimcli JVM process and its raw APDU socket."""

    def __init__(self, aid, applet, classdir, port, atr_hex, host="127.0.0.1",
                 java_cmd=None, sim_control_port=0):
        self.aid = aid
        self.applet = applet
        self.classdir = classdir
        self.host = host
        self.port = port
        self.atr_bytes = bytes.fromhex(atr_hex)
        self.proc = None
        self.sock = None
        self.java_cmd = java_cmd
        self.sim_control_port = sim_control_port
        # The JVM link is used by the main loop and may be restarted by it, by
        # the control thread or by the signal handler: never at the same time.
        self.lock = threading.RLock()

    def start(self, timeout=30):
        """Launch the JVM (fresh applet state) and connect to its port."""
        with self.lock:
            self._start(timeout)

    def _start(self, timeout):
        self.stop()
        # classdir is relative to CLASSES_ROOT, or an absolute path
        classes = (self.classdir if os.path.isabs(self.classdir)
                   else os.path.join(CLASSES_ROOT, self.classdir))
        url = "file://%s/" % os.path.abspath(classes)
        prefix = (shlex.split(self.java_cmd) if self.java_cmd
                  else ["java", "-jar", SIM_JAR])
        args = prefix + [
                "-p", str(self.port),
                "-a", self.aid,
                "-c", self.applet,
                "-u", url]
        if self.sim_control_port:
            args += ["-C", str(self.sim_control_port)]
        log("starting simulator: %s (classes %s)" % (" ".join(args[2:5]), url))
        self.proc = subprocess.Popen(args, start_new_session=True)
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                self.sock = socket.create_connection((self.host, self.port),
                                                      timeout=2)
                self.sock.settimeout(1.0)
                return
            except OSError:
                if self.proc.poll() is not None:
                    raise RuntimeError("jcsimcli died rc=%s" % self.proc.returncode)
                time.sleep(0.2)
        raise RuntimeError("jcsimcli never listened on %s:%s" %
                           (self.host, self.port))

    def stop(self):
        with self.lock:
            self._stop()

    def _stop(self):
        if self.sock is not None:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None
        if self.proc is not None:
            try:
                self.proc.terminate()
                self.proc.wait(timeout=5)
            except (OSError, subprocess.TimeoutExpired):
                try:
                    self.proc.kill()
                except OSError:
                    pass
            self.proc = None

    def apdu(self, capdu):
        """One lock-step exchange on the raw stream; drains until quiet."""
        with self.lock:
            return self._apdu(capdu)

    def _apdu(self, capdu):
        if self.sock is None:
            raise ConnectionError("jcsimcli not connected")
        if DEBUG:
            log(">> %s" % capdu.hex())
        self.sock.sendall(capdu)
        buf = b""
        self.sock.settimeout(2.0)  # JVM first segment (GC pauses covered)
        while True:
            try:
                chunk = self.sock.recv(4096)
            except socket.timeout:
                break
            if not chunk:
                raise ConnectionError("jcsimcli closed the socket")
            buf += chunk
            self.sock.settimeout(0.05)  # inter-segment drain
        if len(buf) < 2:
            raise ConnectionError("jcsimcli returned %d bytes" % len(buf))
        if DEBUG:
            log("<< %s" % buf.hex())
        return buf


def send_frame(sock, payload):
    sock.sendall(len(payload).to_bytes(2, "big") + payload)


class VpcdSession:
    """One vpcd session, event-driven (two threads):

    - reader thread: parses frames; Get ATR (0x04) is answered INSTANTLY
      on this thread — the driver's presence poll must never wait behind
      a JVM round trip (a >2 s stall trips the driver's SO_RCVTIMEO, and
      the late ATR lands on a transmit boundary = the SW=1084 desync
      class; bench-observed 2026-11-15 with the naive single-threaded
      loop). C-APDUs are queued for the worker.
    - worker: serializes APDUs through jcsimcli (the JVM link is a
      lock-step raw stream — never concurrent) and sends R-APDUs.

    Ordering guarantee: the driver holds its io_lock across each
    request/response pair (vpcd.c vicc_transmit), so at most ONE driver
    request is ever outstanding; controls can only arrive between our
    responses, never inside one — frame-type dispatch is therefore
    association-safe.
    """

    def __init__(self, sock, sim, ordered_controls=False, apdu_delay_ms=0):
        self.sock = sock
        self.sim = sim
        self.ordered_controls = ordered_controls
        self.apdu_delay_ms = apdu_delay_ms
        self.send_lock = threading.Lock()
        self.apdus = _queue.Queue()
        self.dead = threading.Event()

    def send(self, payload):
        with self.send_lock:
            self.sock.sendall(len(payload).to_bytes(2, "big") + payload)

    def reader_loop(self):
        sock = self.sock
        sock.settimeout(5.0)
        buf = b""
        while not self.dead.is_set():
            try:
                chunk = sock.recv(4096)
            except socket.timeout:
                continue  # idle != dead (transmit-dead-window mitigation)
            except OSError as e:
                # RST/EBADF & friends = session over (a pcscd restart with
                # unread data in the kernel buffer RSTs instead of FINning;
                # without this the reader thread dies, `dead` is never set
                # and the worker loops forever as a zombie — bench-proven
                # 2026-11-15 when two adapters failed to re-attach)
                if not self.dead.is_set():  # a deliberate ejection is no reset
                    log("vpcd session reset (%s)" % e)
                self.dead.set()
                return
            if not chunk:
                log("vpcd driver closed the session")
                self.dead.set()
                return
            buf += chunk
            while len(buf) >= 2:
                n = int.from_bytes(buf[:2], "big")
                if len(buf) < 2 + n:
                    break
                msg, buf = buf[2:2 + n], buf[2 + n:]
                if len(msg) == 1:
                    if msg[0] == VICC_ATR and not self.ordered_controls:
                        self.send(self.sim.atr_bytes)  # instant, no JVM hop
                    elif msg[0] == VICC_ATR:
                        # ordered mode: the ATR answer queues behind any
                        # in-flight JVM APDU reply — request-order replies
                        # (v1 semantics). Reproduces the driver-side
                        # thread-steal race window deterministically:
                        # both answers land together, and the unlocked
                        # driver's presence thread can read the R-APDU
                        # the transmit thread was waiting for.
                        self.apdus.put(("control", VICC_ATR))
                    # OFF/ON/RESET: true silence (see module docstring)
                    continue
                self.apdus.put(msg)

    def worker_loop(self):
        while not self.dead.is_set():
            try:
                msg = self.apdus.get(timeout=0.5)
            except _queue.Empty:
                continue
            if isinstance(msg, tuple) and msg[0] == "control":
                try:
                    self.send(self.sim.atr_bytes)
                except OSError:
                    self.dead.set()
                continue
            if self.apdu_delay_ms > 0:
                time.sleep(self.apdu_delay_ms / 1000.0)
            try:
                rapdu = self.sim.apdu(msg)
            except (ConnectionError, OSError) as e:
                log("jcsimcli link lost (%s) — restarting JVM" % e)
                try:
                    self.sim.start()
                    rapdu = self.sim.apdu(msg)
                except (RuntimeError, ConnectionError, OSError) as e2:
                    log("restart failed (%s) — answering 6F00" % e2)
                    rapdu = b"\x6f\x00"
            try:
                self.send(rapdu)
            except OSError:
                self.dead.set()


class PowerControl:
    """Plays the part of the user's hands: unplug, replug, cycle, fresh.

    "unplug" ejects the vpcd slot, so pcscd reports the card removed, and
    gives the simulator JVM a power cycle: what a card keeps across a
    removal, the applet keeps. Until "replug" the slot is left alone;
    "replug" lets the main loop attach to the driver again. "fresh" starts a
    new simulator JVM: the applet comes back factory-fresh, the only way for
    applets that have no factory reset of their own.
    """

    REPLUG_DELAY = 0.3

    COMMANDS = ("unplug", "replug", "cycle", "fresh")

    def __init__(self, sim, sim_control_port):
        self.sim = sim
        self.sim_control_port = sim_control_port
        self.absent = threading.Event()
        self.lock = threading.Lock()
        self.session = None

    def attach(self, session):
        with self.lock:
            self.session = session

    def detach(self):
        with self.lock:
            self.session = None

    def serve(self, port):
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(("127.0.0.1", port))
        server.listen(4)
        log("power control on 127.0.0.1:%d" % port)
        while True:
            conn, _ = server.accept()
            try:
                conn.settimeout(10.0)
                command = conn.makefile("rb").readline()
                command = command.decode(errors="replace").strip()
                try:
                    reply = self.handle(command)
                except (OSError, RuntimeError) as e:
                    reply = "ERR %s" % e
                log("power control: %s -> %s" % (command, reply))
                conn.sendall(reply.encode() + b"\n")
            except OSError as e:
                log("power control connection failed: %s" % e)
            finally:
                conn.close()

    def handle(self, command):
        if command == "ping":
            return "OK pong"
        if command not in self.COMMANDS:
            return "ERR unknown command"
        if command == "fresh":
            # A new JVM is a factory-fresh applet; the old one cannot simply
            # install the applet again. The card leaves the reader and comes
            # back, so the reader sees the new card.
            self._eject()
            self.sim.start()
            time.sleep(self.REPLUG_DELAY)
            self.absent.clear()
            return "OK fresh"
        if command != "replug":
            self._eject()
            if command != "fresh":
                reply = self._sim("power")
                if not reply.startswith("OK"):
                    return reply
        if command != "unplug":
            if command != "replug":
                time.sleep(self.REPLUG_DELAY)
            self.absent.clear()
        return "OK " + command

    def _sim(self, command):
        """One line command to the simulator's control port; returns its reply."""
        if not self.sim_control_port:
            return "ERR no simulator control port"
        with socket.create_connection(("127.0.0.1", self.sim_control_port),
                                      timeout=10) as sock:
            sock.sendall(command.encode() + b"\n")
            reply = sock.makefile("rb").readline()
        reply = reply.decode(errors="replace").strip()
        log("simulator %s -> %s" % (command, reply))
        return reply

    def _eject(self):
        self.absent.set()
        with self.lock:
            session, self.session = self.session, None
        if session is None:
            return
        try:
            session.send(b"")  # 0-length frame: ICC absent, ejects the slot
        except OSError:
            pass
        session.dead.set()
        try:
            session.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            session.sock.close()
        except OSError:
            pass
        log("card unplugged (vpcd slot ejected)")


def main(argv=None):
    ap = argparse.ArgumentParser(
        description=(__doc__ or "").splitlines()[0])
    ap.add_argument("--vpcd-host", default="127.0.0.1")
    ap.add_argument("--vpcd-port", type=int, default=35973)
    ap.add_argument("--sim-port", type=int, default=6666)
    ap.add_argument("--aid", default="B00B5111FF01",
                    help="applet instance AID (hex, no separators)")
    ap.add_argument("--applet", default="toys.SecureApplet")
    ap.add_argument("--classdir", default="Secure",
                    help="dir under build/classes carrying the applet")
    ap.add_argument("--atr", default=DEFAULT_ATR_HEX)
    ap.add_argument("--java-cmd", default=os.environ.get("VICC_JAVA_CMD"),
                    help='command that runs the simulator JVM (default "java -jar simulator.jar")')
    ap.add_argument("--sim-control-port", type=int, default=0,
                    help="control port of the simulator JVM (PowerSimCli -C)")
    ap.add_argument("--control-port", type=int, default=0,
                    help="listen here for unplug, replug, cycle, fresh, ping")
    ap.add_argument("--ordered-controls", action="store_true",
                    help="answer ATR controls in request order (v1 semantics) — reproduces the unlocked-driver race")
    ap.add_argument("--apdu-delay-ms", type=int, default=0,
                    help="delay APDU replies by N ms (widens the driver-side race window for lock testing)")
    args = ap.parse_args(argv)

    sim = JCardSim(args.aid, args.applet, args.classdir, args.sim_port,
                   args.atr, java_cmd=args.java_cmd,
                   sim_control_port=args.sim_control_port)
    sim.start()

    control = None
    if args.control_port:
        control = PowerControl(sim, args.sim_control_port)
        threading.Thread(target=control.serve, args=(args.control_port,),
                         daemon=True).start()

    def _term(signum, frame):
        log("signal %d — shutting down" % signum)
        sim.stop()
        sys.exit(0)

    signal.signal(signal.SIGTERM, _term)
    signal.signal(signal.SIGINT, _term)

    log("serving vpcd %s:%d (ATR %s)" %
        (args.vpcd_host, args.vpcd_port, args.atr))
    while True:
        if control is not None and control.absent.is_set():
            time.sleep(0.1)
            continue
        try:
            sock = socket.create_connection(
                (args.vpcd_host, args.vpcd_port), timeout=2)
        except OSError:
            time.sleep(0.5)
            continue
        session = None
        try:
            log("attached to vpcd slot")
            session = VpcdSession(sock, sim,
                                ordered_controls=args.ordered_controls,
                                apdu_delay_ms=args.apdu_delay_ms)
            if control is not None:
                control.attach(session)
            reader = threading.Thread(target=session.reader_loop,
                                       daemon=True)
            reader.start()
            session.worker_loop()
        except OSError as e:
            log("vpcd session error: %s" % e)
        finally:
            if session is not None:
                session.dead.set()
            if control is not None:
                control.detach()
            sock.close()
        time.sleep(0.2)


if __name__ == "__main__":
    sys.exit(main())
