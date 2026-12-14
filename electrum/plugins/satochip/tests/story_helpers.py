"""
story_helpers.py — Shared helpers for Satochip user-story integration tests.

Extracted from the duplicated patterns in TestPinBlockWorkflow and
TestWalletSetupAndSign in test_satochip_integration.py.

This module is standalone: it does NOT import from test_satochip_integration.py
and does NOT import optional dependencies (PyQt6, pysatochip) at module level.
"""

import html
import json
import os
import shutil
import socket
import string
import subprocess
import time
from pathlib import Path
from typing import Any, Optional

import pytest

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

# PIN used to initialize the test card via card_setup().
# A short, memorable value so tests can be re-run easily.
# WARNING: NEVER use on a card holding real funds.
TESTPIN = b'123456'

# A random PUK (unblock code) stored during card_setup but not actually used
# in these tests — pysatochip requires a non-empty value at setup time.
TESTPUK = b'12345678'

# Well-known BIP39 test mnemonic (12 words, all from BIP39 word list).
# WARNING: NEVER use with real funds.
HUNGRY_MNEMONIC = (
    "hungry type amount worth cloth breeze "
    "capable absent more wear manual audit"
)


# ---------------------------------------------------------------------------
# StoryArtifacts
# ---------------------------------------------------------------------------

class StoryArtifacts:
    """
    Manages artifact directory layout for a single user-story test run.

    Creates:
        {root_dir}/{story_name}/
        {root_dir}/{story_name}/screenshots/
        {root_dir}/{story_name}/{story_name}.jsonl  (log path)
    """

    def __init__(self, root_dir: Path, story_name: str) -> None:
        self._story_name = story_name
        self._artifact_dir = root_dir / story_name
        self._artifact_dir.mkdir(parents=True, exist_ok=True)
        self._screenshot_dir = self._artifact_dir / "screenshots"
        self._screenshot_dir.mkdir(parents=True, exist_ok=True)
        self._log_path = self._artifact_dir / f"{story_name}.jsonl"

    @property
    def artifact_dir(self) -> Path:
        return self._artifact_dir

    @property
    def log_path(self) -> Path:
        return self._log_path

    @property
    def screenshot_dir(self) -> Path:
        return self._screenshot_dir


# ---------------------------------------------------------------------------
# GUI observer
# ---------------------------------------------------------------------------

def create_gui_observer(title: str, card: Any = None) -> tuple:
    """
    Create an optional Qt GUI window to observe test progress.

    Checks SATOCHIP_OBSERVE_GUI environment variable. If "1", attempts to
    create a PyQt6 QApplication and a status widget. Falls back gracefully
    if PyQt6 is unavailable or any error occurs.

    Parameters
    ----------
    title:
        Window title for the observer widget.
    card:
        The card connector under test (optional).  When given, the observer
        shows a card panel: its state and the last card calls.  The panel only
        reads what pysatochip or the mock already cache, plus a tap on the
        existing APDU exchange; it never talks to the card itself.

    Returns
    -------
    tuple
        (app, widget, status_label, observe_gui)
        - app:          QApplication instance or None
        - widget:       QWidget instance or None
        - status_label: QLabel instance or None
        - observe_gui:  bool — True if GUI is active
    """
    observe_gui = os.environ.get("SATOCHIP_OBSERVE_GUI", "0") == "1"

    if not observe_gui:
        return (None, None, None, False)

    try:
        from PyQt6.QtWidgets import QApplication, QWidget, QVBoxLayout, QLabel  # noqa: PLC0415

        app = QApplication.instance() or QApplication([])
        widget = QWidget()
        widget.setWindowTitle(title)
        widget.setStyleSheet("background-color: #1a1a2e; color: #e0e0e0;")
        layout = QVBoxLayout(widget)
        status_label = QLabel("Starting…")
        status_label.setWordWrap(True)
        status_label.setStyleSheet("font-size: 16px; padding: 16px;")
        layout.addWidget(status_label)
        widget._card = card
        widget.card_panel = QLabel("")
        widget.card_panel.setWordWrap(True)
        widget.card_panel.setStyleSheet(
            "font-family: monospace; font-size: 12px; color: #9ad0ff; padding: 0 16px 12px 16px;"
        )
        layout.addWidget(widget.card_panel)
        refresh_card_panel(widget)
        widget.resize(800, 280 if card is not None else 200)
        widget.show()
        app.processEvents()
        return (app, widget, status_label, True)

    except Exception as exc:
        print(f"[{title}] GUI observe disabled (PyQt6 unavailable): {exc}")
        return (None, None, None, False)


_CARD_TRACE_LINES = 6


def card_state_fields(cc: Any) -> list:
    """Card state as 'name=value' fields, from cached attributes only (no card call)."""
    if cc is None:
        return []
    fields = []
    state = getattr(cc, "state", None)
    if state is not None:
        fields.append("state=%s" % state)
    for name, attrs in (
        ("setup", ("setup_done",)),
        ("seeded", ("is_seeded",)),
        ("protocol", ("protocol_version",)),
        ("2FA", ("needs_2FA", "needs2FA")),
    ):
        for attr in attrs:
            value = getattr(cc, attr, None)
            if value is not None:
                fields.append("%s=%s" % (name, value))
                break
    for name, attr in (("PIN0 tries", "pin_tries"), ("PUK0 tries", "puk_tries")):
        tries = getattr(cc, attr, None)
        if isinstance(tries, dict):
            fields.append("%s=%s" % (name, tries.get(0)))
    last_status = getattr(cc, "_satochip_last_status", None)
    if isinstance(last_status, dict):
        for name, key in (("PIN0 tries", "PIN0_remaining_tries"), ("PUK0 tries", "PUK0_remaining_tries")):
            if last_status.get(key) is not None:
                fields.append("%s=%s" % (name, last_status[key]))
    if getattr(cc, "card_present", True) is False:
        fields.append("** NOT IN READER **")
    return fields


def install_card_trace(cc: Any) -> None:
    """Passively list the last calls made to the card connector.

    Every ``card_*`` method is wrapped in place: the call is recorded with its
    name and status word, then answered by the original; the last status dict
    is kept for the state panel.  Nothing is sent to the card that would not
    be sent anyway.  (The wire level is not informative on a current card:
    with the secure channel on, nearly every APDU is INS 0x82.)

    Idempotent; called on every panel refresh.
    """
    if cc is None:
        return
    trace = cc._satochip_trace = getattr(cc, "_satochip_trace", [])
    for name in dir(type(cc)):
        if not name.startswith("card_"):
            continue
        attribute = getattr(type(cc), name, None)
        if not callable(attribute) or getattr(getattr(cc, name, None), "_satochip_traced", False):
            continue
        bound = attribute.__get__(cc, type(cc))

        setattr(cc, name, _traced_call(bound, name, trace, cc))


def _traced_call(bound: Any, name: str, trace: list, cc: Any):
    def traced(*args, **kwargs):
        # Only the outermost call is listed; the calls it makes are part of it.
        depth = getattr(cc, "_satochip_trace_depth", 0) + 1
        cc._satochip_trace_depth = depth
        try:
            result = bound(*args, **kwargs)
        except Exception as exc:
            if depth == 1:
                _record(trace, "%-24s !%s" % (name, type(exc).__name__))
            raise
        finally:
            cc._satochip_trace_depth = depth - 1
        if depth == 1:
            sw = ""
            if isinstance(result, tuple) and len(result) >= 3 and isinstance(result[1], int) and isinstance(result[2], int):
                sw = "%02X%02X" % (result[1], result[2])
                if name == "card_get_status" and isinstance(result[3], dict):
                    cc._satochip_last_status = result[3]
            _record(trace, "%-24s %s" % (name, sw))
        return result

    traced._satochip_traced = True
    return traced


def _record(trace: list, entry: str) -> None:
    trace.append(entry)
    del trace[:-_CARD_TRACE_LINES]


def card_trace_lines(cc: Any) -> list:
    """The last card calls, oldest first."""
    if cc is None:
        return []
    return list(getattr(cc, "_satochip_trace", []))


def refresh_card_panel(widget: Any) -> None:
    """Update the observer's card panel from the card's cached state."""
    panel = getattr(widget, "card_panel", None)
    if panel is None:
        return
    cc = getattr(widget, "_card", None)
    try:
        install_card_trace(cc)
        lines = []
        fields = card_state_fields(cc)
        if fields or cc is not None:
            lines.append("CARD  " + "  ".join(fields))
        trace = card_trace_lines(cc)
        if trace:
            lines.append("CALLS (latest last):")
            lines.extend("      " + entry for entry in trace)
        panel.setText("\n".join(lines))
    except Exception as exc:  # the panel is diagnostics; never let it break a story
        panel.setText("(card panel unavailable: %r)" % (exc,))


# ---------------------------------------------------------------------------
# set_status
# ---------------------------------------------------------------------------

def set_status(
    text,
    shot_name,
    prefix,
    widget,
    status_label,
    app,
    screenshot_dir,
    observe_gui,
    recorder=None,
):
    """
    Print a status message and optionally update the GUI label / save screenshot.

    Parameters
    ----------
    text:           Status text to print and display.
    shot_name:      Filename stem for the screenshot (without .png), or None/falsy to skip.
    prefix:         Log prefix shown in brackets, e.g. "pin-block".
    widget:         QWidget instance or None.
    status_label:   QLabel instance or None.
    app:            QApplication instance or None.
    screenshot_dir: Path to the screenshots directory.
    observe_gui:    bool — whether GUI observation is active.
    recorder:       optional StoryRecorder; receives the captioned image of this step.

    With observe_gui, the screenshot is a composite of every visible top-level
    window (Electrum wizard, dialogs and the observer) with the caption below,
    not just the observer window.
    """
    print(f"[{prefix}] {text}")

    image = None
    if observe_gui:
        if status_label is not None:
            status_label.setText(text)
            refresh_card_panel(widget)
            app.processEvents()
        if shot_name and app is not None:
            image = render_windows(app, caption=text, widget_fallback=widget)

    if shot_name:
        shot_path = Path(screenshot_dir) / f"{shot_name}.png"
        shot_path.parent.mkdir(parents=True, exist_ok=True)
        if image is not None:
            image.save(str(shot_path))
        elif observe_gui and widget is not None:
            widget.grab().save(str(shot_path))
        if recorder is not None:
            recorder.add(shot_name, text, image)


# ---------------------------------------------------------------------------
# Visualisation: window composite, recorder, storyboard
#
# Electrum upstream has no screenshot or recording convention for its tests;
# the Satochip stories add one that needs no X server (Qt's offscreen platform
# is enough, so it runs wherever pytest runs):
#
#   SATOCHIP_OBSERVE_GUI=1    captioned screenshots of every visible window,
#                             screenshots/index.jsonl, storyboard.html
#   SATOCHIP_RECORD_SCREEN=1  additionally storyboard.mp4 and storyboard.gif,
#                             built from the same frames with ffmpeg
#
# The frames are renders of the real widgets (QWidget.grab()), taken at each
# captioned step and timed with the real clock, so the video is a faithful
# slideshow of what was on screen and for how long.  Raw X11 capture
# (xvfb-run + ffmpeg -f x11grab) is the alternative; it needs the Qt xcb
# platform plugin to load, which needs libxcb-cursor0.
# ---------------------------------------------------------------------------

_STORY_BACKGROUND = "#10131a"
_STORY_TITLE_COLOR = "#9ad0ff"
_STORY_CAPTION_COLOR = "#e6e6e6"

_active_recorders: "list[StoryRecorder]" = []
_storyboards: "list[Path]" = []


def _env_flag(name: str) -> bool:
    return os.environ.get(name, "0") == "1"


def card_kind() -> str:
    """Human-readable description of the card under test, for the storyboard header."""
    if os.environ.get("SATOCHIP_CARD_KIND"):
        return os.environ["SATOCHIP_CARD_KIND"]
    socket = os.environ.get("PCSCLITE_CSOCK_NAME") or "(auto-detected pcscd socket)"
    return "card via pcscd socket %s" % socket


def render_windows(app, caption: str = "", *, widget_fallback=None):
    """Compose every visible top-level window into one image, caption below.

    Returns a QImage or None when nothing is visible.  Windows are laid out
    side by side on a dark background, each with its title above it.
    """
    from PyQt6.QtCore import QRect, Qt
    from PyQt6.QtGui import QColor, QFont, QFontMetrics, QImage, QPainter

    tiles = []
    for window in app.topLevelWidgets():
        if not window.isVisible() or not window.isWindow():
            continue
        if window.windowType() == Qt.WindowType.Popup:
            continue
        pixmap = window.grab()
        if pixmap.isNull():
            continue
        title = window.windowTitle() or type(window).__name__
        tiles.append((title, pixmap.toImage()))
    if not tiles and widget_fallback is not None:
        pixmap = widget_fallback.grab()
        if not pixmap.isNull():
            title = widget_fallback.windowTitle() or type(widget_fallback).__name__
            tiles.append((title, pixmap.toImage()))
    if not tiles:
        return None

    gutter, title_h, pad = 16, 30, 14
    body_w = sum(img.width() for _, img in tiles) + gutter * (len(tiles) - 1)
    body_h = max(img.height() for _, img in tiles)
    width = body_w + 2 * gutter
    height = title_h + body_h + 2 * gutter

    caption_rect = None
    if caption:
        metrics = QFontMetrics(QFont("", 12))
        caption_rect = metrics.boundingRect(
            QRect(0, 0, width - 2 * pad, 0), Qt.TextFlag.TextWordWrap, caption
        )
        height += caption_rect.height() + 2 * pad

    canvas = QImage(width, height, QImage.Format.Format_RGB32)
    canvas.fill(QColor(_STORY_BACKGROUND))
    painter = QPainter(canvas)
    painter.setFont(QFont("", 11))
    painter.setPen(QColor(_STORY_TITLE_COLOR))
    x = gutter
    for title, img in tiles:
        painter.drawText(x, gutter + title_h - 10, title)
        painter.drawImage(x, gutter + title_h, img)
        x += img.width() + gutter
    if caption_rect is not None:
        painter.setFont(QFont("", 12))
        painter.setPen(QColor(_STORY_CAPTION_COLOR))
        painter.drawText(
            QRect(pad, height - caption_rect.height() - pad, width - 2 * pad, caption_rect.height()),
            Qt.TextFlag.TextWordWrap,
            caption,
        )
    painter.end()
    return canvas


class StoryRecorder:
    """Timed frames of the visible windows -> storyboard.mp4 / .gif + storyboard.html.

    One recorder per story.  set_status(..., recorder=...) hands it the captioned
    image of every step; finish() writes the artefacts into the story directory.
    finish_all_recorders() is called by conftest at test teardown, so a failing
    story still gets its storyboard.
    """

    MIN_FRAME_SECS = 0.8   # shortest time a step is shown in the video
    TAIL_SECS = 2.0        # how long the last frame is held

    def __init__(self, artifact_dir, title=None, *, record_video=None) -> None:
        self.dir = Path(artifact_dir)
        self.title = title or self.dir.name
        self.record_video = _env_flag("SATOCHIP_RECORD_SCREEN") if record_video is None else record_video
        self.shots: list = []
        self.video_secs = 0.0
        self._frames: list = []
        self._prev_image = None
        self._t0 = time.monotonic()
        self.finished = False

    def add(self, shot_name: str, text: str, image) -> None:
        """Record one captioned step; identical consecutive images share a video frame."""
        if self.finished:
            return
        now = time.monotonic()
        self.shots.append({
            "shot": shot_name,
            "text": text,
            "t": round(now - self._t0, 3),
            "wall": time.time(),
            "image": "screenshots/%s.png" % shot_name,
        })
        if image is None or not self.record_video:
            return
        if self._prev_image is not None and image == self._prev_image:
            return
        self._prev_image = image
        frames_dir = self.dir / "frames"
        frames_dir.mkdir(parents=True, exist_ok=True)
        path = frames_dir / ("%03d.png" % len(self._frames))
        image.save(str(path))
        self._frames.append((path, now - self._t0, image.width(), image.height()))

    def finish(self, outcome: Optional[str] = None) -> Optional[Path]:
        """Write screenshots/index.jsonl, the video and storyboard.html. Never raises."""
        if self.finished:
            return None
        self.finished = True
        try:
            (self.dir / "screenshots").mkdir(parents=True, exist_ok=True)
            with (self.dir / "screenshots" / "index.jsonl").open("w", encoding="utf-8") as f:
                for shot in self.shots:
                    f.write(json.dumps(shot) + "\n")
            video = self._write_video() if self.record_video else None
            page = build_storyboard(self.dir, self.title, outcome=outcome, video=video)
        except Exception as exc:  # a storyboard problem must never fail a story
            print("[storyboard] could not build storyboard for %s: %r" % (self.dir, exc))
            return None
        _storyboards.append(page)
        print("[storyboard] %s -> %s" % (self.title, page))
        return page

    def _write_video(self) -> Optional[Path]:
        if not self._frames:
            return None
        ffmpeg = shutil.which("ffmpeg")
        if ffmpeg is None:
            print("[storyboard] ffmpeg not found; frames kept in %s" % (self.dir / "frames"))
            return None
        end = self._frames[-1][1] + self.TAIL_SECS
        self.video_secs = end
        # Frames differ in size when the set of visible windows changes; the
        # encoder needs one canvas, so every frame is padded to the largest.
        canvas_w = max(w for _, _, w, _ in self._frames)
        canvas_h = max(h for _, _, _, h in self._frames)
        canvas_w += canvas_w % 2
        canvas_h += canvas_h % 2
        pad = "pad=%d:%d:(ow-iw)/2:(oh-ih)/2:color=%s" % (canvas_w, canvas_h, _STORY_BACKGROUND.lstrip("#"))
        lines = ["ffconcat version 1.0"]
        for i, (path, t, _, _) in enumerate(self._frames):
            t_next = self._frames[i + 1][1] if i + 1 < len(self._frames) else end
            lines.append("file '%s'" % path.relative_to(self.dir).as_posix())
            lines.append("duration %.3f" % max(self.MIN_FRAME_SECS, t_next - t))
        lines.append("file '%s'" % self._frames[-1][0].relative_to(self.dir).as_posix())
        concat = self.dir / "frames.ffconcat"
        concat.write_text("\n".join(lines) + "\n", encoding="utf-8")

        def run(vf: str, out: Path, *extra: str) -> bool:
            cmd = [ffmpeg, "-hide_banner", "-loglevel", "error", "-y",
                   "-f", "concat", "-safe", "0", "-i", str(concat), "-vf", vf, *extra, str(out)]
            proc = subprocess.run(cmd, capture_output=True, text=True)
            if proc.returncode != 0 or not out.exists():
                print("[storyboard] ffmpeg failed for %s: %s" % (out.name, proc.stderr.strip()[-400:]))
                return False
            return True

        mp4 = self.dir / "storyboard.mp4"
        if not run("fps=10,%s,scale=trunc(iw/2)*2:trunc(ih/2)*2,format=yuv420p" % pad, mp4,
                   "-c:v", "libx264", "-preset", "veryfast", "-crf", "20", "-movflags", "+faststart"):
            return None
        run("fps=2,%s,scale=960:-2:flags=lanczos,split[s0][s1];[s0]palettegen=max_colors=128[p];"
            "[s1][p]paletteuse=dither=bayer:bayer_scale=3" % pad,
            self.dir / "storyboard.gif")
        return mp4


def create_story_recorder(artifact_dir, title=None) -> Optional[StoryRecorder]:
    """Create and register a StoryRecorder, or None when visualisation is off."""
    if not (_env_flag("SATOCHIP_OBSERVE_GUI") or _env_flag("SATOCHIP_RECORD_SCREEN")):
        return None
    recorder = StoryRecorder(artifact_dir, title)
    _active_recorders.append(recorder)
    return recorder


def finish_all_recorders(outcome: Optional[str] = None) -> None:
    """Finish (once) every recorder created since the last call."""
    while _active_recorders:
        _active_recorders.pop(0).finish(outcome)


def _read_jsonl(path: Path) -> list:
    items = []
    if not path.exists():
        return items
    with path.open(encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                try:
                    items.append(json.loads(line))
                except ValueError:
                    pass
    return items


_STORYBOARD_CSS = """
:root { color-scheme: dark; }
body { margin: 0; padding: 24px; background: #0f1218; color: #dfe3ea;
       font: 15px/1.5 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; }
h1 { font-size: 22px; margin: 0 0 4px; }
.meta { color: #9aa4b2; margin: 0 0 16px; }
.badge { display: inline-block; padding: 1px 10px; border-radius: 10px; font-weight: 600; font-size: 13px; }
.passed { background: #1f6f43; } .failed { background: #8a2626; } .skipped { background: #5a5f6a; } .other { background: #5a5f6a; }
video, img.storyboard { display: block; width: 100%; max-width: 1400px; border: 1px solid #2a3140; border-radius: 6px; background: #10131a; }
video { margin-bottom: 24px; }
ol.steps { list-style: none; margin: 0; padding: 0; display: grid; gap: 18px; }
li.step { display: grid; grid-template-columns: 260px 1fr; gap: 18px; align-items: start; }
.caption { background: #161b24; border: 1px solid #2a3140; border-radius: 6px; padding: 10px 12px; }
.caption .n { color: #9ad0ff; font-weight: 700; margin-right: 6px; }
.caption .t { color: #9aa4b2; font-size: 12px; }
.caption p { margin: 6px 0; white-space: pre-wrap; }
.caption button { font: inherit; font-size: 12px; background: #22304a; color: #dfe3ea; border: 1px solid #3a4a66;
                  border-radius: 4px; padding: 2px 10px; cursor: pointer; }
caption, figcaption { color: #9aa4b2; font-size: 12px; }
li.step a { display: block; }
pre.events { margin: 8px 0 0; font: 11px/1.45 ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
             color: #b7c0cd; white-space: pre-wrap; word-break: break-all; max-height: 220px; overflow: auto; }
@media (max-width: 900px) { li.step { grid-template-columns: 1fr; } }
"""

_STORYBOARD_JS = """
function seek(t) {
  var v = document.getElementById('film');
  if (v) { v.currentTime = t; v.play(); }
}
"""


def build_storyboard(artifact_dir, title=None, *, outcome=None, video=None) -> Path:
    """Write storyboard.html for a story directory and return its path.

    Reads screenshots/index.jsonl (captions) and the story's *.jsonl event
    logs, and lays the steps out as a filmstrip: caption, the screenshot, and
    the events that happened while that screenshot was on screen.  With a
    video, each step links to its position in the recording.
    """
    root = Path(artifact_dir)
    title = title or root.name
    shots = _read_jsonl(root / "screenshots" / "index.jsonl")
    if not shots:
        shots = [{"shot": p.stem, "text": "", "image": "screenshots/%s" % p.name}
                 for p in sorted((root / "screenshots").glob("*.png"))]
    events = []
    for log in sorted(root.glob("*.jsonl")):
        events.extend(ev for ev in _read_jsonl(log) if isinstance(ev, dict))
    events.sort(key=lambda ev: ev.get("timestamp", 0))

    bounds = [shot.get("wall", 0) for shot in shots] or [0]
    groups = [[] for _ in bounds]
    for ev in events:
        ts = ev.get("timestamp", 0)
        index = max((i for i, b in enumerate(bounds) if b < ts), default=0)
        groups[index].append(ev)

    steps = []
    for i, shot in enumerate(shots):
        image_path = root / shot.get("image", "")
        picture = ""
        if shot.get("image") and image_path.exists():
            alt = html.escape(shot.get("text", "") or shot.get("shot", ""), quote=True)
            picture = '<a href="%s"><img class="storyboard" loading="lazy" src="%s" alt="%s"></a>' % (
                html.escape(shot["image"], quote=True), html.escape(shot["image"], quote=True), alt)
        has_video = video is not None and video.exists()
        seek_button = ('<button type="button" onclick="seek(%s)">play from %.1fs</button>'
                       % (float(shot.get("t", 0)), float(shot.get("t", 0)))) if has_video else ""
        log = "\n".join(json.dumps(ev, sort_keys=True, ensure_ascii=False) for ev in groups[i])
        events_html = '<pre class="events">%s</pre>' % html.escape(log[:4000]) if log else ""
        steps.append(
            '<li class="step"><div class="caption"><span class="n">%02d</span>'
            '<span class="t">%.1fs</span><p>%s</p>%s</div>%s%s</li>' % (
                i + 1,
                float(shot.get("t", 0)),
                html.escape(shot.get("text", "")),
                seek_button,
                picture,
                events_html,
            )
        )

    badge = {"passed": "passed", "failed": "failed", "skipped": "skipped"}.get(outcome or "", "other")
    has_video = video is not None and video.exists()
    page = string.Template("""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>$title - Satochip user story</title>
<style>$css</style>
</head>
<body>
<h1>$title</h1>
<p class="meta"><span class="badge $badge">$outcome</span>
 &nbsp; card: $card &nbsp; steps: $nsteps &nbsp; events: $nevents &nbsp; generated $generated</p>
$video
<ol class="steps">
$steps
</ol>
<script>$js</script>
</body>
</html>
""").substitute(
        title=html.escape(title),
        css=_STORYBOARD_CSS,
        badge=badge,
        outcome=html.escape((outcome or "unknown").upper()),
        card=html.escape(card_kind()),
        nsteps=len(shots),
        nevents=len(events),
        generated=time.strftime("%Y-%m-%d %H:%M:%S"),
        video='<video id="film" controls preload="metadata" src="storyboard.mp4"></video>' if has_video else "",
        steps="\n".join(steps) or "<li>No screenshots were captured (run with SATOCHIP_OBSERVE_GUI=1).</li>",
        js=_STORYBOARD_JS,
    )
    path = root / "storyboard.html"
    path.write_text(page, encoding="utf-8")
    return path


def storyboard_summary(terminalreporter) -> None:
    """pytest_terminal_summary helper: list the storyboards produced in this run."""
    if _storyboards:
        terminalreporter.section("Satochip user story storyboards")
        for page in _storyboards:
            terminalreporter.write_line("  %s" % page)


# ---------------------------------------------------------------------------
# record_event
# ---------------------------------------------------------------------------

def record_event(event: dict, log_path: Path, events_list: list) -> None:
    """
    Stamp an event with the current timestamp, append it to a list, and
    write a JSON line to the JSONL log file.

    Parameters
    ----------
    event:       Dict describing the event. A "timestamp" key is added automatically.
    log_path:    Path to the .jsonl file (opened in append mode).
    events_list: In-memory list that accumulates events for the current test.
    """
    event["timestamp"] = time.time()
    events_list.append(event)
    with log_path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(event, sort_keys=True) + "\n")


# ---------------------------------------------------------------------------
# require_card_state
# ---------------------------------------------------------------------------

def require_card_state(cc, requires_setup=None, requires_seeded=None):
    """
    Refresh card status and skip the current test if the card is not in the
    expected state.

    Parameters
    ----------
    cc:
        Card controller object with a ``card_get_status()`` method.
    requires_setup:
        If True,  skip when ``setup_done`` is not True (card is blank).
        If False, skip when ``setup_done`` is True (card is already set up).
        If None,  no setup check is performed.
    requires_seeded:
        If True,  skip when ``is_seeded`` is not True (seed not loaded).
        If False, skip when ``is_seeded`` is True (seed already present).
        If None,  no seeded check is performed.

    Returns
    -------
    dict
        The status dict returned by ``card_get_status()``.
    """
    (_, _, _, status) = cc.card_get_status()

    if requires_setup is True and status.get("setup_done") is not True:
        pytest.skip("Card not set up")

    if requires_setup is False and status.get("setup_done") is True:
        pytest.skip("Card already set up")

    if requires_seeded is True and status.get("is_seeded") is not True:
        pytest.skip("Card not seeded")

    if requires_seeded is False and status.get("is_seeded") is True:
        pytest.skip("Card already seeded")

    return status


# ---------------------------------------------------------------------------
# puk_preflight_check
# ---------------------------------------------------------------------------

def puk_preflight_check(cc):
    """
    Safety check: skip if PUK0_remaining_tries is 0 (card permanently locked).

    Parameters
    ----------
    cc:
        Card controller object with a ``card_get_status()`` method.

    Returns
    -------
    int or None
        The value of ``PUK0_remaining_tries`` from the card status, or None if
        the field is absent.
    """
    (_, _, _, status_dict) = cc.card_get_status()
    puk_tries = status_dict.get("PUK0_remaining_tries")

    if puk_tries is not None and puk_tries == 0:
        pytest.skip(
            "PUK0_remaining_tries=0 — card PUK is already exhausted. "
            "The card is permanently locked. Factory-reset required."
        )

    return puk_tries


# ---------------------------------------------------------------------------
# Power control and factory reset
#
# An applet is reset to factory in one of two ways, chosen by its version:
#
#   >= 0.16    one command (INS 0xFD): nothing for the user to do
#   0.12-0.15  the signal protocol: one reset signal (INS 0xFF) per power
#              cycle, FACTORY_RESET_CYCLES power cycles. Any other command,
#              or a second signal in the same power cycle, starts the count
#              over (the card answers FF FF). The card answers FF nn with nn
#              power cycles still to go and FF 00 when done. The user removes
#              and reinserts the card while the status line counts down;
#              there is nothing to click.
#   < 0.12     no factory reset at all.  These applets are below the earliest
#              one the plugin supports (0.12), so nothing resets them here.
#
# A mock card plays the removals itself. An emulated card (scripts/
# satochip_sim.sh) is removed and reinserted through its power control, named
# by SATOCHIP_SIM_CONTROL. A real card is left to the user.
# ---------------------------------------------------------------------------

SUPPORTED_MIN_APPLET_VERSION = 12  # the earliest applet the plugin supports
FACTORY_RESET_CYCLES = 5  # the applet's MAX_RESET_COUNTER
FACTORY_RESET_SIGNAL_MIN_VERSION = 12  # applet 0.12-0.4: "add reset to factory support"
FACTORY_RESET_V3_MIN_VERSION = 16


class _PowerControl:
    """Power control of an emulated card, as offered by scripts/satochip_sim.sh."""

    def __init__(self, endpoint: str) -> None:
        host, _, port = endpoint.rpartition(":")
        try:
            self.address = (host or "127.0.0.1", int(port))
        except ValueError as exc:
            raise ValueError(f"SATOCHIP_SIM_CONTROL must be host:port, not {endpoint!r}") from exc

    def __call__(self, command: str) -> str:
        host, port = self.address
        try:
            with socket.create_connection(self.address, timeout=20) as conn:
                conn.sendall(command.encode("ascii") + b"\n")
                raw = conn.makefile("rb").readline()
        except OSError as exc:
            raise RuntimeError(
                f"power control of the emulated card ({host}:{port}) is not reachable: {exc}"
            ) from exc
        reply = raw.decode(errors="replace").strip()
        if not reply.startswith("OK"):
            raise RuntimeError(f"the emulated card could not '{command}': {reply or 'no reply'}")
        return reply


def power_control() -> Optional[_PowerControl]:
    """The power control of an emulated card, or None for any other card."""
    endpoint = os.environ.get("SATOCHIP_SIM_CONTROL", "").strip()
    return _PowerControl(endpoint) if endpoint else None


def applet_protocol_version(cc: "Any") -> int:
    """The protocol version the card reported, (major << 8) + minor.

    The minor number is the applet version.  0 when the card has not
    reported it yet.
    """
    version = getattr(cc, "protocol_version", None)
    if not version and isinstance(getattr(cc, "_satochip_last_status", None), dict):
        version = cc._satochip_last_status.get("protocol_version")
    return int(version or 0)


def factory_reset_kind(cc: "Any") -> Optional[str]:
    """How the card can be reset to factory: "v3", "signal" or None."""
    version = applet_protocol_version(cc)
    if version >= FACTORY_RESET_V3_MIN_VERSION:
        return "v3"
    if version >= FACTORY_RESET_SIGNAL_MIN_VERSION:
        return "signal"
    return None


def unsupported_applet(cc: "Any") -> Optional[str]:
    """Why the tests cannot use this applet, or None when they can.

    Applets before 0.12 are below the earliest version the plugin supports. A
    blank one answers the status request with "setup not done" instead of its
    version, which only applets before 0.12 do.
    """
    version = applet_protocol_version(cc)
    if version:
        if version < SUPPORTED_MIN_APPLET_VERSION:
            return f"applet 0.{version} is below the earliest supported version, 0.12"
        return None
    if getattr(cc, "setup_done", None) is False:
        return (
            "a blank applet that reports no version, as only applets before 0.12 do; "
            "the earliest supported version is 0.12"
        )
    return None


def _virtual_operator(cc: "Any", action: str) -> None:
    """Play the user's part where no user is present.

    A mock card removes and reinserts itself; an emulated card is removed and
    reinserted through its power control.  A real card is left to the user.
    """
    hook = getattr(cc, "simulate_%s" % action, None)
    if hook is not None:
        hook()
        return
    control = power_control()
    if control is not None:
        control(action)


def _card_in_reader(cc: "Any") -> bool:
    if not getattr(cc, "card_present", False):
        return False
    connection = getattr(getattr(cc, "cardservice", None), "connection", None)
    return hasattr(connection, "transmit")


def _wait_card(cc: "Any", present: bool, timeout: float, app, tick) -> bool:
    """Poll the reader until the card is in the wanted state; False on timeout.

    ``tick(seconds_left)`` is called whenever the countdown changes.
    """
    start = time.time()
    shown = None
    while True:
        if app is not None:
            app.processEvents()
        if _card_in_reader(cc) == present:
            return True
        left = timeout - (time.time() - start)
        if left <= 0:
            return False
        if tick is not None:
            seconds = int(left)
            if seconds != shown:
                shown = seconds
                tick(seconds)
        time.sleep(0.3)


def wait_for_card_absent(cc: "Any", timeout: float = 30.0, app=None, tick=None) -> bool:
    _virtual_operator(cc, "unplug")
    return _wait_card(cc, False, timeout, app, tick)


def wait_for_card_present(cc: "Any", timeout: float = 60.0, app=None, tick=None) -> bool:
    _virtual_operator(cc, "replug")
    return _wait_card(cc, True, timeout, app, tick)


def _reset_signal(cc: "Any", give_up_on) -> "tuple[int, int]":
    """Send the reset signal; returns (sw1, sw2).

    Right after a reinsertion the connector's connection may not be usable
    yet, so connection errors are retried; anything in ``give_up_on`` is not.
    """
    last: Exception = RuntimeError("reset signal not sent")
    for _ in range(10):
        try:
            (_, sw1, sw2) = cc.card_reset_factory_signal()
            return (sw1, sw2)
        except give_up_on:
            raise
        except Exception as exc:  # connection not ready yet
            last = exc
            time.sleep(0.5)
    raise last


def _factory_reset_v3(cc: "Any", status_fn) -> str:
    try:
        from pysatochip.CardConnector import CardSetupNotDoneError
    except ImportError:  # pragma: no cover - pysatochip is always there
        CardSetupNotDoneError = None

    cc.set_mode_factory_reset(True)
    try:
        status_fn("Factory reset: one command, nothing to do for you.", "reset_01_command")
        try:
            cc.card_reset_factory_v3()
        except Exception as exc:
            if CardSetupNotDoneError is not None and isinstance(exc, CardSetupNotDoneError):
                status_fn("The card is already factory-fresh.", "reset_02_already_fresh")
                return "v3"
            raise
    finally:
        cc.set_mode_factory_reset(False)
    status_fn("Factory reset done.", "reset_02_done")
    return "v3"


def _card_errors() -> "tuple[type, type]":
    """(CardNotPresentError, CardResetToFactoryError) of pysatochip."""
    from pysatochip.CardConnector import CardNotPresentError, CardResetToFactoryError

    return CardNotPresentError, CardResetToFactoryError


def _factory_reset_signal(cc: "Any", status_fn, app, timeout_per_step: int) -> str:
    CardNotPresentError, CardResetToFactoryError = _card_errors()
    total = FACTORY_RESET_CYCLES

    def remove(text: str, shot: str) -> None:
        status_fn(f"{text} You have {timeout_per_step} s.", shot)
        if not wait_for_card_absent(
            cc, timeout=timeout_per_step, app=app,
            tick=lambda left: status_fn(f"{text} {left} s.", None),
        ):
            raise RuntimeError("Factory reset timed out waiting for card removal.")

    def reinsert(text: str, shot: str) -> None:
        status_fn(f"{text} You have {timeout_per_step} s.", shot)
        if not wait_for_card_present(
            cc, timeout=timeout_per_step, app=app,
            tick=lambda left: status_fn(f"{text} {left} s.", None),
        ):
            raise RuntimeError("Factory reset timed out waiting for card reinsertion.")
        time.sleep(2.0)

    cc.set_mode_factory_reset(True)
    try:
        remove(f"Remove the card: power cycle 1 of {total}.", "reset_01_remove")
        reinsert("Reinsert the card.", "reset_02_reinsert")
        aborts = 0
        vanished = 0
        while True:
            try:
                (sw1, sw2) = _reset_signal(cc, (CardNotPresentError, CardResetToFactoryError))
            except CardResetToFactoryError:
                break
            except CardNotPresentError:
                vanished += 1
                if vanished > 5:
                    raise RuntimeError("Factory reset failed: the card keeps disappearing.")
                reinsert("The card is not detected. Reinsert the card.", "reset_not_present")
                continue

            if (sw1, sw2) in ((0xFF, 0x00), (0x9C, 0x04)):
                # done, or nothing was set up and there is nothing to erase
                break
            if (sw1, sw2) == (0xFF, 0xFF):
                # another command reached the card during the power cycle
                aborts += 1
                if aborts > 3:
                    raise RuntimeError(
                        "Factory reset aborted by the card three times (FF FF): a command "
                        "other than the reset signal reaches it during a power cycle."
                    )
                remove("The card lost count. Remove the card:", "reset_retry_remove")
                reinsert("Reinsert the card.", "reset_retry_reinsert")
                continue
            if sw1 == 0xFF and 0 < sw2 <= total:
                cycle = total - sw2 + 1
                remove(
                    f"Remove the card: power cycle {cycle} of {total}, {sw2} to go.",
                    f"reset_{2 * cycle - 1:02d}_remove",
                )
                reinsert("Reinsert the card.", f"reset_{2 * cycle:02d}_reinsert")
                continue
            if (sw1, sw2) == (0x6D, 0x00):
                raise RuntimeError(
                    "Factory reset failed: the card does not know the reset signal (error 0x6D00)."
                )
            raise RuntimeError(
                f"Factory reset failed with unexpected error: {hex(256 * sw1 + sw2)}"
            )
        status_fn("Factory reset done.", "reset_done")
        return "signal"
    finally:
        cc.set_mode_factory_reset(False)


def apdu_factory_reset(
    cc: "Any",
    status_fn,
    app=None,
    timeout_per_step: int = 60,
) -> str:
    """Bring the card back to factory state; returns how: "v3" or "signal".

    See the section "Power control and factory reset" above for the two ways.
    An applet without factory reset raises RuntimeError.
    ``status_fn(text, shot_name)`` reports progress to the user; with
    ``shot_name`` None it only refreshes the status line, which is how the
    countdown runs without a screenshot per second.
    """
    kind = factory_reset_kind(cc)
    if kind == "v3":
        return _factory_reset_v3(cc, status_fn)
    if kind == "signal":
        return _factory_reset_signal(cc, status_fn, app, timeout_per_step)
    raise RuntimeError(f"applet 0.{applet_protocol_version(cc)} has no factory reset")
