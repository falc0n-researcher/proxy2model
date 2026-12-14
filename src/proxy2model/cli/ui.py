"""Terminal output: a little colour on a terminal, plain text when piped or NO_COLOR is set."""

from __future__ import annotations

import contextlib
import os
import re
import shutil
import sys
import threading
import time

_CODES = {"bold": "1", "dim": "2", "accent": "38;5;208", "green": "32", "yellow": "33", "red": "31", "cyan": "36"}


# Names in a capture are written by the site: one holding an escape code could clear the screen, rename the window
# or reorder the line it is printed on. Everything but the colours this tool prints itself is shown, not obeyed.
_CONTROL = re.compile("(\x1b\\[(?:0|1|2|3[0-7]|97|38;5;\\d{1,3})(?:;(?:0|1|2|3[0-7]|97|38;5;\\d{1,3}))*m)|"
                      "[\x00-\x08\x0b-\x1f\x7f-\x9f\u200e\u200f\u2028-\u202e\u2066-\u2069]")


def visible(text: str) -> str:
    """The text with control characters written out (`\\u001b`), which is also how JSON and Cypher spell them."""
    return _CONTROL.sub(lambda m: m.group(1) or f"\\u{ord(m.group(0)):04x}", text)


class _Printed:
    """A stream that passes everything through `visible`."""

    def __init__(self, stream):
        self._stream = stream

    def write(self, text: str) -> int:
        self._stream.write(visible(text))
        return len(text)

    def writelines(self, lines) -> None:
        for line in lines:
            self.write(line)

    def __getattr__(self, name):
        return getattr(self._stream, name)


@contextlib.contextmanager
def printed_safely():
    with contextlib.redirect_stdout(_Printed(sys.stdout)), contextlib.redirect_stderr(_Printed(sys.stderr)):
        yield


def color_on(stream=None) -> bool:
    stream = stream or sys.stdout
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    return hasattr(stream, "isatty") and stream.isatty() and os.environ.get("TERM") != "dumb"


def style(text, *names: str, stream=None) -> str:
    if not names or not color_on(stream):
        return str(text)
    return "\033[" + ";".join(_CODES[n] for n in names) + "m" + str(text) + "\033[0m"


def title(command: str, subject: str = "") -> str:
    """`proxy2model · build · shop`"""
    parts = [style("proxy2model", "bold", "accent"), style(command, "bold")]
    if subject:
        parts.append(subject)
    return style(" · ", "dim").join(parts)


def row(label: str, value: str, width: int = 8) -> str:
    """One `  label   value` line; continuation lines of `value` line up under it."""
    pad = " " * (width + 4)
    lines = str(value).split("\n")
    out = "  " + style(label.ljust(width), "dim") + "  " + lines[0]
    return "\n".join([out] + [pad + ln for ln in lines[1:]])


def stat(n, noun: str) -> str:
    """`3 routes`, `1 host`: the count bold, the noun plural when it should be."""
    return f"{style(n, 'bold')} {noun if n == 1 else noun + 's'}"


def files(entries: list[tuple[str, str]]) -> str:
    """Aligned `name   what it is` lines."""
    w = max(len(n) for n, _ in entries)
    return "\n".join(f"{n.ljust(w)}   {style(d, 'dim')}" for n, d in entries)


def ok(msg: str) -> str:
    return style("✓", "green", stream=sys.stderr) + " " + msg


def warn(msg: str) -> str:
    return style("warning:", "yellow", stream=sys.stderr) + " " + msg


def error(msg: str) -> str:
    return style("error:", "red", "bold", stream=sys.stderr) + " " + msg


# ------------------------------------------------------------------ verbosity, stages, live progress --

LEVEL = 1          # 0 = -q (errors and the report path), 1 = normal, 2 = -v (every page and every skip)


def set_level(quiet: bool = False, verbose: bool = False) -> None:
    global LEVEL
    LEVEL = 0 if quiet else 2 if verbose else 1


def width() -> int:
    return max(40, shutil.get_terminal_size((100, 24)).columns)


_SGR = re.compile(r"\x1b\[[0-9;]*m")


def clip(text: str, n: int) -> str:
    """Cut a line to `n` visible characters (colour codes do not count), ending in `…` when cut."""
    if len(_SGR.sub("", text)) <= n:
        return text
    out, seen = [], 0
    for part in re.split(r"(\x1b\[[0-9;]*m)", text):
        if part.startswith("\x1b["):
            out.append(part)
            continue
        room = n - 1 - seen
        if room <= 0:
            continue
        out.append(part[:room])
        seen += len(part[:room])
    return "".join(out) + "…" + ("\033[0m" if "\x1b[" in text else "")


def duration(sec: float) -> str:
    """`0.4s`, `21s`, `5:09`, `1:02:44`"""
    if sec < 10:
        return f"{sec:.1f}s"
    if sec < 60:
        return f"{sec:.0f}s"
    m, s = divmod(int(sec), 60)
    return f"{m}:{s:02d}" if m < 60 else f"{m // 60}:{m % 60:02d}:{s:02d}"


def num(n) -> str:
    """`3,000`"""
    return f"{n:,}" if isinstance(n, int) else str(n)


def plural(n: int, noun: str, many: str | None = None) -> str:
    return f"{num(n)} {noun if n == 1 else (many or noun + 's')}"


_MARKS = {"ok": ("✓", "green"), "warn": ("!", "yellow"), "fail": ("✗", "red"), "skip": ("·", "dim")}
_STAGE = 9         # name column of a stage line


def stage(kind: str, name: str, took: float | None, lines: list[str]) -> str:
    """`  ✓ crawl      0:12   28 requests · 1 page state`, further lines aligned under the first."""
    mark, colour = _MARKS[kind]
    head = (f"  {style(mark, colour, 'bold', stream=sys.stderr)} {style(name.ljust(_STAGE), 'bold', stream=sys.stderr)}"
            f"{(duration(took) if took is not None else '').rjust(6)}   ")
    pad = " " * (4 + _STAGE + 6 + 3)
    lines = lines or [""]
    return "\n".join([head + lines[0]] + [pad + ln for ln in lines[1:]])


def say(kind: str, msg: str) -> None:
    """A line about something that happened, on stderr: `  ! login answered 401; crawling without it`."""
    if LEVEL == 0 and kind != "fail":
        return
    mark, colour = _MARKS[kind]
    print(f"  {style(mark, colour, 'bold', stream=sys.stderr)} {msg}", file=sys.stderr, flush=True)


class _Above:
    """sys.stderr while a live line is shown: anything printed goes above it, never through it."""

    def __init__(self, live, inner):
        self._live, self._inner = live, inner

    def write(self, text: str) -> int:
        with self._live._lock:
            self._live._wipe()
            n = self._inner.write(text)
            self._live._partial = not text.endswith("\n")
        return n

    def flush(self):
        self._inner.flush()

    def __getattr__(self, name):
        return getattr(self._inner, name)


class Live:
    """One status line, redrawn in place on a terminal (spinner, elapsed time, whatever `render` says).

    Piped or in CI it prints a plain line every `every` seconds instead, without control codes.
    `render(elapsed)` returns plain text; anything from the site in it is shown, not obeyed."""

    SPIN = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"

    def __init__(self, render, every: float = 15.0):
        self.render, self.every = render, every
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._shown = self._partial = False
        self._thread = None

    def __enter__(self):
        self.t0 = time.monotonic()
        if LEVEL == 0:
            return self
        self._outer = sys.stderr
        raw = getattr(self._outer, "_stream", self._outer)          # under printed_safely(): the real stream
        self._raw = raw
        self.tty = hasattr(raw, "isatty") and raw.isatty() and os.environ.get("TERM") != "dumb"
        if self.tty:
            sys.stderr = _Above(self, self._outer)
            self._thread = threading.Thread(target=self._spin, daemon=True)
        else:
            self._thread = threading.Thread(target=self._plain, daemon=True)
        self._thread.start()
        return self

    def elapsed(self) -> float:
        return time.monotonic() - self.t0

    def _text(self) -> str:
        try:
            return visible(str(self.render(self.elapsed())))
        except Exception:                                     # a status line must never break the run
            return ""

    def _wipe(self) -> None:
        if self._shown:
            self._raw.write("\r\033[2K")
            self._shown = False

    def _spin(self) -> None:
        i = 0
        while not self._stop.wait(0.1):
            i += 1
            line = clip(style(self.SPIN[i % len(self.SPIN)], "accent", stream=self._raw) + " " + self._text(),
                        width() - 3)
            with self._lock:
                if self._partial:
                    continue
                self._raw.write("\r\033[2K  " + line)
                self._raw.flush()
                self._shown = True

    def _plain(self) -> None:
        while not self._stop.wait(self.every):
            print(f"  … {self._text()}", file=self._outer, flush=True)

    def __exit__(self, *exc):
        self._stop.set()
        if self._thread:
            self._thread.join(1)
            if self.tty:
                with self._lock:
                    self._wipe()
                    self._raw.flush()
                sys.stderr = self._outer
        return False
