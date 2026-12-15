"""Terminal output: a little colour on a terminal, plain text when piped or NO_COLOR is set."""

from __future__ import annotations

import contextlib
import io
import os
import re
import shutil
import sys
import threading
import time

_CODES = {"bold": "1", "dim": "2", "accent": "38;5;208", "green": "32", "yellow": "33", "red": "31", "cyan": "36",
          "magenta": "35", "blue": "34"}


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


def fail(*parts, sep: str = " ", **_ignored) -> None:
    """An error, the same way everywhere: `error: what went wrong` in red, then any further lines indented.
    Takes print()'s arguments, so a print(..., file=sys.stderr) before `return 2` becomes ui.fail(...)."""
    text = sep.join(str(p) for p in parts).strip("\n")
    if text.lower().startswith("error:"):
        text = text[6:].lstrip()
    first, *rest = text.split("\n")
    out = [style("error:", "red", "bold", stream=sys.stderr) + " " + first]
    out += [("  " + ln if ln and not ln.startswith(" ") else ln) for ln in rest]
    print("\n".join(out), file=sys.stderr, flush=True)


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


# ------------------------------------------------------------------ painting plain answers ----------------
#
# Answers are plain text (core/table.py): the same text goes to a pipe, a file and an MCP client. On a terminal
# `paint` colours it, reading what each table column holds from its UPPERCASE header. Nothing is added or
# removed, so a painted answer says exactly what the plain one does.

_STATE = {"BOTH": "green", "RUNTIME_ONLY": "cyan", "STATIC_ONLY": "yellow", "ARCHIVED_ONLY": "magenta",
          "ARCHIVED_AND_CAPTURED": "green", "ARCHIVED_NOT_FOUND": "dim", "OBSERVED": "green", "INFERRED": "yellow",
          "yes": "green", "no": "dim", "open": "yellow", "ok": "green", "skip": "dim", "error": "red", "failed": "red"}
_FOOT = ("searched:", "limit:", "Source:", "absence =", "values are never", "archived =", "note:")
_HEADING = re.compile(r"^[A-Z][A-Z0-9 _/&'-]{2,}(?:\s+[—(].*)?$")
_HEADER_WORD = re.compile(r"^[A-Z][A-Z0-9_./-]*$")
_LABEL = re.compile(r"^(\s+)(known|unknown|why|next|how|via|reached|try|read as|ask again|note|ended|"
                    r"compare two|evidence|roles?|scope|input|first|last|sources?):(\s)")
_EV = re.compile(r"\b(?:ev|arc)_\d+\b|\bev_\?")
_STATUS_TOK = re.compile(r"\b([1-5]\d\d)\b")
_MARK = re.compile(r"^(\s+)([+~\-−✓✗!?•·])(\s)")
_RANK = re.compile(r"^(#\d+|\s*\[\s*\d+\])")


def _status_colour(code: int) -> str:
    return "green" if code < 300 else "cyan" if code < 400 else "yellow" if code < 500 else "red"


def _paint_cell(name: str, cell: str, st) -> str:
    raw = cell.strip()
    if not raw or raw == "—":
        return st(cell, "dim")
    lead, trail = cell[:len(cell) - len(cell.lstrip())], cell[len(cell.rstrip()):]
    name = name.rsplit(".", 1)[-1]                         # BQL columns: node.state, resp.code
    if name in ("STATE", "STATES", "EDGE", "RESULT", "OUTCOME", "SEEN"):
        colour = _STATE.get(raw)
        return lead + (st(raw, colour) if colour else raw) + trail
    if name in ("STATUS", "STATUSES", "HTTP", "CODE"):
        return _STATUS_TOK.sub(lambda m: st(m.group(1), _status_colour(int(m.group(1)))), cell)
    if name in ("EVIDENCE", "EV", "ID", "IN_CAPTURE", "SOURCE", "SOURCES", "FIRST", "LAST", "WHEN", "BUILT"):
        return st(cell, "dim")
    if name in ("METHOD",):
        return lead + st(raw, "bold") + trail
    if name in ("ADDED", "NEW"):
        return lead + st(raw, "green") + trail
    if name in ("GONE", "REMOVED"):
        return lead + st(raw, "red") + trail
    return cell


def paint(text: str, stream=None) -> str:
    """Colour a plain answer for a terminal; unchanged when colour is off (piped, NO_COLOR, TERM=dumb)."""
    stream = stream or sys.stdout
    if not color_on(stream):
        return text
    st = lambda t, *n: style(t, *n, stream=stream)
    out: list[str] = []
    cols: list[tuple[int, int, str]] | None = None       # (start, end, header) of the table being painted
    indent = 0
    all_lines = text.split("\n")
    for i, line in enumerate(all_lines):
        stripped = line.strip()
        lead = len(line) - len(line.lstrip())
        words = stripped.split()
        if cols is not None and (not stripped or lead < indent or (words and words[0].endswith(":"))):
            cols = None
        if cols is not None:
            cells = []
            for j, (a, b, name) in enumerate(cols):
                end = b if j < len(cols) - 1 else len(line)
                cells.append(_paint_cell(name, line[a:end], st))
            out.append(line[:cols[0][0]] + "".join(cells))
            continue
        if len(words) >= 2 and lead > 0 and all(_HEADER_WORD.match(w) for w in words) \
                and not any(w in _STATE for w in words):
            starts, pos = [], 0
            for w in words:
                at = line.index(w, pos)
                starts.append((at, w))
                pos = at + len(w)
            cols = [(a, starts[k + 1][0] if k + 1 < len(starts) else 10 ** 6, w) for k, (a, w) in enumerate(starts)]
            cols[0] = (lead, cols[0][1], cols[0][2])
            indent = lead
            out.append(st(line, "dim", "bold"))
            continue
        if stripped.startswith(_FOOT):
            if stripped.startswith("limit:"):
                before, rest = line.split("limit:", 1)
                out.append(before + st("limit:", "yellow") + st(rest, "dim"))
            else:
                out.append(st(line, "dim"))
            continue
        nxt = all_lines[i + 1] if i + 1 < len(all_lines) else ""
        m = _RANK.match(line)
        if m:
            out.append(st(m.group(1), "accent", "bold") + st(line[m.end():], "bold"))
            continue
        if lead == 0 and stripped and (i == 0 or _HEADING.match(stripped)
                                       or (nxt.startswith(" ") and nxt.strip() and not stripped.startswith(_FOOT))):
            out.append(st(line, "bold", "accent") if _HEADING.match(stripped) else st(line, "bold"))
            continue
        m = _MARK.match(line)
        if m:
            colour = {"+": "green", "~": "yellow", "-": "red", "−": "red", "✓": "green", "✗": "red",
                      "!": "yellow", "?": "yellow"}.get(m.group(2), "dim")
            line = m.group(1) + st(m.group(2), colour, "bold") + line[m.end(2):]
        m = _LABEL.match(line)
        if m:
            line = m.group(1) + st(m.group(2) + ":", "dim") + line[m.end(2) + 1:]
        line = _EV.sub(lambda mm: st(mm.group(0), "dim"), line)
        out.append(line)
    return "\n".join(out)


@contextlib.contextmanager
def painted():
    """Collect what a command prints to stdout and paint it on the way out (plain when piped)."""
    real = sys.stdout
    buf = io.StringIO()
    try:
        with contextlib.redirect_stdout(buf):
            yield
    finally:
        text = buf.getvalue()
        if text:
            real.write(paint(text.rstrip("\n"), real) + "\n")
            real.flush()
