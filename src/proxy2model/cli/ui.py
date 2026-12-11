"""Terminal output: a little colour on a terminal, plain text when piped or NO_COLOR is set."""

from __future__ import annotations

import contextlib
import os
import re
import sys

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
