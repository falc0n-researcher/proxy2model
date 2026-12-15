"""Plain-text tables: aligned columns under an UPPERCASE header row.

Answers are text that a terminal, a pipe, a file and an MCP client all read, so a table is plain text with no
colour in it. On a terminal `cli.ui.paint` colours it afterwards, reading what each column holds from its header
(STATE, STATUS, EVIDENCE, ...). Keep header names to one word, or join words with `_`/`-`: a header row is
recognised as a line of UPPERCASE words, and a column starts where its header word starts.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence

GAP = "  "


def _cell(v) -> str:
    if v is None:
        return "—"
    if isinstance(v, (list, tuple, set)):
        return " ".join(str(x) for x in v) or "—"
    s = str(v).replace("\n", " ")
    return s if s else "—"


def table(head: Sequence[str], rows: Iterable[Sequence], *, indent: int = 2, right: Iterable[int] = (),
          cap: dict[int, int] | None = None) -> list[str]:
    """Lines of an aligned table. `right`: columns aligned right (counts). `cap`: a column's widest cell,
    longer cells end in `…`. The last column is never padded, so lines carry no trailing spaces."""
    head = [h.upper().replace(" ", "_") for h in head]
    body = [[_cell(v) for v in r] for r in rows]
    cap = cap or {}
    for r in body:
        for i, c in cap.items():
            if i < len(r) and len(r[i]) > c:
                r[i] = r[i][:c - 1] + "…"
    n = len(head)
    widths = [max([len(head[i])] + [len(r[i]) for r in body if i < len(r)]) for i in range(n)]
    right = set(right)
    pad = " " * indent

    def line(cells):
        out = []
        for i in range(n):
            c = cells[i] if i < len(cells) else ""
            if i == n - 1 and i not in right:
                out.append(c)
            elif i in right:
                out.append(c.rjust(widths[i]))
            else:
                out.append(c.ljust(widths[i]))
        return (pad + GAP.join(out)).rstrip()
    # a right-aligned header still starts where its column's cells end up: pad it on the left
    return [line(head)] + [line(r) for r in body]


def pairs(items: Iterable[tuple[str, object]], *, indent: int = 2) -> list[str]:
    """`label   value` lines, labels aligned: a summary block, not a table (no header row)."""
    items = [(str(k), _cell(v)) for k, v in items]
    if not items:
        return []
    w = max(len(k) for k, _ in items)
    return [(" " * indent + k.ljust(w) + "   " + v).rstrip() for k, v in items]


def plural(n, noun: str, many: str | None = None) -> str:
    """`1 request`, `3 requests`; `many` for irregular nouns (`1 entry`, `2 entries`)."""
    return f"{n} {noun if n == 1 else (many or noun + 's')}"
