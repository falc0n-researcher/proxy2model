"""Shared by the commands: names, the fingerprint key, saved inputs, loading a model."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time

from ..atomic import atomic_write, is_leftover
from ..ingest.parse import Exchange, add_stats
from ..core.model import from_dict
from ..ingest.redact import set_fingerprint_key
from ..db import store
from . import ui
from ..core.table import plural as _plural


_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


DEFAULT_INPUT = "_default"
EXPORTS = "exports"            # graph.json, graph.graphml and build.svg, inside the model folder


DEFAULT_OUT = "proxy2model-out"


def _out_flag(args) -> str:
    """` --out DIR` when the command used another folder, so a printed hint runs as printed."""
    out = getattr(args, "out", DEFAULT_OUT)
    if not out or out == DEFAULT_OUT:
        return ""
    import shlex
    return f" --out {shlex.quote(out)}"


def _at_least(n: int, what: str):
    def check(v):
        try:
            i = int(v)
        except ValueError:
            raise argparse.ArgumentTypeError(f"{what} must be a whole number (got {v!r})")
        if i < n:
            raise argparse.ArgumentTypeError(f"{what} must be at least {n} (got {i})")
        return i
    return check


def name_for_url(url: str) -> str:
    """The model name for a start URL: its whole host, so two apps on one domain never share a model.

    `https://maxpacs.maxhealthcare.in/` -> `maxpacs.maxhealthcare.in`, `https://www.example.com/` -> `example.com`,
    a port that is not the scheme's default is kept: `http://127.0.0.1:3000/` -> `127.0.0.1-3000`."""
    from urllib.parse import urlsplit
    try:
        u = urlsplit(url if "://" in url else "http://" + url)
        host, port = (u.hostname or "").lower().strip("[]"), u.port
    except ValueError:
        return "app"
    if ":" in host:                                   # an IPv6 address
        host = "ipv6-" + host
    if host.startswith("www.") and host.count(".") >= 2:
        host = host[4:]
    if port and port != {"http": 80, "https": 443}.get(u.scheme):
        host += f"-{port}"
    name = re.sub(r"-{2,}", "-", re.sub(r"[^a-z0-9._-]+", "-", host)).strip(".-_")[:64].rstrip(".-_")
    return name if _NAME_RE.match(name or "") else "app"


def _name(kind: str):
    def check(value: str) -> str:
        if not _NAME_RE.match(value):
            raise argparse.ArgumentTypeError(
                f"{kind} must be letters, digits, '.', '_' or '-' (got {value!r})")
        return value
    return check


def _init_key() -> None:
    """Keep one fingerprint key per user, outside any output directory.

    Fingerprints from separate runs (e.g. one per role) must be comparable, but
    the key must not travel with the outputs — otherwise anyone holding
    model.json could confirm a guessed secret against its fingerprint.
    """
    if os.environ.get("PROXY2MODEL_FP_KEY"):
        return
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.join(os.path.expanduser("~"), ".config")
    path = os.path.join(base, "proxy2model", "fingerprint.key")
    old = os.path.join(base, "burp2model", "fingerprint.key")
    if not os.path.exists(path) and os.path.exists(old) and os.path.getsize(old) >= 16:
        path = old          # keep fingerprints comparable with builds made before the rename
    try:
        if not os.path.exists(path) or os.path.getsize(path) < 16:
            # never run with a missing, empty or truncated key
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with atomic_write(path, "wb", perms=0o600) as f:      # whole or absent, never half a key
                f.write(os.urandom(32))
        with open(path, "rb") as f:
            set_fingerprint_key(f.read())
    except OSError as e:
        print(ui.warn(f"no persistent fingerprint key ({e}); fingerprints from "
                      "separate runs will not match"), file=sys.stderr)


def _inputs_dir(outdir: str) -> str:
    return os.path.join(outdir, "inputs")


INPUTS_VERSION = 1


def _save_input(outdir: str, key: str, exchanges: list[Exchange], stats: dict) -> str:
    """Write an input beside the saved ones; the build puts it in place once its outputs are. Returns its path."""
    d = _inputs_dir(outdir)
    os.makedirs(d, exist_ok=True)
    path = os.path.join(d, f".staging-{os.getpid()}")
    with open(path, "w", encoding="utf-8") as f:
        f.write(json.dumps({"_stats": stats, "_version": INPUTS_VERSION}) + "\n")
        for ex in exchanges:
            f.write(json.dumps(ex.to_record()) + "\n")
    return path


class WriteFailed(Exception):
    """Writing the output failed (a full disk, a read-only folder), as opposed to reading the capture."""


def _stage_input(outdir: str, exchanges, stats: dict) -> tuple[str, int]:
    """Write parsed exchanges straight to a staging file as they stream in, so a large export is never
    held in memory. The stats line goes last, when the counts are final. Returns (path, exchanges written)."""
    d = _inputs_dir(outdir)
    os.makedirs(d, exist_ok=True)
    path = os.path.join(d, f".staging-{os.getpid()}")
    n = 0
    try:
        try:
            f = open(path, "w", encoding="utf-8")
        except OSError as e:
            raise WriteFailed(e) from e
        try:
            for ex in exchanges:                 # reading the capture: its errors are the capture's
                try:
                    f.write(json.dumps(ex.to_record()) + "\n")
                except OSError as e:
                    raise WriteFailed(e) from e
                n += 1
            try:
                f.write(json.dumps({"_stats": stats, "_version": INPUTS_VERSION}) + "\n")
                f.close()
            except OSError as e:
                raise WriteFailed(e) from e
        finally:
            if not f.closed:
                try:
                    f.close()                    # its flush can fail again on a full disk; the first error stands
                except OSError:
                    pass
    except BaseException:
        if os.path.exists(path):
            os.remove(path)
        raise
    return path, n


# Present while a build writes to a folder: {"pid", "started", "stage"}. Stage "committing" means graph.db
# may already hold the new build while the other files do not, so a stopped build there is worth a warning.
BUILDING = ".building"


def _alive(pid: int) -> bool:
    if pid == os.getpid():
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except OSError:
        return True              # it exists, it is just not ours to signal
    return True


def _read_marker(outdir: str) -> dict | None:
    try:
        with open(os.path.join(outdir, BUILDING), encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, dict) and isinstance(d.get("pid"), int) else {"pid": -1}
    except FileNotFoundError:
        return None
    except (OSError, ValueError):
        return {"pid": -1}


def _set_marker(outdir: str, stage: str, started: str | None = None) -> None:
    with atomic_write(os.path.join(outdir, BUILDING)) as f:
        json.dump({"pid": os.getpid(), "started": started or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                   "stage": stage}, f)


def _begin_build(outdir: str) -> str | None:
    """Claim the folder for a build. Returns an error when another live build holds it. What a stopped build
    left (half-written files, a staged input) is removed here, and said."""
    found = _read_marker(outdir)
    if found and _alive(found["pid"]):
        return (f"another proxy2model (pid {found['pid']}) is building in {outdir}; wait for it, "
                f"or delete {os.path.join(outdir, BUILDING)} if that process is not proxy2model")
    swept = 0
    for d in (outdir, os.path.join(outdir, "exports"), _inputs_dir(outdir)):
        for fn in os.listdir(d) if os.path.isdir(d) else ():
            if is_leftover(fn) or (d == _inputs_dir(outdir) and fn.startswith(".staging")):
                try:
                    os.remove(os.path.join(d, fn))
                    swept += 1
                except OSError:
                    pass
    if found or swept:
        print(f"note: an earlier build of this folder was stopped before it finished; removed {_plural(swept, 'file')} it left",
              file=sys.stderr)
    _set_marker(outdir, "preparing")
    return None


def _end_build(outdir: str, keep_marker: bool = False) -> None:
    """Remove this build's staged input, and the claim unless the build stopped with graph.db ahead."""
    for fn in os.listdir(_inputs_dir(outdir)) if os.path.isdir(_inputs_dir(outdir)) else ():
        if fn == f".staging-{os.getpid()}":
            os.remove(os.path.join(_inputs_dir(outdir), fn))
    if keep_marker:
        return
    try:
        os.remove(os.path.join(outdir, BUILDING))
    except OSError:
        pass
    _drop_if_empty(outdir)


def _stopped_build_warning(outdir: str) -> None:
    """Said by every command that reads a build: a stopped build may have left graph.db ahead of the rest."""
    found = _read_marker(outdir)
    if found and found.get("stage") == "committing" and not _alive(found["pid"]):
        print(ui.warn(f"the build started {found.get('started', '?')} stopped while writing; graph.db may hold "
                      "a build the other files do not. Build again to make them agree."), file=sys.stderr)


def _drop_if_empty(outdir: str) -> None:
    """A build that read nothing leaves no folders behind."""
    for d in (_inputs_dir(outdir), outdir):
        try:
            os.rmdir(d)
        except OSError:
            pass


def _clear_inputs(outdir: str, only: str | None = None, keep: str | None = None) -> None:
    d = _inputs_dir(outdir)
    if not os.path.isdir(d):
        return
    for fn in os.listdir(d):
        if fn.endswith(".jsonl") and (only is None or fn == only + ".jsonl") and fn != f"{keep}.jsonl":
            os.remove(os.path.join(d, fn))


def _load_inputs(outdir: str, plan: dict | None = None) -> tuple[list[Exchange], dict, list[str]]:
    """All saved inputs, re-indexed so evidence ids are unique across them. `plan` is a build's inputs before
    they are in place: {"key": name, "path": staged file, "drop": names that go}."""
    d = _inputs_dir(outdir)
    exchanges: list[Exchange] = []
    stats = {"items": 0, "parsed": 0, "skipped": 0}
    names = []
    files = {fn: os.path.join(d, fn) for fn in (os.listdir(d) if os.path.isdir(d) else []) if fn.endswith(".jsonl")}
    if plan:
        for gone in plan["drop"]:
            files.pop(gone + ".jsonl", None)
        files[plan["key"] + ".jsonl"] = plan["path"]
    for fn in sorted(files):
        try:
            with open(files[fn], encoding="utf-8") as f:
                loaded = []
                for line in f:
                    rec = json.loads(line)
                    if "_stats" in rec:
                        if rec.get("_version", 1) > INPUTS_VERSION:
                            raise ValueError(f"saved by a newer proxy2model "
                                             f"(inputs v{rec['_version']})")
                        add_stats(stats, rec["_stats"])
                        continue
                    loaded.append(Exchange.from_record(rec))
        except (ValueError, KeyError, TypeError) as e:
            print(ui.warn(f"skipping unreadable saved input {fn}: {e}\n"
                          f"  re-run the build for that capture (or use --fresh)"), file=sys.stderr)
            continue
        names.append(fn[:-6])
        for ex in loaded:
            ex.index = len(exchanges) + 1
            exchanges.append(ex)
    return exchanges, stats, names


def _scope(args) -> list[str] | None:
    """Normalise --scope values: accept `https://shop.com:443/x` for `shop.com`."""
    if not args.scope:
        return None
    out = []
    for s in args.scope:
        for x in s.split(","):
            x = x.strip().lower()
            if not x:
                continue
            x = re.sub(r"^[a-z][a-z0-9+.-]*://", "", x)   # scheme
            x = x.split("/")[0]                            # path
            if not x.startswith("[") and x.count(":") == 1:
                x = x.split(":")[0]                        # port
            if x:
                out.append(x)
    return out or None


def _db_path(args) -> str | None:
    path = os.path.join(args.out, args.webapp, store.DB_NAME)
    if not os.path.exists(path):
        ui.fail(f"no graph database at {path}\nbuild it first: proxy2model build FILE -w "
                f"{os.path.basename(os.path.dirname(path)) or 'NAME'}")
        return None
    _stopped_build_warning(os.path.dirname(path))
    return path


def _model_path(args) -> str | None:
    path = os.path.join(args.out, args.webapp, "model.json")
    if not os.path.exists(path):
        ui.fail(f"no model at {path}\nbuild it first: proxy2model build FILE -w "
                f"{os.path.basename(os.path.dirname(path)) or 'NAME'}")
        return None
    _stopped_build_warning(os.path.dirname(path))
    return path


def _reload(path: str):
    try:
        with open(path, encoding="utf-8") as f:
            return from_dict(json.load(f))
    except (OSError, ValueError, KeyError, TypeError) as e:
        ui.fail(f"could not load {path}: {e}\nbuild again to regenerate it")
        return None
