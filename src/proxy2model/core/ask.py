"""Which question is being asked. No language model: a question is a topic, filler words and perhaps a path.

Answering a question nobody asked is worse than refusing one, so every word has to be known. "missing rate limit on
login" holds the topic word "missing", but listing the model's unknowns is not an answer to it. The report's Ask box
reads the same tables, so both refuse the same things.
"""

from __future__ import annotations

import re

# topic -> the words that name it. The first two are nouns any question may use; the rest are what it is about.
TOPICS = {
    "list-apis": "api apis endpoint endpoints url urls",
    "list-routes": "route routes page pages",
    "reconcile": "reconcile code runtime javascript js bundle referenced static-only unwalked",
    "third-parties": "third party parties third-party third-parties vendor vendors external",
    "auth-surface": "auth auth-surface authentication role roles cookie cookies session sessions credential "
                    "credentials trust login",
    "unknowns": "unknown unknowns missing gap gaps open question questions",
    "parameters": "param params parameter parameters field fields input inputs",
    "secrets": "secret secrets token tokens masked",
    "privileged": "privileged privilege admin internal",
    "errors": "error errors fail fails failed failing failure failures 4xx 5xx",
    "shape": "shape summary overview stats",
    "archived": "archived archive archives wayback historical history historic",
}
FILLER = """a an the this that these those it its is are was were be been do does did has have had can could there any all
 every each only ever of in on at to for from by with and or vs as i me we you my our your who what which
 where when how many much show list give tell find see seen saw get got gets say says name names named call calls called
 caller callers use uses used using send sends sent request requests requested return returns returned come comes came
 app application site capture captured traffic model host hosts need needs require requires about known looking look but still
 take takes accept accepts
 status statuses method methods now anymore currently today""".split()
# These turn a question round. Only the NEGATABLE topics and questions about one path have an answer for that.
NEGATIONS = ("not", "never", "without", "no")
NOUNS = ("list-apis", "list-routes")
# Topics whose answer lists both sides, so "not" cannot turn them round: "named in code but never called",
# "archived but not seen now".
NEGATABLE = ("reconcile", "archived")
METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")

_TOPIC_OF = {w: t for t, words in TOPICS.items() for w in words.split()}
_PHRASES = {"code vs runtime": "reconcile", "credential leak": "secrets", "not known": "unknowns"}
_PATH = re.compile(r"https?://[^\s\"'`,]+|(?<![^\s\"'`(])/[^\s\"'`,]*")
_WORD = re.compile(r"[^\W_][\w'\u2019-]*")


def tables() -> dict:
    """The rules as data, for the report's Ask box."""
    return {"topics": _TOPIC_OF, "filler": FILLER, "negations": list(NEGATIONS), "phrases": _PHRASES,
            "nouns": list(NOUNS), "methods": list(METHODS),
            "negatable": list(NEGATABLE)}


def read(question: str) -> dict:
    """{"topic", "paths", "method", "unread", "topics"}. `topic` is None when the question is not supported: `unread`
    holds the words nothing here understands, and two entries in `topics` mean it asks two things at once."""
    paths = [p.rstrip("?.!;:)") or "/" for p in _PATH.findall(question)]
    rest = _PATH.sub(" ", question)
    words = [re.sub(r"['\u2019]s$", "", w) for w in _WORD.findall(rest)]       # what's, who's
    method = next((w for w in words if w in METHODS), None)
    low = " ".join(w.lower().replace("_", "-") for w in words)
    for phrase, topic in _PHRASES.items():
        if phrase in low:
            return {"topic": topic, "topics": [topic], "paths": paths, "method": method, "unread": []}
    # "POST endpoints" would need a filter no list here has; a method only narrows a question about one path
    words = [w.lower() for w in words if w not in METHODS or not paths]
    words = [w.replace("_", "-") for w in words]
    topics = list(dict.fromkeys(_TOPIC_OF[w] for w in words if w in _TOPIC_OF))
    about = [t for t in topics if t not in NOUNS] or topics[:1]
    turned = () if paths or (len(about) == 1 and about[0] in NEGATABLE) else NEGATIONS
    unread = [w for w in dict.fromkeys(words) if w not in _TOPIC_OF and w not in FILLER and
              (w not in NEGATIONS or w in turned)]
    if method and not paths and method.lower() not in unread:
        unread.append(method.lower())
    ok = not unread and len(about) == 1
    return {"topic": about[0] if ok else None, "topics": about, "paths": paths, "method": method, "unread": unread}
