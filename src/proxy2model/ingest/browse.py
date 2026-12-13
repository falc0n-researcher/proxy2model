"""
Record a browser you use yourself: every in-scope request any tab makes, with its response.

`proxy2model browse` opens Chrome with a fresh profile and attaches to it over the DevTools
Protocol. Every tab, popup, frame and worker is attached as it appears, paused until its network
is being recorded, so even the first request of a new tab is kept. Out-of-scope requests are never
recorded; nothing is blocked, so the app works as it would without proxy2model.

Recorded exchanges become Burp-style <item>s and go through the same parser and masking as an
export (see live.py); nothing raw is written.
"""

from __future__ import annotations

import threading
import time
from xml.etree.ElementTree import Element

from .browser import _Rec, CDP, WebSocket, rec_to_item, take_body

# targets whose traffic is the app's: tabs, popups, out-of-process frames, workers
_RECORDED = frozenset({"page", "iframe", "worker", "shared_worker", "service_worker"})
# images, fonts, media and stylesheets name no endpoint and carry no app logic: not recorded
_SKIPPED = frozenset({"Image", "Font", "Media", "Stylesheet"})


class Recorder(threading.Thread):
    """Records one browser over its own DevTools connection until stopped or the browser goes away.

    `on_items` gets a list of <item>s about twice a second while anything new was recorded."""

    def __init__(self, ws_url: str, in_scope, on_items, max_body: int = 5 * 1024 * 1024):
        super().__init__(daemon=True)
        self.ws_url, self.in_scope, self.on_items, self.max_body = ws_url, in_scope, on_items, max_body
        self.stop = threading.Event()
        self.ready = threading.Event()
        self.recs: dict[tuple[str, str], _Rec] = {}
        self.done: list[_Rec] = []
        self.recorded = 0
        self.assets_skipped = 0
        self.seen_once: set[tuple] = set()
        self.repeats_skipped = 0
        self.sockets: dict[tuple[str, str], _Rec] = {}     # WebSocket handshakes being recorded
        self.frames = 0
        self.unfinished = 0                             # requests still loading when the session ended
        self.pages_recording = 0                        # tabs whose network is being recorded
        self.error: str | None = None

    def run(self) -> None:
        try:
            self.cdp = CDP(WebSocket(self.ws_url))
            open_pages = sum(t.get("type") == "page" for t in
                             self.cdp.call("Target.getTargets").get("targetInfos", []))
            self.cdp.call("Target.setAutoAttach", {"autoAttach": True, "waitForDebuggerOnStart": True,
                                                   "flatten": True})
            # ready only once the tabs already open record: they are not held at start like new ones,
            # and the start page is loaded into one of them as soon as this says ready
            end = time.monotonic() + 10
            while self.pages_recording < open_pages and time.monotonic() < end and not self.stop.is_set():
                ev = self.cdp.next_event(0.1)
                if ev is not None:
                    self._on_event(ev)
            self.ready.set()
            last = time.monotonic()
            while not self.stop.is_set():
                ev = self.cdp.next_event(0.2)
                if ev is not None:
                    self._on_event(ev)
                if self.done and time.monotonic() - last > 0.5:
                    self._emit()
                    last = time.monotonic()
            self._drain()
        except (ConnectionError, OSError):
            pass                                        # the browser was closed
        except Exception as e:                          # report, never take the session down with it
            self.error = f"{type(e).__name__}: {e}"
        finally:
            self.unfinished = len(self.recs)
            self.ready.set()
            self._emit()

    def _drain(self, quiet: float = 0.3, limit: float = 3.0) -> None:
        """Asked to stop: handle what the browser already sent, so the last requests are not lost.
        Stops after `quiet` seconds without an event, or `limit` seconds in all."""
        end = time.monotonic() + limit
        while time.monotonic() < end:
            ev = self.cdp.next_event(quiet)
            if ev is None:
                return
            self._on_event(ev)

    def _emit(self) -> None:
        items: list[Element] = []
        while self.done:
            item = rec_to_item(self.done.pop(0), self.in_scope)
            if item is not None:
                items.append(item)
        if items:
            self.recorded += len(items)
            self.on_items(items)

    def _call(self, method: str, params: dict | None, session: str, timeout: float = 10.0):
        try:
            return self.cdp.call(method, params, session, timeout)
        except (RuntimeError, TimeoutError):
            return {}

    def _on_event(self, ev: dict) -> None:
        m, p, sid = ev["method"], ev.get("params", {}), ev.get("sessionId")
        if m == "Target.attachedToTarget":
            child, kind = p["sessionId"], p["targetInfo"].get("type")
            if kind in _RECORDED:
                self._call("Network.enable", {}, child)
                # a cached script or page would be recorded without its body, or not at all
                self._call("Network.setCacheDisabled", {"cacheDisabled": True}, child)
                if kind in ("page", "iframe"):           # its frames and workers, as they appear
                    self._call("Target.setAutoAttach", {"autoAttach": True, "waitForDebuggerOnStart": True,
                                                        "flatten": True}, child)
                if kind == "page":
                    self.pages_recording += 1
            if p.get("waitingForDebugger"):
                self._call("Runtime.runIfWaitingForDebugger", {}, child)
            return
        if m == "Target.detachedFromTarget":
            gone = p.get("sessionId")
            for key in [k for k in self.recs if k[0] == gone]:
                del self.recs[key]
            return
        if not sid or not m.startswith("Network."):
            return
        key = (sid, p.get("requestId", ""))
        if m.startswith("Network.webSocket"):
            self._socket(m, p, key)
            return
        if m == "Network.requestWillBeSent":
            if p.get("redirectResponse") and key in self.recs:
                old = self.recs.pop(key)
                old.resp, old.redirect = p["redirectResponse"], True
                self.done.append(old)
            if not self.in_scope(p["request"].get("url", "")):
                return
            if p.get("type") in _SKIPPED:
                self.assets_skipped += 1
                return
            # with the cache off, every page load fetches each script and CORS preflight again;
            # the first copy says all the later ones would
            if p.get("type") == "Script" or p["request"].get("method") == "OPTIONS":
                once = (p["request"].get("method"), p["request"].get("url"))
                if once in self.seen_once:
                    self.repeats_skipped += 1
                    return
                self.seen_once.add(once)
            rec = _Rec(key[1])
            rec.req, rec.rtype = p["request"], p.get("type", "")
            rec.post = rec.req.get("postData")
            self.recs[key] = rec
        elif key not in self.recs:
            return
        elif m == "Network.requestWillBeSentExtraInfo":
            self.recs[key].extra_req = p.get("headers")
        elif m == "Network.responseReceived":
            self.recs[key].resp = p["response"]
        elif m == "Network.responseReceivedExtraInfo":
            self.recs[key].extra_resp = p.get("headers")
        elif m == "Network.loadingFinished":
            rec = self.recs.pop(key)
            if rec.resp:
                self._body(sid, rec)
                self.done.append(rec)
        elif m == "Network.loadingFailed":
            self.recs.pop(key, None)

    def _socket(self, m: str, p: dict, key) -> None:
        """A WebSocket is recorded as its handshake (GET, 101); frames are only counted."""
        if m == "Network.webSocketCreated":
            url = p.get("url", "")
            http_url = "https" + url[3:] if url.startswith("wss:") else "http" + url[2:] if url.startswith("ws:") else url
            if self.in_scope(http_url):
                rec = _Rec(key[1])
                rec.req, rec.rtype = {"url": http_url, "method": "GET", "headers": {}}, "WebSocket"
                self.sockets[key] = rec
        elif key not in self.sockets:
            return
        elif m == "Network.webSocketWillSendHandshakeRequest":
            self.sockets[key].req["headers"] = (p.get("request") or {}).get("headers") or {}
        elif m == "Network.webSocketHandshakeResponseReceived":
            rec = self.sockets[key]
            rec.resp = p.get("response") or {}
            rec.extra_req = rec.resp.get("requestHeaders") or None
            self.done.append(rec)
        elif m in ("Network.webSocketFrameSent", "Network.webSocketFrameReceived"):
            self.frames += 1
        elif m == "Network.webSocketClosed":
            self.sockets.pop(key, None)

    def _body(self, sid: str, rec: _Rec) -> None:
        take_body(rec, self._call("Network.getResponseBody", {"requestId": rec.id}, sid, 15), self.max_body)
        if rec.req.get("hasPostData") and rec.post is None:
            rec.post = self._call("Network.getRequestPostData", {"requestId": rec.id}, sid, 5).get("postData")
