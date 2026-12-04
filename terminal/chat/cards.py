"""Terminal cards shared in the chat: ["lt-card", dashboard_id, card_id, ticker?] event tags.

A tag only becomes a link when the dashboard and the card exist in the shipped layout (local/dashboards.json) and the
ticker, if any, is a plain symbol. Anything else is answered as inert plain text, so a remote message can never make the
terminal open something it does not know. The layout index is cached by (path, mtime, size) and re-read when it changes.
"""

import json
import re
import threading
from pathlib import Path

import local_paths

TAG = "lt-card"
MAX_CARDS = 4                                   # cards resolved per event; the rest are ignored
MAX_LABEL = 160
TICKER_RE = re.compile(r"^[A-Za-z0-9^][A-Za-z0-9.^=_-]{0,23}$")

_lock = threading.Lock()
_cache: dict = {}                               # resolved path -> ((mtime_ns, size), index)


def _str(v) -> str:
    return v if isinstance(v, str) else ""


def _build(data) -> dict:
    """{(dashboard_id, card_uid): card info} from the parsed dashboards.json."""
    dashboards = data.get("dashboards") if isinstance(data, dict) else data
    titles = data.get("titles") if isinstance(data, dict) else None
    titles = titles if isinstance(titles, dict) else {}
    if not isinstance(dashboards, list):
        raise ValueError("dashboards is not a list")
    index: dict = {}
    for d in dashboards:
        if not isinstance(d, dict) or not _str(d.get("id")):
            continue
        groups = [g for g in (d.get("groups") or []) if isinstance(g, dict)] if isinstance(d.get("groups"), list) else []
        symbol_groups = [_str(g.get("name")) for g in groups if g.get("paramName") == "symbol" and _str(g.get("name"))]
        for t in d.get("tabs") or []:
            if not isinstance(t, dict) or not isinstance(t.get("items"), list):
                continue
            for it in t["items"]:
                if not isinstance(it, dict) or not _str(it.get("uid")):
                    continue
                key = (d["id"], it["uid"])
                if key in index:
                    continue
                mine = it.get("groups") if isinstance(it.get("groups"), list) else []
                sym = next((g for g in symbol_groups if g in mine), "")
                wid = _str(it.get("widgetId"))
                title = _str(it.get("title")) or _str(it.get("name")) or _str(titles.get(wid)) or wid or it["uid"]
                index[key] = {"dashboard_id": d["id"], "dashboard_name": _str(d.get("name")) or d["id"],
                              "tab_id": _str(t.get("id")), "tab_name": _str(t.get("name")) or _str(t.get("id")),
                              "card_id": it["uid"], "title": title, "symbol_group": sym}
    return index


def _index(dashboards_path: Path | None) -> dict | None:
    """The card index of dashboards.json, or None when it is missing or unreadable."""
    path = Path(dashboards_path) if dashboards_path is not None else Path(local_paths.DASHBOARDS_FILE)
    try:
        resolved = path.resolve()
        st = resolved.stat()
    except OSError:
        return None
    sig = (st.st_mtime_ns, st.st_size)
    with _lock:
        hit = _cache.get(resolved)
        if hit and hit[0] == sig:
            return hit[1]
    try:
        index = _build(json.loads(resolved.read_text(encoding="utf-8")))
    except (OSError, ValueError, TypeError, AttributeError):
        with _lock:
            _cache.pop(resolved, None)
        return None
    with _lock:
        _cache[resolved] = (sig, index)
    return index


def validate_card_tag(tag, *, dashboards_path: Path | None = None) -> dict | None:
    """The card a tag points at (valid=True and its dashboard, tab, title, ticker, symbol group), or None."""
    if not isinstance(tag, list) or len(tag) not in (3, 4) or tag[0] != TAG:
        return None
    dash, cid = tag[1], tag[2]
    if not (isinstance(dash, str) and dash and isinstance(cid, str) and cid):
        return None
    ticker = tag[3] if len(tag) == 4 else ""
    if ticker in (None, ""):
        ticker = ""
    elif not (isinstance(ticker, str) and TICKER_RE.fullmatch(ticker)):
        return None
    index = _index(dashboards_path)
    info = index.get((dash, cid)) if index else None
    if info is None:
        return None
    return {"valid": True, "dashboard_id": info["dashboard_id"], "dashboard_name": info["dashboard_name"],
            "tab_id": info["tab_id"], "tab_name": info["tab_name"], "card_id": info["card_id"], "title": info["title"],
            "ticker": ticker, "symbol_group": info["symbol_group"]}


def _plain(tag) -> str:
    parts = []
    for v in (tag[1:4] if isinstance(tag, list) else []):
        if isinstance(v, (str, int, float)) and not isinstance(v, bool) and str(v):
            s = "".join(ch for ch in str(v) if ch.isprintable())[:48]
            if s:
                parts.append(s)
    return ("Card: " + " / ".join(parts) if parts else "Card")[:MAX_LABEL]


def resolve_event_cards(tags, *, dashboards_path: Path | None = None) -> list[dict]:
    """Every lt-card tag of an event (at most MAX_CARDS): the validated card, or {"valid": False, "text": label}."""
    if not isinstance(tags, list):
        return []
    out: list[dict] = []
    for t in tags:
        if not (isinstance(t, list) and t and t[0] == TAG):
            continue
        if len(out) >= MAX_CARDS:
            break
        out.append(validate_card_tag(t, dashboards_path=dashboards_path) or {"valid": False, "text": _plain(t)})
    return out
