"""Shared terminal cards in the chat (terminal/chat/cards.py and the /api/chat/feed hook), offline.

Covers: a valid ["lt-card", dashboard, card, ticker?] tag resolves to its dashboard, tab, title and symbol group; an
unknown dashboard or card, a malformed ticker, a missing or unreadable dashboards.json and a wrong-arity tag all fall
back to None / inert plain text; the index reloads when dashboards.json changes; the real dashboards.json (when
present) indexes; GET /api/chat/feed (through http_api.handle, with a stub service) attaches the resolved cards
next to each event that carries one; POST /api/chat/send refuses a malformed ticker.
"""

import json
import os
import shutil

from _common import REAL_LOCAL, check, done, make_tmp_dir

import local_paths
from chat import cards

FIXTURE = {
    "generated": True,
    "titles": {"x_watchlist": "Watchlist", "x_curve": "Treasury curve"},
    "dashboards": [
        {"id": "d:markets", "name": "Markets Summary", "groups": [{"name": "Symbol", "paramName": "symbol", "value": "SPY"}],
         "tabs": [{"id": "overview", "name": "Overview", "items": [
             {"uid": "overview-0", "widgetId": "x_watchlist", "name": "Watchlist", "groups": []},
             {"uid": "overview-1", "widgetId": "x_curve", "groups": []}]},
             {"id": "chart", "name": "Chart", "items": [
                 {"uid": "chart-0", "widgetId": "x_chart", "title": "Price chart", "groups": ["Symbol"]}]}]},
        {"id": "d:eq-company", "name": "Company", "groups": [{"name": "Symbol", "paramName": "symbol", "value": "AAPL"},
                                                             {"name": "Report", "paramName": "report", "value": ""}],
         "tabs": [{"id": "overview", "name": "Overview", "items": [
             {"uid": "overview-2", "widgetId": "x_news", "name": "Company news", "groups": ["Symbol"]}]}]},
    ],
}

tmp = make_tmp_dir("cards-")
dash_file = tmp / "dashboards.json"
dash_file.write_text(json.dumps(FIXTURE), encoding="utf-8")

# ---- ticker pattern
for good in ("AAPL", "BRK.B", "7203.T", "^GSPC", "CL=F", "BTC-USD", "a", "X" * 24):
    check(cards.TICKER_RE.fullmatch(good), f"ticker {good!r} accepted")
for bad in ("", "-BAD", ".X", "AA PL", "AAPL;x", "<img onerror=1>", "A\nB", "A\x00", "X" * 25, "$AAPL", "A/B", "é", "AAPL\n"):
    check(not cards.TICKER_RE.fullmatch(bad), f"ticker {bad!r} refused")

# ---- valid tags
v = cards.validate_card_tag(["lt-card", "d:eq-company", "overview-2", "MSFT"], dashboards_path=dash_file)
check(v == {"valid": True, "dashboard_id": "d:eq-company", "dashboard_name": "Company", "tab_id": "overview",
            "tab_name": "Overview", "card_id": "overview-2", "title": "Company news", "ticker": "MSFT",
            "symbol_group": "Symbol"}, f"valid tag with a ticker (got {v})")
v = cards.validate_card_tag(["lt-card", "d:markets", "overview-0"], dashboards_path=dash_file)
check(v is not None and v["valid"] is True and v["tab_id"] == "overview" and v["title"] == "Watchlist"
      and v["dashboard_name"] == "Markets Summary" and v["ticker"] == "" and v["symbol_group"] == "", f"valid tag, no ticker (got {v})")
v = cards.validate_card_tag(["lt-card", "d:markets", "chart-0", ""], dashboards_path=dash_file)
check(v is not None and v["tab_id"] == "chart" and v["tab_name"] == "Chart" and v["title"] == "Price chart" and v["ticker"] == ""
      and v["symbol_group"] == "Symbol", f"empty 4th element is no ticker; item title wins (got {v})")
v = cards.validate_card_tag(["lt-card", "d:markets", "overview-1", "^GSPC"], dashboards_path=dash_file)
check(v is not None and v["title"] == "Treasury curve" and v["ticker"] == "^GSPC" and v["symbol_group"] == "",
      f"title falls back to the plain-language titles map (got {v})")

# ---- refused tags
BAD_TAGS = [
    ["lt-card", "d:nope", "overview-0"], ["lt-card", "d:markets", "nope-9"], ["lt-card", "d:markets", "overview-2"],
    ["lt-card", "d:eq-company", "overview-2", "<img onerror=1>"], ["lt-card", "d:eq-company", "overview-2", "AAPL;x"],
    ["lt-card", "d:eq-company", "overview-2", "-BAD"], ["lt-card", "d:eq-company", "overview-2", "AA PL"],
    ["lt-card", "d:eq-company", "overview-2", 5], ["lt-card", "d:eq-company", "overview-2", "AAPL\n"], ["lt-card", "d:markets"], ["lt-card", "d:markets", "overview-0", "AAPL", "x"],
    ["card", "d:markets", "overview-0"], ("lt-card", "d:markets", "overview-0"), "lt-card", None, [],
    ["lt-card", 1, "overview-0"], ["lt-card", "d:markets", None],
]
for t in BAD_TAGS:
    check(cards.validate_card_tag(t, dashboards_path=dash_file) is None, f"tag {t!r} -> None")
check(cards.validate_card_tag(["lt-card", "d:markets", "overview-0"], dashboards_path=tmp / "missing.json") is None,
      "missing dashboards.json -> None")
broken = tmp / "broken.json"
broken.write_text("{not json", encoding="utf-8")
check(cards.validate_card_tag(["lt-card", "d:markets", "overview-0"], dashboards_path=broken) is None, "unreadable dashboards.json -> None")
broken.write_text(json.dumps({"dashboards": "x"}), encoding="utf-8")
check(cards.validate_card_tag(["lt-card", "d:markets", "overview-0"], dashboards_path=broken) is None, "malformed dashboards.json -> None")

# ---- reload on change
moved = json.loads(json.dumps(FIXTURE))
moved["dashboards"][0]["tabs"][0]["items"].append({"uid": "overview-9", "widgetId": "x_new", "name": "Brand new card"})
dash_file.write_text(json.dumps(moved), encoding="utf-8")
st = dash_file.stat()
os.utime(dash_file, ns=(st.st_atime_ns, st.st_mtime_ns + 5_000_000_000))
v = cards.validate_card_tag(["lt-card", "d:markets", "overview-9"], dashboards_path=dash_file)
check(v is not None and v["title"] == "Brand new card", f"an updated dashboards.json is re-read (got {v})")
dash_file.write_text(json.dumps(FIXTURE), encoding="utf-8")
os.utime(dash_file, ns=(st.st_atime_ns, st.st_mtime_ns + 10_000_000_000))
check(cards.validate_card_tag(["lt-card", "d:markets", "overview-9"], dashboards_path=dash_file) is None, "a removed card stops resolving")

# ---- resolve_event_cards
tags = [["e", "x" * 64], ["lt-card", "d:markets", "overview-0", "AAPL"], ["lt-card", "d:nope", "c\x00\x1b[31m-1"],
        ["lt-card", "d:eq-company", "overview-2", "<img onerror=1>"], ["lt-card", "d:markets", "y" * 500],
        ["lt-card", "d:markets", "overview-1"], ["lt-card", "d:markets", "chart-0"], "junk", None]
res = cards.resolve_event_cards(tags, dashboards_path=dash_file)
check(len(res) == cards.MAX_CARDS == 4, f"at most 4 cards per event (got {len(res)})")
check(res[0]["valid"] is True and res[0]["card_id"] == "overview-0" and res[0]["ticker"] == "AAPL", f"first card valid (got {res[0]})")
for r in res[1:4]:
    check(r == {"valid": False, "text": r.get("text")} and isinstance(r["text"], str) and r["text"].startswith("Card: "), f"invalid -> plain text (got {r})")
    check(not any(ord(ch) < 32 or ord(ch) == 127 for ch in r["text"]) and len(r["text"]) <= 200, f"plain label is safe and short ({r['text']!r})")
check("d:nope" in res[1]["text"], "the plain label names the unknown dashboard")
check(cards.resolve_event_cards(None, dashboards_path=dash_file) == [] and cards.resolve_event_cards("x", dashboards_path=dash_file) == [],
      "non-list tags -> no cards")
check(cards.resolve_event_cards([["lt-card", "d:markets"]], dashboards_path=dash_file)[0]["valid"] is False, "wrong arity -> plain text")

# ---- the real dashboards.json, read-only, when present
real = REAL_LOCAL / "dashboards.json"
if real.is_file():
    snap = tmp / "real-dashboards.json"
    shutil.copyfile(real, snap)
    data = json.loads(snap.read_text(encoding="utf-8"))
    d0 = data["dashboards"][0]
    t0 = next(t for t in d0["tabs"] if t.get("items"))
    it0 = t0["items"][0]
    v = cards.validate_card_tag(["lt-card", d0["id"], it0["uid"], "AAPL"], dashboards_path=snap)
    check(v is not None and v["dashboard_id"] == d0["id"] and v["tab_id"] == t0["id"] and v["dashboard_name"] == d0["name"]
          and isinstance(v["title"], str) and v["title"], f"a card of the real layout resolves (got {v})")
    check(cards.validate_card_tag(["lt-card", d0["id"], "no-such-card-uid"], dashboards_path=snap) is None, "real layout: unknown card -> None")

# ---- GET /api/chat/feed attaches cards (default path = local_paths.DASHBOARDS_FILE in the temporary local/)
local_paths.DASHBOARDS_FILE.parent.mkdir(parents=True, exist_ok=True)
local_paths.DASHBOARDS_FILE.write_text(json.dumps(FIXTURE), encoding="utf-8")
check(cards.validate_card_tag(["lt-card", "d:markets", "overview-0"]) is not None, "the default path is local_paths.DASHBOARDS_FILE")

from chat import http_api  # noqa: E402

EV = {"seq": 0, "kind": 42, "pubkey": "b" * 64, "created_at": 1765000000, "scope": "room", "peer": "c", "reply_to": None,
      "content": "x", "deleted": False}
EVENTS = [
    {**EV, "id": "1" * 64, "tags": []},
    {**EV, "id": "2" * 64, "tags": [["lt-card", "d:eq-company", "overview-2", "NVDA"]]},
    {**EV, "id": "3" * 64, "tags": [["lt-card", "d:markets", "overview-1"]]},
    {**EV, "id": "4" * 64, "tags": [["lt-card", "d:nope", "x-1"]]},
    {**EV, "id": "5" * 64, "tags": [["lt-card", "d:eq-company", "overview-2", "<img onerror=1>"]]},
    {**EV, "id": "6" * 64, "tags": [["lt-card", "d:markets", "overview-0"]], "deleted": True},
]


class StubService:
    """Just what GET /api/chat/feed and the start of POST /api/chat/send read: no relay, no socket, no disk."""

    def status(self):
        return {"enabled": True}

    def wait_for_events(self, cursor, wait, scope, peer, limit):
        return {"cursor": len(EVENTS), "events": [dict(e) for e in EVENTS], "profiles": {}}

    def relay_health(self):
        return []

    def room_entries(self):          # only the global room: scope "room" needs no room_id
        return [{"id": "c" * 64, "kind": "global", "name": "Global", "open": True, "notify_closed": "none"}]


keep_svc = http_api._svc
http_api._svc = StubService()
try:
    st, j, hs = http_api.handle("GET", "/api/chat/feed", "cursor=0&wait=0&scope=room")
    check(st == 200 and len(j["events"]) == len(EVENTS) and hs.get("Cache-Control") == "no-store", f"feed answers (got {st} {j})")
    by_id = {e["id"]: e for e in j["events"]}
    check("cards" not in by_id["1" * 64], "an event without a card tag carries no cards")
    c = by_id["2" * 64].get("cards")
    check(c == [{"valid": True, "dashboard_id": "d:eq-company", "dashboard_name": "Company", "tab_id": "overview",
                 "tab_name": "Overview", "card_id": "overview-2", "title": "Company news", "ticker": "NVDA",
                 "symbol_group": "Symbol"}], f"feed resolves a valid card with a ticker (got {c})")
    c = by_id["3" * 64].get("cards")
    check(c and len(c) == 1 and c[0]["valid"] is True and c[0]["title"] == "Treasury curve" and c[0]["tab_id"] == "overview"
          and c[0]["ticker"] == "", f"feed resolves a card without a ticker (got {c})")
    c = by_id["4" * 64].get("cards")
    check(c and len(c) == 1 and c[0]["valid"] is False and set(c[0]) == {"valid", "text"} and "d:nope" in c[0]["text"],
          f"feed: an unknown card is plain text (got {c})")
    c = by_id["5" * 64].get("cards")
    check(c and len(c) == 1 and c[0]["valid"] is False and set(c[0]) == {"valid", "text"}, f"feed: a bad ticker is plain text (got {c})")
    check("cards" not in by_id["6" * 64], "a deleted event carries no cards")
    check(EVENTS[1]["tags"] == [["lt-card", "d:eq-company", "overview-2", "NVDA"]] and "cards" not in EVENTS[1], "the stored event is not changed")

    for ticker in ("-BAD", "<img onerror=1>", ".X", "AA PL", "AAPL\n"):
        body = json.dumps({"scope": "room", "content": "x", "card": {"dashboard_id": "d:markets", "card_id": "overview-0", "ticker": ticker}})
        st, j, _ = http_api.handle("POST", "/api/chat/send", "", body.encode("utf-8"))
        check(st == 400 and j.get("code") == "invalid_message", f"send refuses ticker {ticker!r} (got {st} {j})")
finally:
    http_api._svc = keep_svc

done("test_chat_cards")
