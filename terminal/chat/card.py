"""Contact cards of the opt-in Libre Chat: `ltcontact1...`, bech32 TLV like the room invites (room.py).

  0  the public key (32 bytes, exactly once)
  1  the display name (UTF-8, at most MAX_CARD_NAME_BYTES; optional)
  2  a DM inbox relay (wss:// URL; up to MAX_DM_RELAYS entries)
  3  the intro code (CARD_INTRO_BYTES; optional)

The intro code lets a hello DM from someone who added the card skip the message requests: it is derived from the
secret key and the card epoch (HKDF), so nothing new is stored, and "Reset card" (a new epoch) retires every card
handed out before. A card carries no secret key or room secret. Pure library: no networking, no storage.
"""

import hmac

from . import constants, crypto
from .events import is_hex64, validate_relay_url

__all__ = ["intro_code", "encode_card", "decode_card", "intro_matches"]


def intro_code(sk: bytes, epoch: int) -> bytes:
    """The intro code of the owner's cards of one epoch."""
    if not isinstance(epoch, int) or isinstance(epoch, bool) or not 0 <= epoch < 2 ** 32:
        raise ValueError("card epoch must be 0..2^32-1")
    prk = crypto.hkdf_extract(constants.CONTACT_CARD_INFO, bytes(sk))
    return crypto.hkdf_expand(prk, b"intro" + epoch.to_bytes(4, "big"), constants.CARD_INTRO_BYTES)


def intro_matches(sk: bytes, epoch: int, code_hex) -> bool:
    """True when code_hex is the intro code of the current epoch (constant-time compare)."""
    if not isinstance(code_hex, str) or len(code_hex) != constants.CARD_INTRO_BYTES * 2:
        return False
    try:
        given = bytes.fromhex(code_hex)
    except ValueError:
        return False
    return hmac.compare_digest(given, intro_code(sk, epoch))


def _clean_name(name) -> str:
    if not isinstance(name, str):
        return ""
    raw = name.strip().encode("utf-8")[:constants.MAX_CARD_NAME_BYTES]
    return raw.decode("utf-8", "ignore").strip()


def encode_card(pubkey: str, name: str = "", relays=(), intro: bytes | None = None) -> str:
    if not is_hex64(pubkey):
        raise ValueError("pubkey must be 64 lowercase hex characters")
    data = crypto._tlv(0, bytes.fromhex(pubkey))
    clean = _clean_name(name)
    if clean:
        data += crypto._tlv(1, clean.encode("utf-8"))
    kept = []
    for r in relays or ():
        try:
            u = validate_relay_url(r)
        except ValueError:
            continue
        if u not in kept and len(u.encode("utf-8")) <= 255:
            kept.append(u)
        if len(kept) >= constants.MAX_DM_RELAYS:
            break
    for u in kept:
        data += crypto._tlv(2, u.encode("utf-8"))
    if intro is not None:
        if not isinstance(intro, (bytes, bytearray)) or len(intro) != constants.CARD_INTRO_BYTES:
            raise ValueError("invalid intro code")
        data += crypto._tlv(3, bytes(intro))
    return crypto._bech32_encode(constants.CONTACT_HRP, data)


def decode_card(code) -> dict:
    """A card (any case, surrounding spaces allowed) -> {pubkey, name, relays, intro (hex or "")}. ValueError (never
    echoing the input) when it is not one. Relays that do not validate are skipped."""
    try:
        if not isinstance(code, str) or len(code.strip()) > 1000:
            raise ValueError
        hrp, raw = crypto._bech32_decode_bytes(code.strip().lower())
        if hrp != constants.CONTACT_HRP:
            raise ValueError
        tlv = crypto._parse_tlv(raw)
        keys = tlv.get(0, [])
        if len(keys) != 1 or len(keys[0]) != 32:
            raise ValueError
        name_raw = tlv.get(1, [b""])[0]
        if len(name_raw) > constants.MAX_CARD_NAME_BYTES:
            raise ValueError
        name = _clean_name(name_raw.decode("utf-8"))
        intro = tlv.get(3, [b""])[0]
        if intro and len(intro) != constants.CARD_INTRO_BYTES:
            raise ValueError
        relays = []
        for r in tlv.get(2, []):
            try:
                u = validate_relay_url(r.decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                continue
            if u not in relays:
                relays.append(u)
    except (ValueError, TypeError, UnicodeDecodeError):
        raise ValueError("not a valid contact card") from None
    return {"pubkey": keys[0].hex(), "name": name, "relays": relays[:constants.MAX_DM_RELAYS], "intro": intro.hex()}
