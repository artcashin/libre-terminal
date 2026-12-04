"""Libre Chat (Nostr) cryptographic core (terminal/chat/crypto.py) against the official vectors, offline.

Fixtures in scripts/tests/fixtures/nostr/ (fetched once, saved as UTF-8 with LF line endings):
  bip340-test-vectors.csv  https://raw.githubusercontent.com/bitcoin/bips/master/bip-0340/test-vectors.csv
      upstream sha256 (CRLF)  34c9d1d9c3a88d524bc80778540dc43f8306ec249a7485293063c376db851c2d
      saved sha256 (LF)       01c8cabba63b4c9b2f44c975902990086a4fe56eee9d265b187d1e2c1d98ccfb
  nip44.vectors.json       https://raw.githubusercontent.com/paulmillr/nip44/main/nip44.vectors.json
      sha256                  269ed0f69e4c192512cc779e78c555090cebc7c785b609e338a62afc3ce25040
      (equal to the checksum published in https://raw.githubusercontent.com/nostr-protocol/nips/master/44.md)
Inline vectors: NIP-19 examples (https://raw.githubusercontent.com/nostr-protocol/nips/master/19.md), NIP-49 decryption
and normalization data (https://raw.githubusercontent.com/nostr-protocol/nips/master/49.md), NIP-44 extended-prefix
table (44.md), HChaCha20 vector (draft-irtf-cfrg-xchacha-03 section 2.2.1).
"""

import csv
import hashlib
import json
import unicodedata

from _common import ROOT, check, done

from chat import crypto as c

FIX = ROOT / "scripts" / "tests" / "fixtures" / "nostr"
BIP340_CSV = FIX / "bip340-test-vectors.csv"
NIP44_JSON = FIX / "nip44.vectors.json"


def raises(fn, *args, exc=ValueError, **kw):
    try:
        fn(*args, **kw)
    except exc:
        return True
    return False


def err_text(fn, *args, **kw):
    try:
        fn(*args, **kw)
    except Exception as e:
        return repr(e) + " " + str(e)
    return ""


H = bytes.fromhex

# Fixture integrity
check(hashlib.sha256(BIP340_CSV.read_bytes()).hexdigest()
      == "01c8cabba63b4c9b2f44c975902990086a4fe56eee9d265b187d1e2c1d98ccfb", "BIP-340 fixture sha256")
check(hashlib.sha256(NIP44_JSON.read_bytes()).hexdigest()
      == "269ed0f69e4c192512cc779e78c555090cebc7c785b609e338a62afc3ce25040", "NIP-44 fixture sha256 (as published in 44.md)")
for p in (BIP340_CSV, NIP44_JSON):
    raw = p.read_bytes()
    check(b"\r" not in raw and not raw.startswith(b"\xef\xbb\xbf"), f"{p.name}: LF only, no BOM")

# ---------------------------------------------------------------------------------------------------------------
# BIP-340 Schnorr: every row of test-vectors.csv
# ---------------------------------------------------------------------------------------------------------------
rows = list(csv.DictReader(BIP340_CSV.read_text(encoding="utf-8").splitlines()))
check(len(rows) == 19, f"BIP-340 vectors: 19 rows (got {len(rows)})")
n_sign = n_verify = 0
for r in rows:
    idx = r["index"]
    pub, msg, sig = H(r["public key"]), H(r["message"]), H(r["signature"])
    expected = r["verification result"] == "TRUE"
    if r["secret key"]:
        sk = H(r["secret key"])
        check(c.get_public_key(sk) == pub, f"BIP-340 #{idx}: public key")
        got = c.schnorr_sign(msg, sk, H(r["aux_rand"]))
        check(got == sig, f"BIP-340 #{idx}: signature byte for byte ({got.hex()} vs {sig.hex()})")
        n_sign += 1
    try:
        ok = c.schnorr_verify(msg, pub, sig)
    except Exception as e:
        ok = f"raised {e!r}"
    check(ok is expected, f"BIP-340 #{idx}: verify -> {expected} ({r['comment']}) got {ok}")
    n_verify += 1
check(n_sign == 8 and n_verify == 19, f"BIP-340: 8 signing and 19 verification rows ({n_sign}, {n_verify})")

# verify never raises on junk input
for args in [(b"", b"", b""), (b"\x00" * 32, b"\x00" * 31, b"\x00" * 64), (b"\x00" * 32, b"\xff" * 32, b"\xff" * 64),
             ("not bytes", b"\x00" * 32, b"\x00" * 64), (None, None, None), (b"\x00" * 32, b"\x00" * 32, b"\x00" * 65)]:
    try:
        res = c.schnorr_verify(*args)
    except Exception as e:
        res = f"raised {e!r}"
    check(res is False, f"schnorr_verify on malformed input returns False ({res})")

# secret key range
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
for bad in (b"\x00" * 32, N.to_bytes(32, "big"), b"\xff" * 32, b"\x01" * 31):
    check(raises(c.get_public_key, bad), f"get_public_key refuses out-of-range/short secret {bad[:2].hex()}..")
    check(raises(c.schnorr_sign, b"\x00" * 32, bad, b"\x00" * 32), "schnorr_sign refuses invalid secret")
check(raises(c.schnorr_sign, b"\x00" * 32, H("01" * 32), b"\x00" * 31), "schnorr_sign refuses aux_rand that is not 32 bytes")
sk = c.generate_secret_key()
check(len(sk) == 32 and 0 < int.from_bytes(sk, "big") < N and sk != c.generate_secret_key(), "generate_secret_key in range, fresh")
m = hashlib.sha256(b"hello").digest()
s1 = c.schnorr_sign(m, sk)
check(c.schnorr_verify(m, c.get_public_key(sk), s1) and s1 != c.schnorr_sign(m, sk), "random aux_rand signs and verifies")
check(not c.schnorr_verify(hashlib.sha256(b"hellp").digest(), c.get_public_key(sk), s1), "signature does not verify another message")
check(sk.hex() not in err_text(c.schnorr_sign, m, sk, b"\x00"), "error text never includes the secret key")

# ---------------------------------------------------------------------------------------------------------------
# NIP-01 event id
# ---------------------------------------------------------------------------------------------------------------
PK1 = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
check(c.get_public_key(H("00" * 31 + "01")).hex() == PK1, "pubkey of secret 1 is the x of G")
content = "line1\nq\"b\\r\rt\tb\bf\f</a>/é€\U0001F600"
tags = [["t", "chat"], ["p", PK1, "wss://relay.example/x"]]
# Hand-written serialization: only \n \" \\ \r \t \b \f escaped; "/" and non-ASCII verbatim as UTF-8
hand = (b'[0,"' + PK1.encode() + b'",1700000000,1,[["t","chat"],["p","' + PK1.encode() + b'","wss://relay.example/x"]],"'
        b'line1\\nq\\"b\\\\r\\rt\\tb\\bf\\f</a>/\xc3\xa9\xe2\x82\xac\xf0\x9f\x98\x80"]')
check(c.serialize_event(PK1, 1700000000, 1, tags, content).encode("utf-8") == hand, "NIP-01 serialization byte for byte")
check(hashlib.sha256(hand).hexdigest() == "df9c781a1cf027351ce9f3c40c1c992f44b549a0e19bc4a7e4f069367af8a335", "hand sha256 constant")
check(c.compute_event_id(PK1, 1700000000, 1, tags, content)
      == "df9c781a1cf027351ce9f3c40c1c992f44b549a0e19bc4a7e4f069367af8a335", "NIP-01 event id (escapes, non-ASCII)")
# Other C0 controls cannot appear raw in JSON; serialized as \u00XX (lowercase hex), as JSON.stringify does, which
# is what relays and reference clients hash. DEL (0x7f) and U+2028 stay verbatim.
ctl = "a\x01b\x1fc\x7fd "
check(c.serialize_event(PK1, 0, 4, [], ctl).encode("utf-8")
      == b'[0,"' + PK1.encode() + b'",0,4,[],"a\\u0001b\\u001fc\x7fd\xe2\x80\xa8"]', "NIP-01: other control chars as \\u00XX")
check(c.compute_event_id(PK1, 0, 4, [], ctl) == "e17f136d112c336f3ab93d5c695fc073bd62b9e867350851f366cc717a8a61b9",
      "NIP-01 event id with other control chars (hand sha256)")
check(raises(c.serialize_event, PK1.upper(), 0, 1, [], "x"), "pubkey must be lowercase hex")
check(raises(c.serialize_event, PK1[:-2], 0, 1, [], "x"), "pubkey must be 32 bytes")
check(raises(c.serialize_event, PK1, -1, 1, [], "x"), "created_at must be non-negative")
check(raises(c.serialize_event, PK1, 0, 65536, [], "x"), "kind above 65535 refused")
check(raises(c.serialize_event, PK1, 0, True, [], "x", exc=(ValueError, TypeError)), "kind must be an int, not bool")
check(raises(c.serialize_event, PK1, 0.5, 1, [], "x", exc=(ValueError, TypeError)), "created_at must be an int")
check(raises(c.serialize_event, PK1, 0, 1, [["p", None]], "x", exc=(ValueError, TypeError)), "tags of non-null strings")
check(raises(c.serialize_event, PK1, 0, 1, ["p"], "x", exc=(ValueError, TypeError)), "tags are arrays of arrays")
check(raises(c.serialize_event, PK1, 0, 1, [], 5, exc=(ValueError, TypeError)), "content must be a string")
# signed event round trip
eid = c.compute_event_id(c.get_public_key(sk).hex(), 1700000000, 1, [], "hi")
check(c.schnorr_verify(H(eid), c.get_public_key(sk), c.schnorr_sign(H(eid), sk)), "sign/verify an event id")

# ---------------------------------------------------------------------------------------------------------------
# NIP-44 v2: every valid and invalid section of nip44.vectors.json
# ---------------------------------------------------------------------------------------------------------------
V = json.loads(NIP44_JSON.read_text(encoding="utf-8"))["v2"]
valid, invalid = V["valid"], V["invalid"]
counts = {}

for v in valid["get_conversation_key"]:
    ck = c.nip44_conversation_key(H(v["sec1"]), H(v["pub2"]))
    check(ck.hex() == v["conversation_key"], f"NIP-44 get_conversation_key {v.get('note', v['sec1'][:8])}")
counts["get_conversation_key"] = len(valid["get_conversation_key"])

mk = valid["get_message_keys"]
for v in mk["keys"]:
    ck_, cn, hk = c.nip44_get_message_keys(H(mk["conversation_key"]), H(v["nonce"]))
    check((ck_.hex(), cn.hex(), hk.hex()) == (v["chacha_key"], v["chacha_nonce"], v["hmac_key"]),
          f"NIP-44 get_message_keys {v['nonce'][:8]}")
counts["get_message_keys"] = len(mk["keys"])
check(raises(c.nip44_get_message_keys, b"\x00" * 31, b"\x00" * 32), "message keys: conversation key must be 32 bytes")
check(raises(c.nip44_get_message_keys, b"\x00" * 32, b"\x00" * 33), "message keys: nonce must be 32 bytes")

for un, pad in valid["calc_padded_len"]:
    check(c.nip44_calc_padded_len(un) == pad, f"NIP-44 calc_padded_len({un}) == {pad}")
counts["calc_padded_len"] = len(valid["calc_padded_len"])

for v in valid["encrypt_decrypt"]:
    sec1, sec2, ckx, nonce = H(v["sec1"]), H(v["sec2"]), H(v["conversation_key"]), H(v["nonce"])
    pub2 = c.get_public_key(sec2)
    check(c.nip44_conversation_key(sec1, pub2) == ckx, "NIP-44 encrypt_decrypt: conversation key (sec1, pub2)")
    payload = c.nip44_encrypt(v["plaintext"], ckx, nonce)
    check(payload == v["payload"], f"NIP-44 encrypt_decrypt: payload for {v['plaintext'][:12]!r}")
    pub1 = c.get_public_key(sec1)
    check(c.nip44_conversation_key(sec2, pub1) == ckx, "NIP-44 encrypt_decrypt: conversation key (sec2, pub1)")
    check(c.nip44_decrypt(v["payload"], ckx) == v["plaintext"], "NIP-44 encrypt_decrypt: decrypt")
counts["encrypt_decrypt"] = len(valid["encrypt_decrypt"])

for v in valid["encrypt_decrypt_long_msg"]:
    pt = v["pattern"] * v["repeat"]
    check(hashlib.sha256(pt.encode("utf-8")).hexdigest() == v["plaintext_sha256"], "long msg: plaintext sha256")
    payload = c.nip44_encrypt(pt, H(v["conversation_key"]), H(v["nonce"]))
    check(hashlib.sha256(payload.encode("ascii")).hexdigest() == v["payload_sha256"], f"long msg {v['pattern']!r}: payload sha256")
    check(c.nip44_decrypt(payload, H(v["conversation_key"])) == pt, "long msg: decrypt round trip")
counts["encrypt_decrypt_long_msg"] = len(valid["encrypt_decrypt_long_msg"])

for ln in invalid["encrypt_msg_lengths"]:
    pt = "x" * ln
    check(raises(c.nip44_pad, pt), f"NIP-44 invalid length {ln}: pad refuses")
    check(raises(c.nip44_encrypt, pt, b"\x01" * 32, b"\x02" * 32), f"NIP-44 invalid length {ln}: encrypt refuses")
counts["invalid.encrypt_msg_lengths"] = len(invalid["encrypt_msg_lengths"])

for v in invalid["get_conversation_key"]:
    check(raises(c.nip44_conversation_key, H(v["sec1"]), H(v["pub2"])), f"NIP-44 invalid conversation key: {v['note']}")
    check(v["sec1"] not in err_text(c.nip44_conversation_key, H(v["sec1"]), H(v["pub2"])), "no secret in error text")
counts["invalid.get_conversation_key"] = len(invalid["get_conversation_key"])

for v in invalid["decrypt"]:
    check(raises(c.nip44_decrypt, v["payload"], H(v["conversation_key"])), f"NIP-44 invalid decrypt: {v['note']}")
counts["invalid.decrypt"] = len(invalid["decrypt"])
check(counts == {"get_conversation_key": 35, "get_message_keys": 32, "calc_padded_len": 24, "encrypt_decrypt": 10,
                 "encrypt_decrypt_long_msg": 3, "invalid.encrypt_msg_lengths": 4, "invalid.get_conversation_key": 8,
                 "invalid.decrypt": 12}, f"NIP-44 vector counts {counts}")

# pad / unpad shape
check(c.nip44_pad("a") == b"\x00\x01a" + b"\x00" * 31, "pad 'a' -> u16 prefix + 32 bytes")
check(c.nip44_unpad(c.nip44_pad("héllo")) == "héllo", "pad/unpad round trip (UTF-8)")
check(raises(c.nip44_unpad, b"\x00\x05hello" + b"\x00" * 26), "unpad refuses wrong padded size")
check(raises(c.nip44_unpad, b"\x00\x00" + b"\x00" * 32), "unpad refuses zero length")
check(raises(c.nip44_pad, ""), "pad refuses empty plaintext")
rnd = c.nip44_encrypt("random nonce", b"\x07" * 32)
check(c.nip44_decrypt(rnd, b"\x07" * 32) == "random nonce" and rnd != c.nip44_encrypt("random nonce", b"\x07" * 32),
      "encrypt without nonce uses a fresh one")
check(raises(c.nip44_decrypt, rnd, b"\x08" * 32), "decrypt with the wrong key fails the MAC")
check(raises(c.nip44_decrypt, rnd[:-4] + ("AAAA" if rnd[-4:] != "AAAA" else "BBBB"), b"\x07" * 32), "tampered MAC refused")
check(raises(c.nip44_decrypt, "A" * (c.NIP44_MAX_PAYLOAD_LEN + 4), b"\x07" * 32),
      "oversized payload refused before base64 decoding")

# Extended (6-byte) prefix table from 44.md. Public encryption caps plaintext at 65535 bytes (the vectors file lists
# 65536+ as invalid lengths); the extended path is exercised through the uncapped internal encryptor and the public
# decryptor, which accepts it.
EXT_CK = H("c41c775356fd92eadc63ff5a0dc1da211b268cbea22316767095b2871ea1412d")
EXT_NONCE = H("0000000000000000000000000000000000000000000000000000000000000001")
for ln, padded, pt_sha, pl_sha in [
        (65535, 65536, "6e1bebca6a8229364a162a72ef064826c4cd7457bf54f190ef782bd9deff3e42",
         "6d8c2810d1e870fbaa1f0a0937126cca837a15f9260e27060c331d70a3c0bc84"),
        (65536, 65536, "bf718b6f653bebc184e1479f1935b8da974d701b893afcf49e701f3e2f9f9c5a",
         "b7b4edb36ba92e267d322d56d9aebc22e7fa96ff52e3c12adc07f07a43cbc616"),
        (65537, 81920, "008ffc88d3c96a9f307524eb361e47c5222a887fc45fa0c1fb8d429c5c23b430",
         "eeb7c7c5373894ea2c1547cfd3ccb15d5a0b2d619da852e5c79df792dcc9e435")]:
    pt = "a" * ln
    check(hashlib.sha256(pt.encode()).hexdigest() == pt_sha and c.nip44_calc_padded_len(ln) == padded, f"ext {ln}: table")
    payload = c._nip44_encrypt(pt, EXT_CK, EXT_NONCE, max_plaintext=0xFFFFFFFF)
    check(hashlib.sha256(payload.encode()).hexdigest() == pl_sha, f"ext {ln}: payload sha256")
    check(c.nip44_decrypt(payload, EXT_CK) == pt, f"ext {ln}: decrypt")

# ---------------------------------------------------------------------------------------------------------------
# NIP-19 bech32
# ---------------------------------------------------------------------------------------------------------------
NPUB_HEX = "7e7e9c42a91bfef19fa929e5fda1b72e0ebc1a4c1141673e2794234d86addf4e"
NPUB = "npub10elfcs4fr0l0r8af98jlmgdh9c8tcxjvz9qkw038js35mp4dma8qzvjptg"
NSEC_HEX = "67dea2ed018072d675f5415ecfaed7d2597555e202d85b3d65ea4e58d2d92ffa"
NSEC = "nsec1vl029mgpspedva04g90vltkh6fvh240zqtv9k0t9af8935ke9laqsnlfe5"
check(c.nip19_decode(NPUB) == ("npub", H(NPUB_HEX)), "NIP-19 npub decodes")
check(c.nip19_encode("npub", H(NPUB_HEX)) == NPUB and c.nip19_encode("npub", NPUB_HEX) == NPUB, "NIP-19 npub encodes (bytes/hex)")
check(c.nip19_decode(NSEC) == ("nsec", H(NSEC_HEX)) and c.nip19_encode("nsec", H(NSEC_HEX)) == NSEC, "NIP-19 nsec round trip")
check(c.nip19_encode("npub", H("3bf0c63fcb93463407af97a5e5ee64fa883d107ef9e558472c4eb9aaaefa459d"))
      == "npub180cvv07tjdrrgpa0j7j7tmnyl2yr6yr7l8j4s3evf6u64th6gkwsyjh6w6", "NIP-19 bare-key example")
NPROFILE = ("nprofile1qqsrhuxx8l9ex335q7he0f09aej04zpazpl0ne2cgukyawd24mayt8gpp4mhxue69uhhytnc9e3k7mgpz4mhxue69uhkg6nzv9ejuumpv"
            "34kytnrdaksjlyr9p")
prof = {"pubkey": "3bf0c63fcb93463407af97a5e5ee64fa883d107ef9e558472c4eb9aaaefa459d",
        "relays": ["wss://r.x.com", "wss://djbas.sadkb.com"]}
check(c.nip19_decode(NPROFILE) == ("nprofile", prof), f"NIP-19 nprofile decodes {c.nip19_decode(NPROFILE)}")
check(c.nip19_encode("nprofile", prof) == NPROFILE, "NIP-19 nprofile encodes byte for byte")
check(c.nip19_decode(NPROFILE.upper()) == ("nprofile", prof), "all-uppercase bech32 accepted (BIP-173)")
note_id = hashlib.sha256(b"note").digest()
check(c.nip19_decode(c.nip19_encode("note", note_id)) == ("note", note_id), "NIP-19 note round trip")
ev = {"id": note_id.hex(), "relays": ["wss://relay.example"], "author": NPUB_HEX, "kind": 1}
check(c.nip19_decode(c.nip19_encode("nevent", ev)) == ("nevent", ev), "NIP-19 nevent round trip (all TLVs)")
ev_min = {"id": note_id.hex(), "relays": [], "author": None, "kind": None}
check(c.nip19_decode(c.nip19_encode("nevent", {"id": note_id})) == ("nevent", ev_min), "NIP-19 nevent minimal")
ev_k = {"id": note_id.hex(), "relays": [], "author": None, "kind": 30023}
check(c.nip19_decode(c.nip19_encode("nevent", ev_k))[1]["kind"] == 30023, "NIP-19 nevent kind u32 big-endian")
# unknown TLV (type 9) ignored on decode
tlv = bytes([0, 32]) + H(prof["pubkey"]) + bytes([9, 3]) + b"xyz" + bytes([1, 5]) + b"wss:/"
check(c.nip19_decode(c._bech32_encode("nprofile", tlv)) == ("nprofile", {"pubkey": prof["pubkey"], "relays": ["wss:/"]}),
      "NIP-19 unknown TLV ignored")
# rejections
flip = NPUB[:-1] + ("q" if NPUB[-1] != "q" else "p")
bad = {
    "bad checksum": flip,
    "mixed case": NPUB[:5] + NPUB[5:].upper(),
    "mixed case hrp": "Npub" + NPUB[4:],
    "no separator": NPUB.replace("1", "", 1),
    "invalid data char": NPUB[:10] + "b" + NPUB[11:],
    "empty hrp": "1" + NPUB[5:],
    "too short": "npub1qqqqqq",
    "too long": "npub1" + "q" * 5000,
    "space": " " + NPUB,
    "non-ascii": NPUB[:-1] + "é",
    "wrong length npub (31 bytes)": c._bech32_encode("npub", b"\x01" * 31),
    "wrong length nsec (33 bytes)": c._bech32_encode("nsec", b"\x01" * 33),
    "wrong length note (0 bytes)": c._bech32_encode("note", b""),
    "unknown prefix": c._bech32_encode("nfoo", b"\x01" * 32),
    "nprofile without pubkey": c._bech32_encode("nprofile", bytes([1, 3]) + b"wss"),
    "nprofile short pubkey": c._bech32_encode("nprofile", bytes([0, 31]) + b"\x01" * 31),
    "truncated TLV": c._bech32_encode("nprofile", bytes([0, 32]) + H(prof["pubkey"]) + bytes([1, 9]) + b"wss"),
    "nevent short author": c._bech32_encode("nevent", bytes([0, 32]) + note_id + bytes([2, 4]) + b"abcd"),
    "nevent short kind": c._bech32_encode("nevent", bytes([0, 32]) + note_id + bytes([3, 2]) + b"\x00\x01"),
    "bech32m checksum": c._bech32_encode("npub", H(NPUB_HEX), _const=0x2BC830A3),
}
for what, s in bad.items():
    check(raises(c.nip19_decode, s), f"NIP-19 rejects {what}")
check(raises(c.nip19_decode, NPUB[:-6] + "qqqqqq"), "NIP-19 rejects corrupted checksum")
# non-zero padding bits: 32 bytes = 256 bits -> 52 groups, last group carries 4 padding bits
words = c._bech32_decode(NPUB)[1]
words_bad = words[:-1] + [words[-1] | 1]
check(raises(c.nip19_decode, c._bech32_encode_words("npub", words_bad)), "NIP-19 rejects non-zero padding bits")
check(raises(c.nip19_encode, "npub", b"\x01" * 31), "nip19_encode refuses wrong length")
check(raises(c.nip19_encode, "nfoo", b"\x01" * 32), "nip19_encode refuses unknown prefix")
check(raises(c.nip19_encode, "nprofile", {"pubkey": prof["pubkey"], "relays": ["x" * 256]}), "relay longer than 255 bytes refused")
check(NSEC_HEX not in err_text(c.nip19_decode, NSEC[:-1] + "x"), "nsec decode error has no key material")
check(NSEC[:-1] not in err_text(c.nip19_decode, NSEC[:-1] + "x"), "nsec decode error does not echo the input")

# ---------------------------------------------------------------------------------------------------------------
# HChaCha20 and NIP-49 ncryptsec
# ---------------------------------------------------------------------------------------------------------------
check(c.hchacha20(bytes(range(32)), H("000000090000004a0000000031415927")).hex()
      == "82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc", "HChaCha20 draft-irtf-cfrg-xchacha vector")
check(raises(c.hchacha20, b"\x00" * 31, b"\x00" * 16) and raises(c.hchacha20, b"\x00" * 32, b"\x00" * 24), "hchacha20 sizes")

NCRYPTSEC = ("ncryptsec1qgg9947rlpvqu76pj5ecreduf9jxhselq2nae2kghhvd5g7dgjtcxfqtd67p9m0w57lspw8gsq6yphnm8623nsl8xn9j4jdzz84zm3fr"
             "ztj3z7s35vpzmqf6ksu8r89qk5z2zxfmu5gv8th8wclt0h4p")
k, sec = c.nip49_decrypt(NCRYPTSEC, "nostr")
check(k.hex() == "3501454135014541350145413501453fefb02227e449e57cf4d3a3ce05378683", "NIP-49 vector decrypts")
check(sec in (0, 1, 2), f"NIP-49 vector key-security byte ({sec})")
check(raises(c.nip49_decrypt, NCRYPTSEC, "nostR"), "NIP-49 wrong password refused")
check("nostR" not in err_text(c.nip49_decrypt, NCRYPTSEC, "nostR"), "password never in error text")

raw_pw = "ÅΩẛ̣"
check(unicodedata.normalize("NFKC", raw_pw).encode("utf-8") == bytes([0xC3, 0x85, 0xCE, 0xA9, 0xE1, 0xB9, 0xA9]),
      "NIP-49 normalization bytes")
salt, nonce = bytes(range(16)), bytes(range(24))
enc_raw = c.nip49_encrypt(H(NSEC_HEX), raw_pw, log_n=4, key_security=0x02, salt=salt, nonce=nonce)
enc_nfkc = c.nip49_encrypt(H(NSEC_HEX), "ÅΩṩ", log_n=4, key_security=0x02, salt=salt, nonce=nonce)
check(enc_raw == enc_nfkc and enc_raw.startswith("ncryptsec1"), "NIP-49 NFKC: both spellings encrypt identically")
check(c.nip49_decrypt(enc_raw, "ÅΩṩ") == (H(NSEC_HEX), 2), "NIP-49 NFKC: decrypts with normalized spelling")
_, data = c._bech32_decode_bytes(enc_raw)
check(len(data) == 91 and data[0] == 2 and data[1] == 4 and data[2:18] == salt and data[18:42] == nonce and data[42] == 2,
      "NIP-49 layout: version, log_n, salt, nonce, key-security byte (91 bytes)")
rt = c.nip49_encrypt(H(NSEC_HEX), "pw")
check(c.nip49_decrypt(rt, "pw") == (H(NSEC_HEX), 1), "NIP-49 default (log_n 16, key security 0x01) round trip")
check(H(NSEC_HEX).hex() not in err_text(c.nip49_encrypt, H(NSEC_HEX), "pw", log_n=21), "no key in error text")
for bad_n in (0, 21, 22, 255, -1):
    check(raises(c.nip49_encrypt, H(NSEC_HEX), "pw", log_n=bad_n), f"nip49_encrypt refuses log_n={bad_n}")
for bad_n in (0, 21, 255):
    forged = c._bech32_encode("ncryptsec", bytes([2, bad_n]) + data[2:])
    check(raises(c.nip49_decrypt, forged, "pw"), f"nip49_decrypt refuses log_n={bad_n} before running scrypt")
check(raises(c.nip49_decrypt, c._bech32_encode("ncryptsec", bytes([1]) + data[1:]), "ÅΩṩ"), "unknown version refused")
check(raises(c.nip49_decrypt, c._bech32_encode("ncryptsec", data[:-1]), "ÅΩṩ"), "short ncryptsec refused")
check(raises(c.nip49_decrypt, c._bech32_encode("ncryptsec", data[:42] + b"\x01" + data[43:]), "ÅΩṩ"),
      "key-security byte is authenticated (AD)")
check(raises(c.nip49_decrypt, NPUB, "nostr"), "nip49_decrypt refuses a non-ncryptsec string")
check(raises(c.nip49_encrypt, H(NSEC_HEX), "pw", log_n=4, key_security=3), "key_security outside 0..2 refused")
check(raises(c.nip49_encrypt, b"\x00" * 32, "pw", log_n=4), "nip49_encrypt refuses an invalid secret key")

done("test_chat_crypto")
