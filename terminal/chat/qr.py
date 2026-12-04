"""A small QR Code (ISO/IEC 18004, model 2) encoder for contact cards: byte and alphanumeric modes, versions 1-40, error
correction L / M / Q / H, all eight masks scored with the standard penalty rules. Pure Python, no dependency.

encode_text(text, ecc="M") -> list of rows, each a string of "1" (dark) and "0" (light), without the quiet zone (the
renderer adds four light modules on every side). The algorithm follows the public QR specification; the layout of the
code (function patterns, zig-zag placement, block interleaving) is checked offline in scripts/tests/test_chat_cards_qr.py
against known codewords of the specification's examples.
"""

_ALNUM = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"
_ECL = {"L": (0, 1), "M": (1, 0), "Q": (2, 3), "H": (3, 2)}      # level -> (table row, format bits)

_ECC_CODEWORDS_PER_BLOCK = (
    (-1, 7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28, 28, 28, 30, 30, 26, 28, 30, 30,
     30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30),
    (-1, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26, 26, 28, 28, 28, 28, 28, 28, 28,
     28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28),
    (-1, 13, 22, 18, 26, 18, 24, 18, 22, 20, 24, 28, 26, 24, 20, 30, 24, 28, 28, 26, 30, 28, 30, 30, 30, 30, 28, 30, 30,
     30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30),
    (-1, 17, 28, 22, 16, 22, 28, 26, 26, 24, 28, 24, 28, 22, 24, 24, 30, 28, 28, 26, 28, 30, 24, 30, 30, 30, 30, 30, 30,
     30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30),
)
_NUM_ERROR_CORRECTION_BLOCKS = (
    (-1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8, 8, 9, 9, 10, 12, 12, 12, 13, 14, 15, 16, 17, 18, 19,
     19, 20, 21, 22, 24, 25),
    (-1, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16, 17, 17, 18, 20, 21, 23, 25, 26, 28, 29, 31,
     33, 35, 37, 38, 40, 43, 45, 47, 49),
    (-1, 1, 1, 2, 2, 4, 4, 6, 6, 8, 8, 8, 10, 12, 16, 12, 17, 16, 18, 21, 20, 23, 23, 25, 27, 29, 34, 34, 35, 38, 40, 43,
     45, 48, 51, 53, 56, 59, 62, 65, 68),
    (-1, 1, 1, 2, 4, 4, 4, 5, 6, 8, 8, 11, 11, 16, 16, 18, 16, 19, 21, 25, 25, 25, 34, 30, 32, 35, 37, 40, 42, 45, 48,
     51, 54, 57, 60, 63, 66, 70, 74, 77, 81),
)


class QRTooLong(ValueError):
    """The text does not fit in a version-40 code at this error correction level."""


# ---------------------------------------------------------------------------------------------------------------
# sizes
def num_raw_data_modules(ver: int) -> int:
    result = (16 * ver + 128) * ver + 64
    if ver >= 2:
        numalign = ver // 7 + 2
        result -= (25 * numalign - 10) * numalign - 55
        if ver >= 7:
            result -= 36
    return result


def num_data_codewords(ver: int, ecc: str) -> int:
    row = _ECL[ecc][0]
    return (num_raw_data_modules(ver) // 8
            - _ECC_CODEWORDS_PER_BLOCK[row][ver] * _NUM_ERROR_CORRECTION_BLOCKS[row][ver])


def alignment_positions(ver: int) -> list[int]:
    if ver == 1:
        return []
    numalign = ver // 7 + 2
    step = (ver * 8 + numalign * 3 + 5) // (numalign * 4 - 4) * 2
    size = ver * 4 + 17
    out = [size - 7 - i * step for i in range(numalign - 1)]
    return [6] + sorted(out)


# ---------------------------------------------------------------------------------------------------------------
# Reed-Solomon over GF(2^8) with the polynomial 0x11D
def _gf_mul(x: int, y: int) -> int:
    z = 0
    for i in reversed(range(8)):
        z = (z << 1) ^ ((z >> 7) * 0x11D)
        z ^= ((y >> i) & 1) * x
    return z


def rs_divisor(degree: int) -> list[int]:
    result = [0] * (degree - 1) + [1]
    root = 1
    for _ in range(degree):
        for j in range(degree):
            result[j] = _gf_mul(result[j], root)
            if j + 1 < degree:
                result[j] ^= result[j + 1]
        root = _gf_mul(root, 0x02)
    return result


def rs_remainder(data, divisor: list[int]) -> list[int]:
    result = [0] * len(divisor)
    for b in data:
        factor = b ^ result.pop(0)
        result.append(0)
        for i, coef in enumerate(divisor):
            result[i] ^= _gf_mul(coef, factor)
    return result


# ---------------------------------------------------------------------------------------------------------------
# data bits
def _segment_bits(text: str) -> tuple[str, int, list[int], int]:
    """-> (mode, character count, data bits, count-field width class) for the most compact single segment."""
    if text and all(ch in _ALNUM for ch in text):
        bits: list[int] = []
        for i in range(0, len(text) - 1, 2):
            v = _ALNUM.index(text[i]) * 45 + _ALNUM.index(text[i + 1])
            bits += [(v >> k) & 1 for k in reversed(range(11))]
        if len(text) % 2:
            v = _ALNUM.index(text[-1])
            bits += [(v >> k) & 1 for k in reversed(range(6))]
        return "alnum", len(text), bits, 0
    raw = text.encode("utf-8")
    bits = [(b >> k) & 1 for b in raw for k in reversed(range(8))]
    return "byte", len(raw), bits, 1


def _count_bits(mode: str, ver: int) -> int:
    if mode == "alnum":
        return 9 if ver <= 9 else 11 if ver <= 26 else 13
    return 8 if ver <= 9 else 16


def data_codewords(text: str, ver: int, ecc: str) -> list[int] | None:
    """The padded data codewords of text at this version, or None when it does not fit."""
    mode, count, data, _ = _segment_bits(text)
    cb = _count_bits(mode, ver)
    if count >= (1 << cb):
        return None
    bits = [0, 0, 1, 0] if mode == "alnum" else [0, 1, 0, 0]
    bits += [(count >> k) & 1 for k in reversed(range(cb))] + data
    cap = num_data_codewords(ver, ecc) * 8
    if len(bits) > cap:
        return None
    bits += [0] * min(4, cap - len(bits))
    bits += [0] * (-len(bits) % 8)
    out = [int("".join(map(str, bits[i:i + 8])), 2) for i in range(0, len(bits), 8)]
    pad = 0xEC
    while len(out) < cap // 8:
        out.append(pad)
        pad ^= 0xEC ^ 0x11
    return out


def add_ecc_and_interleave(data: list[int], ver: int, ecc: str) -> list[int]:
    row = _ECL[ecc][0]
    numblocks = _NUM_ERROR_CORRECTION_BLOCKS[row][ver]
    blockecclen = _ECC_CODEWORDS_PER_BLOCK[row][ver]
    rawcodewords = num_raw_data_modules(ver) // 8
    numshortblocks = numblocks - rawcodewords % numblocks
    shortblocklen = rawcodewords // numblocks
    div = rs_divisor(blockecclen)
    blocks, k = [], 0
    for i in range(numblocks):
        dat = list(data[k:k + shortblocklen - blockecclen + (0 if i < numshortblocks else 1)])
        k += len(dat)
        ecc_part = rs_remainder(dat, div)
        if i < numshortblocks:
            dat.append(0)
        blocks.append(dat + ecc_part)
    out = []
    for i in range(len(blocks[0])):
        for j, blk in enumerate(blocks):
            if i != shortblocklen - blockecclen or j >= numshortblocks:
                out.append(blk[i])
    return out


# ---------------------------------------------------------------------------------------------------------------
# the matrix
class _Matrix:
    def __init__(self, ver: int):
        self.ver = ver
        self.size = ver * 4 + 17
        self.mod = [[False] * self.size for _ in range(self.size)]
        self.fn = [[False] * self.size for _ in range(self.size)]

    def setf(self, x: int, y: int, dark: bool) -> None:
        self.mod[y][x] = dark
        self.fn[y][x] = True

    def draw_function_patterns(self, ecl_bits: int) -> None:
        n = self.size
        for i in range(n):
            self.setf(6, i, i % 2 == 0)
            self.setf(i, 6, i % 2 == 0)
        for cx, cy in ((3, 3), (n - 4, 3), (3, n - 4)):
            for dy in range(-4, 5):
                for dx in range(-4, 5):
                    x, y = cx + dx, cy + dy
                    if 0 <= x < n and 0 <= y < n:
                        self.setf(x, y, max(abs(dx), abs(dy)) not in (2, 4))
        pos = alignment_positions(self.ver)
        last = len(pos) - 1
        for i, ax in enumerate(pos):
            for j, ay in enumerate(pos):
                if (i, j) in ((0, 0), (0, last), (last, 0)):
                    continue
                for dy in range(-2, 3):
                    for dx in range(-2, 3):
                        self.setf(ax + dx, ay + dy, max(abs(dx), abs(dy)) != 1)
        self.draw_format(ecl_bits, 0)
        if self.ver >= 7:
            rem = self.ver
            for _ in range(12):
                rem = (rem << 1) ^ ((rem >> 11) * 0x1F25)
            bits = self.ver << 12 | rem
            for i in range(18):
                bit = (bits >> i) & 1 == 1
                a, b = n - 11 + i % 3, i // 3
                self.setf(a, b, bit)
                self.setf(b, a, bit)

    def draw_format(self, ecl_bits: int, mask: int) -> None:
        data = ecl_bits << 3 | mask
        rem = data
        for _ in range(10):
            rem = (rem << 1) ^ ((rem >> 9) * 0x537)
        bits = (data << 10 | rem) ^ 0x5412
        bit = lambda i: (bits >> i) & 1 == 1   # noqa: E731
        n = self.size
        for i in range(6):
            self.setf(8, i, bit(i))
        self.setf(8, 7, bit(6))
        self.setf(8, 8, bit(7))
        self.setf(7, 8, bit(8))
        for i in range(9, 15):
            self.setf(14 - i, 8, bit(i))
        for i in range(8):
            self.setf(n - 1 - i, 8, bit(i))
        for i in range(8, 15):
            self.setf(8, n - 15 + i, bit(i))
        self.setf(8, n - 8, True)

    def draw_codewords(self, data: list[int]) -> None:
        n = self.size
        i = 0
        right = n - 1
        while right >= 1:
            if right == 6:
                right = 5
            for vert in range(n):
                for j in range(2):
                    x = right - j
                    upward = ((right + 1) & 2) == 0
                    y = n - 1 - vert if upward else vert
                    if not self.fn[y][x] and i < len(data) * 8:
                        self.mod[y][x] = (data[i >> 3] >> (7 - (i & 7))) & 1 == 1
                        i += 1
            right -= 2

    def apply_mask(self, mask: int) -> None:
        for y in range(self.size):
            for x in range(self.size):
                if self.fn[y][x]:
                    continue
                if mask == 0:
                    inv = (x + y) % 2 == 0
                elif mask == 1:
                    inv = y % 2 == 0
                elif mask == 2:
                    inv = x % 3 == 0
                elif mask == 3:
                    inv = (x + y) % 3 == 0
                elif mask == 4:
                    inv = (x // 3 + y // 2) % 2 == 0
                elif mask == 5:
                    inv = x * y % 2 + x * y % 3 == 0
                elif mask == 6:
                    inv = (x * y % 2 + x * y % 3) % 2 == 0
                else:
                    inv = ((x + y) % 2 + x * y % 3) % 2 == 0
                if inv:
                    self.mod[y][x] = not self.mod[y][x]

    def penalty(self) -> int:
        n, m = self.size, self.mod
        score = 0
        lines = [m[y] for y in range(n)] + [[m[y][x] for y in range(n)] for x in range(n)]
        pat_a = [True, False, True, True, True, False, True, False, False, False, False]
        pat_b = pat_a[::-1]
        for line in lines:
            run = 1
            for i in range(1, n + 1):
                if i < n and line[i] == line[i - 1]:
                    run += 1
                    continue
                if run >= 5:
                    score += 3 + run - 5
                run = 1
            padded = [False] * 4 + list(line) + [False] * 4
            for i in range(len(padded) - 10):
                window = padded[i:i + 11]
                if window == pat_a or window == pat_b:
                    score += 40
        for y in range(n - 1):
            for x in range(n - 1):
                c = m[y][x]
                if c == m[y][x + 1] == m[y + 1][x] == m[y + 1][x + 1]:
                    score += 3
        dark = sum(row.count(True) for row in m)
        total = n * n
        k = (abs(dark * 20 - total * 10) + total - 1) // total - 1
        return score + k * 10


def encode_text(text: str, ecc: str = "M") -> list[str]:
    """text -> QR rows ("1" dark, "0" light), smallest version that fits, error correction raised while it still fits
    the same version, best of the eight masks."""
    if not isinstance(text, str) or ecc not in _ECL:
        raise ValueError("text and an error correction level L, M, Q or H are required")
    ver, data = 0, None
    for v in range(1, 41):
        data = data_codewords(text, v, ecc)
        if data is not None:
            ver = v
            break
    if not ver:
        raise QRTooLong("text too long for a QR code")
    for better in ("M", "Q", "H"):
        if _ECL[better][0] > _ECL[ecc][0]:
            d = data_codewords(text, ver, better)
            if d is not None:
                ecc, data = better, d
    codewords = add_ecc_and_interleave(data, ver, ecc)
    ecl_bits = _ECL[ecc][1]
    best, best_score = 0, None
    for mask in range(8):
        mx = _Matrix(ver)
        mx.draw_function_patterns(ecl_bits)
        mx.draw_codewords(codewords)
        mx.apply_mask(mask)
        mx.draw_format(ecl_bits, mask)
        s = mx.penalty()
        if best_score is None or s < best_score:
            best, best_score = mask, s
    mx = _Matrix(ver)
    mx.draw_function_patterns(ecl_bits)
    mx.draw_codewords(codewords)
    mx.apply_mask(best)
    mx.draw_format(ecl_bits, best)
    return ["".join("1" if c else "0" for c in row) for row in mx.mod]
