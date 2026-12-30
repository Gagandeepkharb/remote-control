"""QR pairing payload, a small pure-Python QR code encoder (ECC level L).

Payload format (one line, ASCII):

    rc1:<code>:<host_id>:<host>:<port>:<helper_port>:<mac>

- code: pairing code or token (6..64 characters, no ':')
- host_id: 16 lowercase hex characters
- host: laptop IPv4 address, host name, or [IPv6 address] in brackets
- port: host UDP port (1..65535)
- helper_port: wake helper UDP port, 0 when the helper is off
- mac: 12 lowercase hex characters, or empty

The encoder supports QR versions 1..6 at error correction level L (up to 134
bytes). It uses only the Python standard library. The terminal renderer prints
black and white modules with ANSI background colours (quiet zone of 4 modules).
The Android app decodes the same payload with a pure-Kotlin decoder.

Reference: QR Code specification (ISO/IEC 18004) matrix placement, masking and
Reed-Solomon block layout follow the well-known Nayuki QR Code generator.
"""
from __future__ import annotations

import ipaddress
import re
import socket
from typing import List

QR_PREFIX = "rc1"

# Error correction level L format bits (01).
_ECC_L = 1
# version: (data codewords per block, ec codewords per block, block count)
_QR_L_BLOCKS = {
    1: (19, 7, 1),
    2: (34, 10, 1),
    3: (55, 15, 1),
    4: (80, 20, 1),
    5: (108, 26, 1),
    6: (68, 18, 2),
}

_HOST_ID_RE = re.compile(r"^[0-9a-f]{16}$")
_MAC_RE = re.compile(r"^[0-9a-f]{12}$")
_ADDRESS_RE = re.compile(r"^(?:[A-Za-z0-9.-]{1,253}|\[[0-9A-Fa-f:.]{2,45}\])$")


# ---------------------------------------------------------------------------
# Pairing payload
# ---------------------------------------------------------------------------


def lan_ipv4(fallback: str = "127.0.0.1") -> str:
    """Return the laptop LAN IPv4 address (no packet is sent)."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
        finally:
            s.close()
        if ip and ip != "0.0.0.0":
            return ip
    except OSError:
        pass
    try:
        ip = socket.gethostbyname(socket.gethostname())
        if ip and ip != "0.0.0.0":
            return ip
    except OSError:
        pass
    return fallback


def lan_ipv6(fallback: str = "") -> str:
    """Return the laptop LAN IPv6 address (no packet is sent)."""
    if not socket.has_ipv6:
        return fallback
    try:
        s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        try:
            s.connect(("2001:4860:4860::8888", 80))
            ip = s.getsockname()[0]
        finally:
            s.close()
        if ip and ip != "::" and not ip.lower().startswith("fe80"):
            return ip
    except OSError:
        pass
    return fallback


def pairing_payload(
    code: str,
    host_id: str,
    address: str,
    port: int,
    helper_port: int = 47822,
    mac: str = "",
) -> str:
    """Build the QR text. Raises ValueError for bad values."""
    code = code.strip()
    if not 6 <= len(code) <= 64 or ":" in code or any(c.isspace() for c in code):
        raise ValueError("code must be 6 to 64 characters without ':' or spaces")
    host_id = host_id.strip().lower()
    if not _HOST_ID_RE.match(host_id):
        raise ValueError("host_id must be 16 hex characters")
    address = address.strip()
    if address.startswith("[") and address.endswith("]"):
        inner = address[1:-1]
        try:
            ipaddress.IPv6Address(inner)
        except ValueError:
            raise ValueError("address must be an IPv4 or IPv6 address, or a host name")
        address = f"[{inner}]"
    elif ":" in address:
        try:
            address = f"[{ipaddress.IPv6Address(address)}]"
        except ValueError:
            raise ValueError("address must be an IPv4 or IPv6 address, or a host name")
    elif not _ADDRESS_RE.match(address):
        raise ValueError("address must be an IPv4 or IPv6 address, or a host name")
    port = int(port)
    if not 1 <= port <= 65535:
        raise ValueError("port out of range")
    helper_port = int(helper_port)
    if not 0 <= helper_port <= 65535:
        raise ValueError("helper_port out of range")
    mac = mac.strip().lower()
    if mac and not _MAC_RE.match(mac):
        raise ValueError("mac must be 12 hex characters or empty")
    text = f"{QR_PREFIX}:{code}:{host_id}:{address}:{port}:{helper_port}:{mac}"
    if len(text.encode("utf-8")) > 134:
        raise ValueError("pairing details are too long for the QR code")
    return text


# ---------------------------------------------------------------------------
# Galois field GF(256) and Reed-Solomon
# ---------------------------------------------------------------------------


def _gf_mul(x: int, y: int) -> int:
    z = 0
    for i in range(7, -1, -1):
        z = (z << 1) ^ ((z >> 7) * 0x11D)
        z ^= ((y >> i) & 1) * x
    return z & 0xFF


def _rs_divisor(degree: int) -> List[int]:
    result = [0] * (degree - 1) + [1]
    root = 1
    for _ in range(degree):
        for j in range(degree):
            result[j] = _gf_mul(result[j], root)
            if j + 1 < degree:
                result[j] ^= result[j + 1]
        root = _gf_mul(root, 2)
    return result


def _rs_remainder(data: List[int], divisor: List[int]) -> List[int]:
    result = [0] * len(divisor)
    for b in data:
        factor = b ^ result.pop(0)
        result.append(0)
        for i, coef in enumerate(divisor):
            result[i] ^= _gf_mul(coef, factor)
    return result


# ---------------------------------------------------------------------------
# QR encoder
# ---------------------------------------------------------------------------


def _max_payload_bytes(version: int) -> int:
    per, _ec, blocks = _QR_L_BLOCKS[version]
    return ((per * blocks) * 8 - 4 - 8) // 8


def _choose_version(length: int) -> int:
    for version in sorted(_QR_L_BLOCKS):
        if length <= _max_payload_bytes(version):
            return version
    raise ValueError("QR payload too long")


def _encode_codewords(data: bytes) -> tuple[int, List[int]]:
    version = _choose_version(len(data))
    per, ec_len, blocks = _QR_L_BLOCKS[version]
    total_data = per * blocks
    bits: List[int] = []

    def add(value: int, count: int) -> None:
        for i in range(count - 1, -1, -1):
            bits.append((value >> i) & 1)

    add(0b0100, 4)  # byte mode
    add(len(data), 8)  # versions 1..9 use an 8-bit length
    for byte in data:
        add(byte, 8)
    capacity_bits = total_data * 8
    bits.extend([0] * min(4, capacity_bits - len(bits)))
    while len(bits) % 8:
        bits.append(0)
    codewords = []
    for i in range(0, len(bits), 8):
        value = 0
        for bit in bits[i : i + 8]:
            value = (value << 1) | bit
        codewords.append(value)
    pad = 0xEC
    while len(codewords) < total_data:
        codewords.append(pad)
        pad ^= 0xEC ^ 0x11

    divisor = _rs_divisor(ec_len)
    blocks_data: List[List[int]] = []
    blocks_ec: List[List[int]] = []
    for b in range(blocks):
        chunk = codewords[b * per : (b + 1) * per]
        blocks_data.append(chunk)
        blocks_ec.append(_rs_remainder(chunk, divisor))

    out: List[int] = []
    for i in range(per):
        for block in blocks_data:
            out.append(block[i])
    for i in range(ec_len):
        for block in blocks_ec:
            out.append(block[i])
    return version, out


def _mask_applies(mask: int, x: int, y: int) -> bool:
    if mask == 0:
        return (x + y) % 2 == 0
    if mask == 1:
        return y % 2 == 0
    if mask == 2:
        return x % 3 == 0
    if mask == 3:
        return (x + y) % 3 == 0
    if mask == 4:
        return (x // 3 + y // 2) % 2 == 0
    if mask == 5:
        return (x * y) % 2 + (x * y) % 3 == 0
    if mask == 6:
        return ((x * y) % 2 + (x * y) % 3) % 2 == 0
    return ((x + y) % 2 + (x * y) % 3) % 2 == 0


def _format_bits(mask: int) -> int:
    data = (_ECC_L << 3) | mask
    rem = data
    for _ in range(10):
        rem = (rem << 1) ^ ((rem >> 9) * 0x537)
    return ((data << 10) | rem) ^ 0x5412


class _Matrix:
    def __init__(self, version: int) -> None:
        self.version = version
        self.size = 4 * version + 17
        self.modules = [[False] * self.size for _ in range(self.size)]
        self.func = [[False] * self.size for _ in range(self.size)]

    def set_func(self, x: int, y: int, dark: bool) -> None:
        if 0 <= x < self.size and 0 <= y < self.size:
            self.modules[y][x] = dark
            self.func[y][x] = True

    def draw_function_patterns(self) -> None:
        size = self.size
        for i in range(size):
            self.set_func(6, i, i % 2 == 0)
            self.set_func(i, 6, i % 2 == 0)
        self._draw_finder(3, 3)
        self._draw_finder(size - 4, 3)
        self._draw_finder(3, size - 4)
        if self.version >= 2:
            self._draw_alignment(size - 7, size - 7)
        self.set_func(8, size - 8, True)  # dark module
        self.draw_format_bits(0)

    def _draw_finder(self, cx: int, cy: int) -> None:
        for dy in range(-4, 5):
            for dx in range(-4, 5):
                dist = max(abs(dx), abs(dy))
                self.set_func(cx + dx, cy + dy, dist != 2 and dist != 4)

    def _draw_alignment(self, cx: int, cy: int) -> None:
        for dy in range(-2, 3):
            for dx in range(-2, 3):
                self.set_func(cx + dx, cy + dy, max(abs(dx), abs(dy)) != 1)

    def draw_format_bits(self, mask: int) -> None:
        bits = _format_bits(mask)
        size = self.size

        def bit(i: int) -> bool:
            return ((bits >> i) & 1) != 0

        for i in range(6):
            self.set_func(8, i, bit(i))
        self.set_func(8, 7, bit(6))
        self.set_func(8, 8, bit(7))
        self.set_func(7, 8, bit(8))
        for i in range(9, 15):
            self.set_func(14 - i, 8, bit(i))
        for i in range(8):
            self.set_func(size - 1 - i, 8, bit(i))
        for i in range(8, 15):
            self.set_func(8, size - 15 + i, bit(i))
        self.set_func(8, size - 8, True)

    def draw_codewords(self, codewords: List[int]) -> None:
        size = self.size
        total_bits = len(codewords) * 8
        bit_index = 0
        right = size - 1
        while right >= 1:
            if right == 6:
                right = 5
            for vert in range(size):
                for j in range(2):
                    x = right - j
                    upward = ((right + 1) & 2) == 0
                    y = (size - 1 - vert) if upward else vert
                    if not self.func[y][x] and bit_index < total_bits:
                        value = (codewords[bit_index >> 3] >> (7 - (bit_index & 7))) & 1
                        self.modules[y][x] = value != 0
                        bit_index += 1
            right -= 2

    def apply_mask(self, mask: int) -> None:
        size = self.size
        for y in range(size):
            for x in range(size):
                if not self.func[y][x] and _mask_applies(mask, x, y):
                    self.modules[y][x] = not self.modules[y][x]

    def penalty(self) -> int:
        size = self.size
        mod = self.modules
        score = 0
        # Rule 1: runs of 5 or more same-colour modules.
        for y in range(size):
            run_color = mod[y][0]
            run_len = 1
            for x in range(1, size):
                if mod[y][x] == run_color:
                    run_len += 1
                else:
                    if run_len >= 5:
                        score += 3 + (run_len - 5)
                    run_color = mod[y][x]
                    run_len = 1
            if run_len >= 5:
                score += 3 + (run_len - 5)
        for x in range(size):
            run_color = mod[0][x]
            run_len = 1
            for y in range(1, size):
                if mod[y][x] == run_color:
                    run_len += 1
                else:
                    if run_len >= 5:
                        score += 3 + (run_len - 5)
                    run_color = mod[y][x]
                    run_len = 1
            if run_len >= 5:
                score += 3 + (run_len - 5)
        # Rule 2: 2x2 blocks of one colour.
        for y in range(size - 1):
            for x in range(size - 1):
                c = mod[y][x]
                if c == mod[y][x + 1] == mod[y + 1][x] == mod[y + 1][x + 1]:
                    score += 3
        # Rule 3: finder-like pattern with 4 light modules on one side.
        pattern = [True, False, True, True, True, False, True]
        for y in range(size):
            row = mod[y]
            score += _penalty_rule3(row, pattern)
        for x in range(size):
            col = [mod[y][x] for y in range(size)]
            score += _penalty_rule3(col, pattern)
        # Rule 4: balance of dark and light modules.
        dark = sum(1 for row in mod for cell in row if cell)
        percent = dark * 100 // (size * size)
        score += abs(percent - 50) // 5 * 10
        return score


def _penalty_rule3(line: List[bool], pattern: List[bool]) -> int:
    score = 0
    n = len(line)
    for i in range(n - 10):
        window = line[i : i + 11]
        if window[4:11] == pattern and not any(window[0:4]):
            score += 40
        if window[0:7] == pattern and not any(window[7:11]):
            score += 40
    return score


def make_qr_matrix(data: bytes) -> List[List[bool]]:
    """Return the QR modules (true = dark) for data at ECC level L."""
    version, codewords = _encode_codewords(data)
    matrix = _Matrix(version)
    matrix.draw_function_patterns()
    matrix.draw_codewords(codewords)
    best_score = None
    best_mask = 0
    for mask in range(8):
        matrix.apply_mask(mask)
        matrix.draw_format_bits(mask)
        score = matrix.penalty()
        matrix.apply_mask(mask)  # undo
        if best_score is None or score < best_score:
            best_score = score
            best_mask = mask
    matrix.apply_mask(best_mask)
    matrix.draw_format_bits(best_mask)
    return matrix.modules


def render_qr(text: str, quiet: int = 4) -> str:
    """Render text as a terminal QR code using ANSI background colours."""
    matrix = make_qr_matrix(text.encode("utf-8"))
    dark = "\x1b[40m "
    light = "\x1b[47m "
    reset = "\x1b[0m"
    size = len(matrix)
    width = size + 2 * quiet
    lines = [light * width + reset for _ in range(quiet)]
    for row in matrix:
        line = light * quiet
        for cell in row:
            line += dark if cell else light
        line += light * quiet + reset
        lines.append(line)
    lines.extend(light * width + reset for _ in range(quiet))
    return "\n".join(lines)
