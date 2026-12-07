from typing import Any, Tuple

from .model import InputError, SUPPORTED_TYPES

HEX = "0123456789abcdefABCDEF"
LIMIT = 1 << 256


def parse_hex(raw: Any, nbytes: int, what: str) -> bytes:
    if not isinstance(raw, str) or raw[:2] != "0x":
        raise InputError("malformed hex value for " + what)
    digits = raw[2:]
    if not digits or any(ch not in HEX for ch in digits) or len(digits) % 2:
        raise InputError("malformed hex value for " + what)
    if len(digits) != 2 * nbytes:
        raise InputError(what + " must be " + str(nbytes) + " bytes")
    return bytes.fromhex(digits)


def parse_uint(raw: Any, what: str) -> int:
    if isinstance(raw, bool):
        raise InputError(what + " must be an unsigned integer")
    if isinstance(raw, int):
        n = raw
    elif isinstance(raw, str):
        base = 16 if raw[:2] == "0x" else 10
        digits = raw[2:] if base == 16 else raw
        allowed = HEX if base == 16 else "0123456789"
        if not digits or any(ch not in allowed for ch in digits):
            raise InputError("malformed number for " + what)
        n = int(digits, base)
    else:
        raise InputError(what + " must be an unsigned integer")
    if n < 0 or n >= LIMIT:
        raise InputError(what + " must be between 0 and 2**256-1")
    return n


def encode_word(typ: str, raw: Any, what: str) -> Tuple[bytes, Any]:
    """Return the 32-byte ABI word and a canonical python value."""
    if typ == "address":
        b = parse_hex(raw, 20, what)
        return bytes(12) + b, "0x" + b.hex()
    if typ == "uint256":
        n = parse_uint(raw, what)
        return n.to_bytes(32, "big"), n
    if typ == "bool":
        if not isinstance(raw, bool):
            raise InputError(what + " must be true or false")
        return bytes(31) + bytes([1 if raw else 0]), raw
    if typ == "bytes32":
        b = parse_hex(raw, 32, what)
        return b, "0x" + b.hex()
    raise InputError("unsupported type " + str(typ))


def check_types(raw: Any) -> list:
    if not isinstance(raw, list) or not raw or len(raw) > 8:
        raise InputError("types must be a list of 1 to 8 names")
    for t in raw:
        if not isinstance(t, str) or t not in SUPPORTED_TYPES:
            raise InputError("unsupported type " + str(t)[:20])
    return list(raw)


def bitmap_position(index: int) -> Tuple[int, int]:
    return index >> 8, index & 255
