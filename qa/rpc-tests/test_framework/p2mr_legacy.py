"""Legacy P2MR test encoder. Independent of the C++ decoder."""
from .script import CScript


def output(root):
    return b"\x20" + root + b"\xb9\x75" + b"\x6d" * 9 + b"\x51"


def envelope(payload):
    chunks = [payload[i:i+520] for i in range(0, len(payload), 520)]
    assert len(chunks) <= 18
    def minimal(chunk):
        if len(chunk) == 1 and 1 <= chunk[0] <= 16:
            return bytes([0x50 + chunk[0]])
        if chunk == b"\x81":
            return b"\x4f"
        return bytes(CScript([chunk]))
    return b"".join(minimal(c) for c in chunks) + bytes(18 - len(chunks))
