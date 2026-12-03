from __future__ import annotations

import math
import re
from collections import Counter

BASE64_CHARS = re.compile(r"^[A-Za-z0-9+/=_\-]+$")
HEX_CHARS = re.compile(r"^[0-9a-fA-F]+$")

BASE64_THRESHOLD = 4.5
HEX_THRESHOLD = 3.0

QUOTED_STRING = re.compile(r"""['"]([A-Za-z0-9+/=_\-]{20,})['"]""")


def shannon_entropy(data: str) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def is_high_entropy(candidate: str) -> bool:
    if len(candidate) < 20:
        return False
    if HEX_CHARS.match(candidate):
        return shannon_entropy(candidate) >= HEX_THRESHOLD and len(candidate) >= 32
    if BASE64_CHARS.match(candidate):
        has_upper = any(c.isupper() for c in candidate)
        has_lower = any(c.islower() for c in candidate)
        has_digit = any(c.isdigit() for c in candidate)
        if not (has_upper and has_lower and has_digit):
            return False
        return shannon_entropy(candidate) >= BASE64_THRESHOLD
    return False


def find_high_entropy_strings(line: str) -> list[tuple[int, str]]:
    return [(m.start(1), m.group(1)) for m in QUOTED_STRING.finditer(line) if is_high_entropy(m.group(1))]
