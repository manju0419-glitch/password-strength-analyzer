
"""Core password strength analysis. Standard library only."""

import math
import re
import secrets
import string
from dataclasses import dataclass, field, asdict
from pathlib import Path

COMMON_FILE = Path(__file__).with_name("common_passwords.txt")

def _load_common() -> set:
    try:
        lines = COMMON_FILE.read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        return set()
    return {line.strip().lower() for line in lines if line.strip()}

COMMON = _load_common()

LEET = str.maketrans({
    "@": "a", "4": "a", "8": "b", "3": "e",
    "1": "i", "!": "i", "0": "o", "$": "s",
    "5": "s", "7": "t", "+": "t"
})

KEYBOARD_ROWS = [
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
    "1234567890"
]

SYMBOLS = string.punctuation
OFFLINE_GUESSES_PER_SEC = 1e10


@dataclass
class Result:
    length: int
    entropy_bits: float
    score: int
    rating: str
    crack_time: str
    issues: list = field(default_factory=list)
    suggestions: list = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def pool_size(pw: str) -> int:
    pool = 0

    if any(c.islower() for c in pw):
        pool += 26
    if any(c.isupper() for c in pw):
        pool += 26
    if any(c.isdigit() for c in pw):
        pool += 10
    if any(c in SYMBOLS for c in pw):
        pool += len(SYMBOLS)
    if any(ord(c) > 127 for c in pw):
        pool += 64

    return max(pool, 1)


def find_patterns(pw: str):
    low = pw.lower()
    n = len(low)
    covered, runs = set(), []

    def add(start, end, kind):
        runs.append((start, end, kind))
        covered.update(range(start, end))

    # Repeated characters
    i = 0
    while i < n:
        j = i
        while j + 1 < n and low[j + 1] == low[i]:
            j += 1
        if j - i + 1 >= 3:
            add(i, j + 1, "repeat")
        i = j + 1

    # Sequential characters
    i = 0
    while i < n - 2:
        step = ord(low[i + 1]) - ord(low[i])

        if step in (1, -1):
            j = i + 1
            while j + 1 < n and ord(low[j + 1]) - ord(low[j]) == step:
                j += 1

            if j - i + 1 >= 3:
                add(i, j + 1, "sequence")

            i = j
        else:
            i += 1

    # Keyboard patterns
    for row in KEYBOARD_ROWS:
        for r in (row, row[::-1]):
            for k in range(len(r) - 2):
                for length in range(len(r) - k, 2, -1):
                    chunk = r[k:k + length]
                    start = low.find(chunk)

                    if start != -1:
                        add(start, start + length, "keyboard")
                        break

    return covered, runs


def format_duration(seconds: float) -> str:
    if seconds < 1:
        return "instantly"

    units = [
        ("year", 31_557_600),
        ("day", 86_400),
        ("hour", 3600),
        ("minute", 60),
        ("second", 1)
    ]

    if seconds >= 31_557_600 * 1e9:
        return "billions of years+"

    for name, size in units:
        if seconds >= size:
            value = int(seconds // size)
            return f"{value:,} {name}{'s' if value != 1 else ''}"

    return "instantly"


def analyze(pw: str) -> Result:
    issues, tips = [], []
    n = len(pw)

    if n == 0:
        return Result(
            0, 0.0, 0, "Very Weak", "instantly",
            ["Password is empty."],
            ["Enter a password."]
        )

    bits_per_char = math.log2(pool_size(pw))
    covered, runs = find_patterns(pw)
    effective = (n - len(covered)) + len(runs)

    kinds = {kind for _, _, kind in runs}

    if "repeat" in kinds:
        issues.append("Contains repeated characters (e.g. 'aaa').")

    if "sequence" in kinds:
        issues.append("Contains a sequence (e.g. 'abc' or '4321').")

    if "keyboard" in kinds:
        issues.append("Contains a keyboard pattern (e.g. 'qwerty').")

    norm = pw.lower().translate(LEET)
    letters_only = re.sub(r"[^a-z]", "", norm)
    stripped = re.sub(r"[\d\W_]+$", "", pw.lower())

    entropy = effective * bits_per_char
    cap = None

    if pw.lower() in COMMON or norm in COMMON:
        issues.append("This is a very commonly used password.")
        cap = math.log2(max(len(COMMON), 2))

    elif (
        len(stripped) >= 4
        and stripped.translate(LEET) in COMMON
        and len(stripped) < n
    ):
        issues.append("Built on a common password with small additions.")
        extra = n - len(stripped)
        entropy = (
            math.log2(max(len(COMMON), 2))
            + 3
            + extra * bits_per_char
        )
        cap = entropy

    elif len(letters_only) >= 4 and any(
        c in COMMON and len(c) >= 4 and c in letters_only
        for c in COMMON
    ):
        issues.append("Built around a common password or word.")
        entropy -= 8

    if re.search(r"(19|20)\d{2}", pw):
        issues.append("Contains a year, which is easy to guess.")
        entropy -= 4

    if cap is not None:
        entropy = min(entropy, cap)

    entropy = max(entropy, 0.0)

    if n < 12:
        issues.append(f"Short ({n} characters); aim for 12 or more.")
        tips.append(
            "Use at least 12 characters, ideally a long passphrase."
        )

    if not any(c.isupper() for c in pw) or not any(
        c.islower() for c in pw
    ):
        tips.append("Mix uppercase and lowercase letters.")

    if not any(c.isdigit() for c in pw):
        tips.append("Add some digits.")

    if not any(c in SYMBOLS for c in pw):
        tips.append("Add a symbol such as ! or #.")

    if issues and not tips:
        tips.append("Avoid predictable patterns and common words.")

    if not issues and entropy < 60:
        tips.append(
            "Lengthen it: each extra character multiplies the work for attackers."
        )

    score = min(100, round(entropy * 100 / 90))

    if n < 8:
        score = min(score, 20)

    if entropy < 28 or score < 25:
        rating = "Very Weak"
    elif entropy < 36:
        rating = "Weak"
    elif entropy < 60:
        rating = "Fair"
    elif entropy < 80:
        rating = "Strong"
    else:
        rating = "Very Strong"

    if n < 8 and rating in ("Fair", "Strong", "Very Strong"):
        rating = "Weak"

    seconds = (2 ** entropy) / 2 / OFFLINE_GUESSES_PER_SEC

    return Result(
        n,
        round(entropy, 1),
        score,
        rating,
        format_duration(seconds),
        issues,
        tips
    )


def generate_password(length: int = 16) -> str:
    length = max(length, 8)

    sets = [
        string.ascii_lowercase,
        string.ascii_uppercase,
        string.digits,
        SYMBOLS
    ]

    chars = [secrets.choice(charset) for charset in sets]
    pool = "".join(sets)

    chars += [
        secrets.choice(pool)
        for _ in range(length - len(chars))
    ]

    secrets.SystemRandom().shuffle(chars)

    return "".join(chars)
