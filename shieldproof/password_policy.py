"""Local password policy and breached pattern checks.

Everything runs on this machine. The module never sends a password or a
hash of one to any service. Breached pattern checks use a small local
list of notorious passwords plus structural patterns such as keyboard
walks, repeats, dates and dictionary words with leet substitutions.
That is a screening aid, not a breach database, and the report says so.
"""

from __future__ import annotations

import hashlib
import math
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Iterable

from .errors import ValidationError

COMMON_PASSWORDS = frozenset(
    {
        "password", "password1", "password123", "123456", "123456789",
        "12345678", "12345", "1234567", "qwerty", "qwerty123", "abc123",
        "football", "monkey", "letmein", "dragon", "master", "sunshine",
        "princess", "welcome", "shadow", "superman", "michael", "ninja",
        "mustang", "charlie", "jordan", "taylor", "computer", "michelle",
        "jessica", "pepper", "111111", "zxcvbnm", "123123", "iloveyou",
        "admin", "admin123", "root", "toor", "passw0rd", "p@ssw0rd",
        "secret", "secret123", "changeme", "default", "guest", "user",
        "login", "starwars", "whatever", "freedom", "trustno1", "killer",
        "hunter", "buster", "soccer", "hockey", "george", "charlie",
        "andrew", "joshua", "daniel", "matthew", "robert", "thomas",
        "summer", "winter", "spring", "autumn", "london", "nigeria",
        "lagos", "africa", "jesus", "god123", "love123", "baby123",
        "money123", "power123", "king123", "queen123", "happy123",
    }
)

DICTIONARY_WORDS = frozenset(
    {
        "correct", "horse", "battery", "staple", "river", "mountain",
        "silver", "golden", "purple", "orange", "banana", "tiger",
        "eagle", "falcon", "window", "garden", "bridge", "castle",
        "harbor", "island", "jungle", "kitten", "lemon", "market",
        "ocean", "planet", "quiet", "rocket", "saddle", "temple",
        "umbrella", "valley", "walnut", "yellow", "zebra", "anchor",
        "beacon", "candle", "desert", "ember", "forest", "glacier",
        "hammer", "ivory", "jacket", "kernel", "lantern", "meadow",
        "needle", "orchard", "pencil", "quiver", "ribbon", "saffron",
        "timber", "urban", "velvet", "willow", "xenon", "yonder",
    }
)

KEYBOARD_ROWS = (
    "1234567890",
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
)

LEET_MAP = str.maketrans(
    {"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"}
)


@dataclass(frozen=True)
class PasswordPolicy:
    minimum_length: int = 12
    require_lowercase: bool = True
    require_uppercase: bool = True
    require_digit: bool = True
    require_symbol: bool = False
    maximum_repeat_run: int = 3
    forbid_common: bool = True
    forbid_personal_terms: bool = True

    def validate(self) -> "PasswordPolicy":
        if self.minimum_length < 8 or self.minimum_length > 128:
            raise ValidationError("minimum_length must be between 8 and 128")
        if self.maximum_repeat_run < 2 or self.maximum_repeat_run > 16:
            raise ValidationError("maximum_repeat_run must be between 2 and 16")
        return self

    def to_dict(self) -> dict[str, Any]:
        return {
            "minimum_length": self.minimum_length,
            "require_lowercase": self.require_lowercase,
            "require_uppercase": self.require_uppercase,
            "require_digit": self.require_digit,
            "require_symbol": self.require_symbol,
            "maximum_repeat_run": self.maximum_repeat_run,
            "forbid_common": self.forbid_common,
            "forbid_personal_terms": self.forbid_personal_terms,
        }


@dataclass
class PasswordReport:
    length: int
    score: int
    band: str
    entropy_bits: float
    checks: dict[str, bool] = field(default_factory=dict)
    problems: list[str] = field(default_factory=list)
    suggestions: list[str] = field(default_factory=list)
    fingerprint: str = ""

    @property
    def acceptable(self) -> bool:
        return not self.problems and self.score >= 50

    def to_dict(self) -> dict[str, Any]:
        return {
            "length": self.length,
            "score": self.score,
            "band": self.band,
            "entropy_bits": round(self.entropy_bits, 1),
            "acceptable": self.acceptable,
            "checks": dict(self.checks),
            "problems": list(self.problems),
            "suggestions": list(self.suggestions),
            "fingerprint": self.fingerprint,
            "note": (
                "checked locally against a small built in list and "
                "structural patterns; this is not a breach database"
            ),
        }


def character_classes(password: str) -> dict[str, bool]:
    return {
        "lowercase": any(ch.islower() for ch in password),
        "uppercase": any(ch.isupper() for ch in password),
        "digit": any(ch.isdigit() for ch in password),
        "symbol": any(not ch.isalnum() and not ch.isspace() for ch in password),
        "space": any(ch.isspace() for ch in password),
    }


def pool_size(password: str) -> int:
    classes = character_classes(password)
    pool = 0
    if classes["lowercase"]:
        pool += 26
    if classes["uppercase"]:
        pool += 26
    if classes["digit"]:
        pool += 10
    if classes["symbol"]:
        pool += 33
    if classes["space"]:
        pool += 1
    return pool


def entropy_bits(password: str) -> float:
    pool = pool_size(password)
    if not password or pool == 0:
        return 0.0
    return len(password) * math.log2(pool)


def longest_repeat_run(password: str) -> int:
    longest = 0
    current = 0
    previous = ""
    for ch in password:
        if ch == previous:
            current += 1
        else:
            current = 1
            previous = ch
        longest = max(longest, current)
    return longest


def has_sequence(password: str, minimum: int = 4) -> bool:
    lowered = password.lower()
    sequences = (
        "abcdefghijklmnopqrstuvwxyz",
        "0123456789",
    ) + KEYBOARD_ROWS
    for sequence in sequences:
        for index in range(len(sequence) - minimum + 1):
            chunk = sequence[index : index + minimum]
            if chunk in lowered or chunk[::-1] in lowered:
                return True
    return False


def deleet(password: str) -> str:
    return password.lower().translate(LEET_MAP)


def contains_dictionary_word(password: str) -> str:
    lowered = deleet(password)
    letters = re.sub(r"[^a-z]", "", lowered)
    for word in sorted(DICTIONARY_WORDS, key=len, reverse=True):
        if word in letters:
            return word
    return ""


def looks_like_date(password: str) -> bool:
    patterns = (
        r"\b(19|20)\d{2}\b",
        r"\b\d{2}[/.\-]\d{2}[/.\-]\d{2,4}\b",
        r"\b\d{8}\b",
    )
    return any(re.search(pattern, password) for pattern in patterns)


def repeated_block(password: str) -> bool:
    lowered = password.lower()
    for size in range(2, len(lowered) // 2 + 1):
        block = lowered[:size]
        repeats = len(lowered) // size
        if repeats >= 2 and block * repeats == lowered[: size * repeats]:
            if len(lowered) >= size * 2:
                return True
    return False


def check_password(
    password: str,
    policy: PasswordPolicy | None = None,
    personal_terms: Iterable[str] = (),
) -> PasswordReport:
    if not isinstance(password, str):
        raise ValidationError("password must be text")
    if len(password) > 1024:
        raise ValidationError("password exceeds the local check cap")
    active = (policy or PasswordPolicy()).validate()
    classes = character_classes(password)
    problems: list[str] = []
    suggestions: list[str] = []
    checks: dict[str, bool] = {}

    checks["minimum_length"] = len(password) >= active.minimum_length
    if not checks["minimum_length"]:
        problems.append(
            f"shorter than the {active.minimum_length} character minimum"
        )
        suggestions.append("use a longer passphrase of unrelated words")
    for name, required in (
        ("lowercase", active.require_lowercase),
        ("uppercase", active.require_uppercase),
        ("digit", active.require_digit),
        ("symbol", active.require_symbol),
    ):
        checks[name] = classes[name]
        if required and not classes[name]:
            problems.append(f"missing a {name} character")
    checks["repeat_run"] = longest_repeat_run(password) <= active.maximum_repeat_run
    if not checks["repeat_run"]:
        problems.append("contains a long run of one repeated character")
    checks["no_sequence"] = not has_sequence(password)
    if not checks["no_sequence"]:
        problems.append("contains a keyboard or alphabet sequence")
        suggestions.append("break sequences with unrelated words or symbols")
    lowered = password.lower()
    deleeted = deleet(password)
    checks["not_common"] = (
        lowered not in COMMON_PASSWORDS and deleeted not in COMMON_PASSWORDS
    )
    if active.forbid_common and not checks["not_common"]:
        problems.append("matches a notorious common password pattern")
    word = contains_dictionary_word(password)
    checks["no_single_dictionary_word"] = not (
        word and len(password) <= len(word) + 4
    )
    if word and len(password) <= len(word) + 4:
        problems.append("built from one dictionary word with small changes")
        suggestions.append("combine several unrelated words instead")
    checks["no_date"] = not looks_like_date(password)
    if not checks["no_date"]:
        problems.append("contains a date shaped number")
    checks["no_repeated_block"] = not repeated_block(password)
    if not checks["no_repeated_block"]:
        problems.append("repeats the same block of characters")
    if active.forbid_personal_terms:
        hits = [
            term
            for term in personal_terms
            if term and len(term) >= 3 and term.lower() in lowered
        ]
        checks["no_personal_terms"] = not hits
        if hits:
            problems.append("contains a personal term supplied for checking")
    entropy = entropy_bits(password)
    score = int(min(100, entropy))
    penalties = {
        "not_common": 45,
        "no_sequence": 15,
        "repeat_run": 10,
        "no_single_dictionary_word": 15,
        "no_date": 8,
        "no_repeated_block": 15,
        "minimum_length": 20,
    }
    for name, penalty in penalties.items():
        if not checks.get(name, True):
            score -= penalty
    if len(password) >= 16:
        score += 10
    if sum(1 for value in classes.values() if value) >= 4:
        score += 5
    score = max(0, min(100, score))
    if score >= 80:
        band = "strong"
    elif score >= 60:
        band = "good"
    elif score >= 40:
        band = "fair"
    elif score >= 20:
        band = "weak"
    else:
        band = "very weak"
    if not suggestions and score < 80:
        suggestions.append("length helps more than symbol tricks")
    return PasswordReport(
        length=len(password),
        score=score,
        band=band,
        entropy_bits=entropy,
        checks=checks,
        problems=problems,
        suggestions=suggestions,
        fingerprint=hashlib.sha256(password.encode("utf-8")).hexdigest()[:12],
    )


def passphrase_word_count(password: str) -> int:
    words = [part for part in re.split(r"[\s\-_]+", password.strip()) if part]
    return len(words)


def compare_passwords(passwords: Iterable[str]) -> list[dict[str, Any]]:
    """Rank candidate passwords without echoing any of them back."""
    reports = [check_password(item) for item in passwords]
    ranked = sorted(reports, key=lambda item: item.score, reverse=True)
    return [
        {
            "rank": index + 1,
            "fingerprint": report.fingerprint,
            "score": report.score,
            "band": report.band,
            "length": report.length,
            "problems": report.problems,
        }
        for index, report in enumerate(ranked)
    ]
