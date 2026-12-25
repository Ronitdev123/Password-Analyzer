"""Password analysis engine. Runs in the browser with Pyodide; no I/O, no logging."""
import json
import math
import re
from collections import Counter

COMMON = set("""password passw0rd 123456 12345678 123456789 1234567890 qwerty abc123
111111 123123 admin letmein welcome monkey dragon football baseball iloveyou trustno1
sunshine princess master shadow superman michael jennifer 000000 qwerty123 1q2w3e4r""".split())
WORDS = COMMON | set("""pass word love hello secret summer winter spring autumn login
access root user test guest changeme computer internet soccer hockey batman starwars
pokemon freedom whatever charlie jordan hunter killer pepper ginger cookie flower
orange banana purple silver golden tiger eagle angel money ninja mustang""".split())
LEET = {"@": "a", "4": "a", "3": "e", "0": "o", "1": "i", "!": "i", "$": "s", "5": "s", "7": "t"}
ROWS = ["`1234567890-=", "!@#$%^&*()", "qwertyuiop", "asdfghjkl", "zxcvbnm",
        "1qaz", "2wsx", "3edc", "4rfv", "5tgb", "6yhn", "7ujm"]


def runs(text, sources, minimum):
    """Spans of at least `minimum` characters that appear in any source string."""
    spans, i = [], 0
    while i < len(text):
        j = i + 1
        while j < len(text) and any(text[i:j + 1] in s for s in sources):
            j += 1
        if j - i >= minimum:
            spans.append((i, j))
            i = j
        else:
            i += 1
    return spans


def find_patterns(pw):
    low = "".join(c.lower()[0] for c in pw)
    found = []  # (start, end, kind, estimated_bits)
    for m in re.finditer(r"(.)\1{2,}|(.{2,}?)\2+", low):
        unit = m.group(2) or m.group(1)
        found.append((m.start(), m.end(), "repeat", len(unit) * 4 + 3))
    seqs = ["abcdefghijklmnopqrstuvwxyz", "01234567890"]
    for a, b in runs(low, seqs + [s[::-1] for s in seqs], 3):
        found.append((a, b, "sequence", 7))
    for a, b in runs(low, ROWS + [r[::-1] for r in ROWS], 4):
        found.append((a, b, "keyboard", 9))
    variants = {low: False}
    for one in ("i", "l"):
        table = str.maketrans({**LEET, "1": one})
        variants.setdefault(low.translate(table), True)
    for text, is_leet in variants.items():
        for word in WORDS:
            if len(word) < 4:
                continue
            for m in re.finditer(re.escape(word), text):
                leet = is_leet and low[m.start():m.end()] != word
                found.append((m.start(), m.end(), "leet" if leet else "dictionary", 12 if leet else 10))
    date_re = (r"(?:19|20)\d\d|\d{1,2}[/.\-]\d{1,2}[/.\-]\d{2,4}|"
               r"(?:0[1-9]|[12]\d|3[01])(?:0[1-9]|1[0-2])\d\d|"
               r"(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d\d")
    for m in re.finditer(date_re, pw):
        found.append((m.start(), m.end(), "date", 9 if m.end() - m.start() == 4 else 15))
    return low, variants, found


def humanize(seconds):
    if seconds < 1:
        return "under a second"
    if seconds > 31557600 * 1e9:
        return "over a billion years"
    for name, size in (("years", 31557600), ("days", 86400), ("hours", 3600), ("minutes", 60)):
        if seconds >= size:
            return f"{seconds / size:,.0f} {name}"
    return f"{seconds:.0f} seconds"


def analyze(pw):
    n = len(pw)
    pool = sum(size for pattern, size in (
        (r"[a-z]", 26), (r"[A-Z]", 26), (r"[0-9]", 10),
        (r"[ -/:-@\[-`{-~]", 33), (r"[^\x00-\x7f]", 100)) if re.search(pattern, pw))
    per_char = math.log2(pool) if pool else 0
    pool_bits = n * per_char
    shannon = -sum(c / n * math.log2(c / n) for c in Counter(pw).values()) if n else 0

    low, variants, found = find_patterns(pw)
    covered, effective = set(), pool_bits
    for start, end, _, bits in sorted(found, key=lambda f: f[0] - f[1]):
        span = set(range(start, end))
        if not span & covered:
            covered |= span
            effective -= max(0, (end - start) * per_char - bits)
    common = any(v in COMMON or re.sub(r"[\d\W_]+$", "", v) in COMMON for v in variants)
    if common:
        effective = min(effective, 10)

    score = min(100, round(effective * 1.25))
    if n < 8:
        score = min(score, 25)
    elif n < 12:
        score = min(score, 55)
    if common:
        score = min(score, 10)
    rating = ["Very weak", "Weak", "Fair", "Strong", "Very strong"][min(4, score // 20)]

    kinds = {f[2] for f in found}
    checks = [
        ("At least 12 characters", n >= 12, "Use 12 or more characters."),
        ("At least 16 characters", n >= 16, "16 or more is better. Try a random passphrase."),
        ("Not a common password", bool(n) and not common, "Replace it: this is on common-password lists."),
        ("No repeated characters or blocks", "repeat" not in kinds, "Remove repeats such as aaa or abab."),
        ("No sequences", "sequence" not in kinds, "Avoid runs such as abc or 123."),
        ("No keyboard walks", "keyboard" not in kinds, "Avoid key patterns such as qwerty or 1qaz."),
        ("No dictionary words", "dictionary" not in kinds, "Avoid familiar words; pick random ones."),
        ("No disguised (leetspeak) words", "leet" not in kinds, "Swaps like @ for a are easy to guess."),
        ("No dates or years", "date" not in kinds, "Remove birthdays, years and dates."),
    ]
    guesses = 2 ** max(0, min(effective, 1000) - 1)
    return {
        "score": score if n else 0,
        "rating": rating if n else "Waiting for input",
        "metrics": {
            "Length": n,
            "Character pool": pool,
            "Pool entropy (bits)": round(pool_bits, 1),
            "Shannon entropy (bits)": round(shannon * n, 1),
            "Adjusted estimate (bits)": round(effective, 1),
        },
        "crack": {
            "Offline, fast hash (10 billion/s)": humanize(guesses / 1e10),
            "Offline, slow hash (10,000/s)": humanize(guesses / 1e4),
            "Online, throttled (100/hour)": humanize(guesses / (100 / 3600)),
        } if n else {},
        "checks": [{"label": label, "pass": bool(n) and ok} for label, ok, _ in checks],
        "suggestions": [tip for _, ok, tip in checks if not ok] if n else [],
    }


def analyze_json(pw):
    return json.dumps(analyze(pw))
