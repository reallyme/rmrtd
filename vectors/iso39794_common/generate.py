# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Independent common ASN.1 wire corpus from the ISO/ICAO schemas."""

from __future__ import annotations
import argparse
from functools import cache
import hashlib
import json
import os
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parent
SCHEMA_DIR_ENV = "RMRTD_ISO39794_SCHEMA_DIR"
DEFAULT_SCHEMA_DIR = ROOT.parents[1] / ".local" / "iso39794-schemas"


class SchemaInputError(Exception):
    """The supplied publisher file cannot be used for vector regeneration."""


@cache
def read_schema(vector_dir: Path, filename: str) -> str:
    manifest = json.loads((vector_dir / "schema_sources.json").read_text(encoding="utf-8"))
    source = next((row for row in manifest["sources"] if row["file"] == filename), None)
    if source is None:
        raise SchemaInputError(f"No pinned source for {filename}.")
    schema_dir = Path(os.environ.get(SCHEMA_DIR_ENV) or DEFAULT_SCHEMA_DIR)
    try:
        contents = (schema_dir / filename).read_bytes()
    except OSError:
        raise SchemaInputError(
            f"Supply {filename} from schema_sources.json in .local/iso39794-schemas "
            f"or set {SCHEMA_DIR_ENV}."
        ) from None
    # Publisher downloads are hashed before decoding or normalizing line endings.
    if hashlib.sha256(contents).hexdigest() != source["sha256"]:
        raise SchemaInputError(f"SHA-256 mismatch for {filename}.")
    try:
        return contents.decode("utf-8")
    except UnicodeDecodeError:
        raise SchemaInputError(f"Invalid UTF-8 in {filename}.") from None


def schema_sequences(text: str) -> dict[str, tuple[list[tuple[str, int, str]], bool]]:
    structures = {}
    declarations = r"(?m)^\s*(\w+)\s*::=\s*(?:\[APPLICATION \d+\]\s*)?SEQUENCE\s*\{([^}]+)\}"
    for name, body_text in re.findall(declarations, text):
        fields = []
        for line in body_text.splitlines():
            field = re.match(r"\s*(\w+)\s*\[(\d+)\]\s*(.+?)(,)?\s*$", line)
            if field:
                field_name, tag, field_type, _ = field.groups()
                fields.append((field_name, int(tag), " ".join(field_type.rstrip(",").split())))
        structures[name] = (fields, "..." in body_text)
    return structures


def schema_enums(text: str) -> dict[str, dict[int, str]]:
    declarations = re.findall(r"(\w+)\s*::=\s*ENUMERATED\s*\{([^}]+)\}", text)
    return {
        name: {int(code): label for label, code in re.findall(r"(\w+)\s*\((\d+)\)", body_text)}
        for name, body_text in declarations
    }


def tlv(tag, body):
    n = len(body)
    w = (n.bit_length() + 7) // 8
    return (
        bytes.fromhex(tag)
        + (bytes([n]) if n < 128 else bytes([128 + w]) + n.to_bytes(w, "big"))
        + body
    )


def number(n):
    width = max(1, (n.bit_length() + 8) // 8)
    raw = n.to_bytes(width, "big", signed=True)
    while len(raw) > 1 and ((raw[0] == 0 and raw[1] < 128) or (raw[0] == 255 and raw[1] >= 128)):
        raw = raw[1:]
    return raw


def ctx(n, body, constructed=False):
    first = 0xA0 if constructed else 0x80
    if n < 31:
        tag = bytes([first + n])
    else:
        tail = bytearray([n & 127])
        n >>= 7
        while n:
            tail.insert(0, 128 | (n & 127))
            n >>= 7
        tag = bytes([first | 31]) + tail
    return tlv(tag.hex(), body)


def integer(n, value):
    return ctx(n, number(value))


def sequence(*fields):
    return tlv("30", b"".join(fields))


def body(raw):
    first = raw[1]
    start = 2 if first < 128 else 2 + (first & 127)
    return raw[start:]


def version(generation=3, year=2019, extra=()):
    return sequence(integer(0, generation), integer(1, year), *extra)


def registry(org=257, id=1, extra=()):
    return sequence(integer(0, org), integer(1, id), *extra)


def date(parts=None):
    parts = {0: 2024, 1: 2, 2: 29, 3: 0, 4: 0, 5: 0, 6: 0} if parts is None else parts
    return sequence(*(integer(n, value) for n, value in parts.items()))


def choice(code=0, extension=False, extra=()):
    return ctx(1, integer(0, code) + b"".join(extra), True) if extension else integer(0, code)


def scored(score=100, error=False, extension=False, extra=()):
    value = ctx(1, choice(0, extension), True) if error else integer(0, score)
    return sequence(ctx(0, body(registry()), True), ctx(1, value, True), *extra)


def extended(data=b"public synthetic extension"):
    return sequence(ctx(0, body(registry()), True), ctx(1, data))


def pad(profile="iso", full=True):
    ext = profile == "emrtd"
    if not full:
        return sequence()
    return sequence(
        ctx(0, choice(0, ext), True),
        ctx(1, scored(extension=ext), True),
        ctx(2, extended(), True),
        ctx(3, choice(1, ext), True),
        ctx(4, choice(3, ext), True),
        integer(5, 0),
        ctx(6, choice(2, ext), True),
        ctx(7, b"public synthetic parameters"),
        ctx(8, tlv("04", b"public synthetic challenge"), True),
        ctx(9, body(date()), True),
    )


def build():
    rows = []

    def add(id, kind, raw, reason="accept", profile="iso"):
        rows.append(dict(id=id, kind=kind, profile=profile, input_hex=raw.hex(), reason=reason))

    for g in [0, 2, 3, 4, 65535, 65536, -1]:
        add(
            f"version_generation_{str(g).replace('-', 'minus')}",
            "version",
            version(g),
            "accept"
            if g == 3
            else "unsupported_version"
            if 3 < g <= 65535
            else "integer"
            if g < 0
            else "range",
        )
    for y in [0, 2018, 2019, 2026, 9999, 10000, -1]:
        add(
            f"version_year_{str(y).replace('-', 'minus')}",
            "version",
            version(year=y),
            "accept" if 2019 <= y <= 9999 else "integer" if y < 0 else "range",
        )
    for n in [0, 1, 255, 256, 65535, 65536, -1]:
        for field in ["organization", "id"]:
            add(
                f"registry_{field}_{str(n).replace('-', 'minus')}",
                "registry",
                registry(org=n) if field == "organization" else registry(id=n),
                "accept" if 1 <= n <= 65535 else "integer" if n < 0 else "range",
            )
    for field, low, high in [
        (1, 1, 12),
        (2, 1, 31),
        (3, 0, 23),
        (4, 0, 59),
        (5, 0, 59),
        (6, 0, 999),
    ]:
        for n in range(256 if field != 6 else 1002):
            parts = {0: 2024, field: n}
            add(f"date_{field}_{n}", "date", date(parts), "accept" if low <= n <= high else "range")
    for y, m, d, ok in [
        (0, 2, 29, True),
        (1900, 2, 29, False),
        (2000, 2, 29, True),
        (2023, 2, 29, False),
        (2024, 2, 29, True),
        (2024, 4, 31, False),
        (9999, 12, 31, True),
    ]:
        add(
            f"calendar_{y}_{m}_{d}",
            "date",
            date({0: y, 1: m, 2: d}),
            "accept" if ok else "calendar",
        )
    add("date_year_only", "date", date({0: 0}))
    add("date_gap", "date", date({0: 2024, 2: 31, 6: 0}))
    add("date_missing_year", "date", date({1: 2}), "missing_field")
    for kind in ["quality", "pad_score"]:
        for score in range(256):
            add(f"{kind}_{score}", kind, scored(score), "accept" if score <= 100 else "range")
        for profile in ["iso", "emrtd"]:
            for ext in [False, True]:
                add(
                    f"{kind}_error_{profile}_{int(ext)}",
                    kind,
                    scored(error=True, extension=ext),
                    "profile" if profile == "emrtd" and not ext else "accept",
                    profile,
                )
    for domain, maximum in [
        ("error", 0),
        ("decision", 2),
        ("context", 2),
        ("supervision", 4),
        ("criteria", 2),
    ]:
        for n in range(256):
            for ext in [False, True]:
                add(
                    f"choice_{domain}_{int(ext)}_{n}",
                    "choice_" + domain,
                    choice(n, ext),
                    "accept" if n <= maximum else "enum_code",
                )
        add(f"choice_{domain}_emrtd_direct", "choice_" + domain, choice(0), "profile", "emrtd")
        add(f"choice_{domain}_emrtd_fallback", "choice_" + domain, choice(0, True), profile="emrtd")
        add(f"choice_{domain}_future", "choice_" + domain, ctx(2, b"future"), "choice")
        add(
            f"choice_{domain}_future_emrtd",
            "choice_" + domain,
            ctx(2, b"future"),
            "profile",
            "emrtd",
        )
        add(
            f"choice_{domain}_fallback_future_enum",
            "choice_" + domain,
            choice(0, True, [integer(1, 99)]),
        )
        add(
            f"choice_{domain}_missing_fallback",
            "choice_" + domain,
            ctx(1, integer(2, 1), True),
            "missing_field",
        )
        add(f"choice_{domain}_both", "choice_" + domain, choice() + choice(0, True), "der")
    for profile in ["iso", "emrtd"]:
        add("pad_full_" + profile, "pad", pad(profile), profile=profile)
        add("pad_empty_" + profile, "pad", pad(profile, False), profile=profile)
    for n in range(256):
        add(f"pad_risk_{n}", "pad", sequence(integer(5, n)), "accept" if n <= 100 else "range")
    add(
        "pad_empty_presence",
        "pad",
        sequence(ctx(1, b"", True), ctx(2, b"", True), ctx(7, b""), ctx(8, b"", True)),
    )
    add("pad_present_zero", "pad", sequence(integer(5, 0)))
    for kind, encoded in [
        ("registry", registry()),
        ("quality", scored()),
        ("pad_score", scored()),
        ("extended", extended()),
        ("pad", pad()),
    ]:
        for count in [0, 1, 2, 32, 33]:
            add(
                f"{kind}_list_{count}",
                kind + "_list",
                sequence(*[encoded] * count),
                "accept" if count <= 32 else "list_limit",
            )
        add(kind + "_list_unwrapped", kind + "_list", encoded, "tag")
    add("extended_empty", "extended", extended(b""))
    add("extended_limit", "extended", extended(bytes(4096)))
    add("extended_oversize", "extended", extended(bytes(4097)), "octet_limit")
    for count in [3, 4]:
        add(
            f"pad_octet_aggregate_{count}",
            "pad",
            sequence(
                ctx(7, bytes(4096)),
                ctx(8, b"".join(tlv("04", bytes(4096)) for _ in range(count)), True),
            ),
            "accept" if count == 3 else "octet_limit",
        )
    extras = [ctx(2 + i, b"x") for i in range(30)]
    add("version_extensions_limit", "version", version(extra=extras))
    add(
        "version_extensions_excess",
        "version",
        version(extra=extras + [ctx(32, b"x")]),
        "list_limit",
    )
    for kind, fields in [
        ("version", [integer(0, 3), integer(1, 2019)]),
        ("registry", [integer(0, 257), integer(1, 1)]),
        ("date", [integer(0, 2024), integer(1, 2)]),
        ("quality", [ctx(0, body(registry()), True), ctx(1, integer(0, 100), True)]),
        ("pad_score", [ctx(0, body(registry()), True), ctx(1, integer(0, 100), True)]),
        ("extended", [ctx(0, body(registry()), True), ctx(1, b"data")]),
    ]:
        for i in range(len(fields)):
            add(
                f"{kind}_missing_{i}",
                kind,
                sequence(*(fields[:i] + fields[i + 1 :])),
                "accept" if kind == "date" and i == 1 else "missing_field",
            )
        add(kind + "_duplicate", kind, sequence(*fields, fields[-1]), "duplicate_field")
        add(kind + "_reordered", kind, sequence(*reversed(fields)), "field_order")
        add(
            kind + "_unknown",
            kind,
            sequence(*fields, ctx(12, b"opaque")),
            "accept" if kind in ["version", "quality", "pad_score"] else "unknown_field",
        )
        add(
            kind + "_unknown_before_root",
            kind,
            sequence(ctx(12, b"x"), *fields),
            "field_order" if kind in ["version", "quality", "pad_score"] else "unknown_field",
        )
        for length in range(len(sequence(*fields))):
            add(f"{kind}_prefix_{length}", kind, sequence(*fields)[:length], "der")
        add(kind + "_suffix", kind, sequence(*fields) + b"\0", "der")
        add(kind + "_indefinite", kind, b"\x30\x80" + b"".join(fields) + b"\0\0", "der")
    for payload in [b"", b"\0\1", b"\xff", b"\xff\xff"]:
        add(
            "registry_bad_integer_" + (payload.hex() or "empty"),
            "registry",
            sequence(ctx(0, payload), integer(1, 1)),
            "integer",
        )
    add(
        "registry_wrong_form",
        "registry",
        sequence(ctx(0, integer(0, 1), True), integer(1, 1)),
        "tag",
    )
    add("registry_wrong_class", "registry", sequence(tlv("40", b"\1"), integer(1, 1)), "tag")
    add(
        "quality_empty_union",
        "quality",
        sequence(ctx(0, body(registry()), True), ctx(1, b"", True)),
        "der",
    )
    add(
        "quality_two_union_members",
        "quality",
        sequence(
            ctx(0, body(registry()), True), ctx(1, integer(0, 1) + ctx(1, choice(), True), True)
        ),
        "der",
    )
    add("pad_wrong_challenge_type", "pad", sequence(ctx(8, tlv("02", b"\1"), True)), "tag")
    add("pad_duplicate_risk", "pad", sequence(integer(5, 0), integer(5, 1)), "duplicate_field")
    future = integer(0, 1)
    for _ in range(14):
        future = ctx(12, future, True)
    add("recursive_unknown_limit", "version", version(extra=[future]), "der")
    large_scored = scored(extra=[ctx(n, b"x") for n in [2, 3, 4]])
    add(
        "aggregate_item_limit",
        "pad",
        sequence(ctx(1, large_scored * 32, True), ctx(8, tlv("04", b"x"), True)),
        "list_limit",
    )
    add("pad_unknown_decision", "pad", sequence(ctx(0, ctx(2, b"future"), True)), "choice")
    add(
        "pad_unknown_decision_emrtd",
        "pad",
        sequence(ctx(0, ctx(2, b"future"), True)),
        "profile",
        "emrtd",
    )
    return dict(schema_version=1, data_class="public_synthetic_iso39794_common", cases=rows)


def artifacts():
    c = build()
    return {
        "cases.json": (json.dumps(c, indent=2) + "\n").encode(),
        "version.der": version(),
        "quality_error.der": scored(error=True, extension=True),
        "pad_iso.der": pad(),
        "pad_emrtd.der": pad("emrtd"),
    }


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--check", action="store_true")
    a = p.parse_args()
    files = artifacts()
    files["SHA256SUMS"] = "".join(
        f"{hashlib.sha256(v).hexdigest()}  {k}\n" for k, v in files.items()
    ).encode()
    if a.check:
        if any(not (ROOT / k).is_file() or (ROOT / k).read_bytes() != v for k, v in files.items()):
            raise SystemExit("COMMON_VECTORS_DIFFER")
        print("COMMON_VECTORS_MATCH")
    else:
        for k, v in files.items():
            (ROOT / k).write_bytes(v)
        print("COMMON_VECTORS_WRITTEN")


if __name__ == "__main__":
    main()
