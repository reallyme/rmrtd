# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Independent synthetic DER built from the retained ISO and ICAO face schemas."""

from __future__ import annotations
import argparse, hashlib, importlib.util, json, re
from pathlib import Path

ROOT = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("common_wire", ROOT.parent / "iso39794_common/generate.py")
common = importlib.util.module_from_spec(spec)
spec.loader.exec_module(common)
ctx, integer, sequence, body = common.ctx, common.integer, common.sequence, common.body
MAP = {
    "data": "FaceImageDataBlock",
    "representation": "RepresentationBlock",
    "image_2d": "ImageRepresentation2DBlock",
    "information": "ImageInformation2DBlock",
    "capture_2d": "CaptureDevice2DBlock",
    "capture": "CaptureDeviceBlock",
    "spectral": "CaptureDeviceSpectral2DBlock",
    "identity": "IdentityMetadataBlock",
    "expression": "ExpressionBlock",
    "properties": "PropertiesBlock",
    "processing": "PostAcquisitionProcessingBlock",
    "pose": "PoseAngleBlock",
    "angle": "AngleDataBlock",
    "size": "ImageSizeBlock",
    "measurements": "ImageFaceMeasurementsBlock",
    "colour": "ReferenceColourMappingBlock",
    "colour_entry": "ReferenceColourDefinitionAndValueBlock",
    "coordinate_2d": "CoordinateCartesian2DUnsignedShortBlock",
    "coordinate_3d": "CoordinateCartesian3DUnsignedShortBlock",
    "texture": "CoordinateTextureImageBlock",
    "landmark": "LandmarkBlock",
}
DOMAINS = {
    "gender": ("Gender", 3, 2),
    "eye": ("EyeColour", 9, 4),
    "hair": ("HairColour", 9, 3),
    "technology": ("CaptureDeviceTechnologyId2D", 6, 2),
    "format": ("ImageDataFormat", 7, 2),
    "kind": ("FaceImageKind2D", 1, 0),
    "lossy": ("LossyTransformationAttempts", 3, 1),
    "space": ("ImageColourSpace", 6, 2),
    "mpeg": ("MPEG4FeaturePoint", 87, 0),
    "name": ("AnthropometricLandmarkName", 60, 0),
    "point_name": ("AnthropometricLandmarkPointName", 36, 0),
    "point_id": ("AnthropometricLandmarkPointId", 62, 0),
}
COMMON = {
    "VersionBlock": lambda: common.version(),
    "CaptureDateTimeBlock": lambda: common.date(),
    "RegistryIdBlock": lambda: common.registry(),
    "CertificationIdBlocks": lambda: sequence(common.registry()),
    "QualityBlocks": lambda: sequence(common.scored()),
    "PADDataBlock": lambda: common.pad("emrtd"),
}
TEXT = (ROOT / "iso_face.asn").read_text()
SCHEMAS = {}
for match in re.finditer(r"(?m)^\s*(\w+)\s*::=\s*(?:\[APPLICATION \d+\]\s*)?SEQUENCE\s*\{([^}]+)\}", TEXT):
    rows = []
    for line in match[2].splitlines():
        f = re.match(r"\s*(\w+)\s*\[(\d+)\]\s*(.+?)(,)?\s*$", line)
        if f:
            rows.append((f[1], int(f[2]), f[3].rstrip(",")))
    SCHEMAS[match[1]] = (rows, "..." in match[2])
SCHEMAS["CoordinateCartesian2DUnsignedShortBlock"] = (
    [("x", 0, "INTEGER (0..65535)"), ("y", 1, "INTEGER (0..65535)")],
    False,
)
SCHEMAS["CoordinateCartesian3DUnsignedShortBlock"] = (
    SCHEMAS["CoordinateCartesian2DUnsignedShortBlock"][0] + [("z", 2, "INTEGER (0..65535)")],
    False,
)
JPEG = (ROOT.parent / "positive/displayed_rgb.jpg").read_bytes()


def enum(domain, n=None, ext=False, extras=()):
    name, maximum, default = DOMAINS[domain]
    n = default if n is None else n
    if ext:
        return ctx(1, (b"" if domain == "format" else integer(0, n)) + b"".join(extras), True)
    return integer(0, n)


def choice(kind, branch=0, profile="iso", full=False):
    if kind == "landmark_kind":
        return ctx(0, ctx(0, enum("mpeg", ext=profile != "iso"), True), True)
    if kind == "anthropometric":
        return ctx(
            0, ctx(branch, enum(["name", "point_name", "point_id"][branch], ext=profile != "iso"), True), True
        )
    if kind == "landmark_coordinates":
        return ctx(
            0,
            ctx(branch, body(sample(["coordinate_2d", "texture", "coordinate_3d"][branch], profile)), True),
            True,
        )
    if kind == "image_representation":
        return ctx(0, ctx(0, body(sample("image_2d", profile, full)), True), True)
    raise ValueError("UNKNOWN_SYNTHETIC_CHOICE")


def value(name, type, profile, full):
    type = type.replace(" OPTIONAL", "")
    if type in COMMON:
        if type == "PADDataBlock":
            return common.pad("iso" if profile == "iso" else "emrtd")
        return COMMON[type]()
    if type in [v[0] for v in DOMAINS.values()]:
        return enum(
            next(k for k, v in DOMAINS.items() if v[0] == type),
            ext=profile != "iso" and type != "ImageDataFormat",
        )
    if type in ["LandmarkKind", "LandmarkCoordinates", "ImageRepresentation"]:
        return choice(
            {
                "LandmarkKind": "landmark_kind",
                "LandmarkCoordinates": "landmark_coordinates",
                "ImageRepresentation": "image_representation",
            }[type],
            profile=profile,
            full=full,
        )
    if type == "OCTET STRING":
        return common.tlv("04", JPEG if name == "representationData2D" else b"public synthetic colour")
    if type == "BOOLEAN":
        return common.tlv("01", b"\0")
    if type == "AngleValue":
        return common.tlv("02", common.number(-15))
    if type == "AngleUncertainty":
        return common.tlv("02", common.number(0))
    if type in [
        "ImageSize",
        "SubjectHeight",
        "CameraToSubjectDistance",
        "SensorDiagonal",
        "LensFocalLength",
    ] or type.startswith("INTEGER"):
        return common.tlv("02", common.number(2 if name in ["width", "height"] else 1))
    if type.endswith("Blocks"):
        element = {
            "RepresentationBlocks": "representation",
            "LandmarkBlocks": "landmark",
            "ReferenceColourDefinitionAndValueBlocks": "colour_entry",
        }[type]
        return sequence(sample(element, profile, full))
    if type in SCHEMAS:
        return sample(next(k for k, v in MAP.items() if v == type), profile, full)
    raise ValueError(type)


def fields(kind, profile="iso", full=False):
    out = []
    for name, n, type in SCHEMAS[MAP[kind]][0]:
        if not full and "OPTIONAL" in type:
            continue
        raw = value(name, type, profile, full)
        explicit = type.replace(" OPTIONAL", "") in [v[0] for v in DOMAINS.values()] or type.replace(
            " OPTIONAL", ""
        ) in ["LandmarkKind", "LandmarkCoordinates", "ImageRepresentation"]
        constructed = explicit or raw[:1] == b"0"
        out.append(ctx(n, raw if explicit else body(raw), constructed))
    return out


def sample(kind, profile="iso", full=False):
    if kind in MAP:
        return common.tlv("65" if kind == "data" else "30", b"".join(fields(kind, profile, full)))
    if kind.startswith("enum_"):
        return enum(kind[5:], ext=profile != "iso" and kind != "enum_format")
    if kind in ["landmark_kind", "anthropometric", "landmark_coordinates", "image_representation"]:
        return choice(kind, profile=profile)
    element = {
        "representation_list": "representation",
        "landmark_list": "landmark",
        "coordinate_list": "coordinate_2d",
        "colour_list": "colour_entry",
    }[kind]
    return sequence(sample(element, profile, full))


def representation(profile="iso", fmt=2, picture=JPEG, size=(2, 2), landmark=None, identifier=0):
    info = sequence(ctx(0, enum("format", fmt), True), ctx(7, integer(0, size[0]) + integer(1, size[1]), True))
    image = sequence(ctx(0, picture), ctx(1, body(info), True))
    selected = ctx(0, ctx(0, body(image), True), True)
    fs = [integer(0, identifier), ctx(1, selected, True)]
    if landmark is not None:
        fs.append(ctx(9, landmark, True))
    return sequence(*fs)


def build():
    rows = []

    def add(id, kind, raw, reason="accept", profile="iso"):
        rows.append(dict(id=id, kind=kind, profile=profile, input_hex=raw.hex(), reason=reason))

    for kind in MAP:
        for profile in ["iso", "emrtd", "additional"]:
            for full in [False, True]:
                add(f"{kind}_{profile}_{int(full)}", kind, sample(kind, profile, full), profile=profile)
        fs = fields(kind)
        full = fields(kind, full=True)
        encoded = sample(kind, full=True)
        extensible = SCHEMAS[MAP[kind]][1]
        for i, (name, n, t) in enumerate(SCHEMAS[MAP[kind]][0]):
            if "OPTIONAL" not in t:
                remaining = [f for f in fs if f[0] & 31 != n]
                add(
                    f"{kind}_missing_{n}",
                    kind,
                    common.tlv("65" if kind == "data" else "30", b"".join(remaining)),
                    "common_missing_field",
                )
        if full:
            tag = "65" if kind == "data" else "30"
            add(
                kind + "_duplicate",
                kind,
                common.tlv(tag, b"".join(full + [full[-1]])),
                "common_duplicate_field",
            )
            if len(full) > 1:
                add(kind + "_reordered", kind, common.tlv(tag, b"".join(reversed(full))), "common_field_order")
            add(
                kind + "_unknown",
                kind,
                common.tlv(tag, b"".join(fs + [ctx(30, b"opaque")])),
                "accept" if extensible else "common_unknown_field",
            )
            add(
                kind + "_wrong_form",
                kind,
                common.tlv(tag, bytes([full[0][0] ^ 32]) + full[0][1:] + b"".join(full[1:])),
                "common_der" if full[0][0] & 32 == 0 else "common_tag",
            )
        for n in range(len(encoded)):
            add(f"{kind}_prefix_{n}", kind, encoded[:n], "common_der")
        add(kind + "_suffix", kind, encoded + b"\0", "common_der")
    for kind in ["spectral", "expression", "properties", "processing"]:
        for byte in range(256):
            add(
                f"{kind}_boolean_{byte}",
                kind,
                sequence(ctx(0, bytes([byte]))),
                "accept" if byte in [0, 255] else "boolean",
            )
        for _, n, _ in SCHEMAS[MAP[kind]][0]:
            for raw in [b"\0", b"\xff", b"", b"\0\0"]:
                add(
                    f"{kind}_flag_{n}_{raw.hex() or 'empty'}",
                    kind,
                    sequence(ctx(n, raw)),
                    "accept" if len(raw) == 1 else "boolean",
                )
    for domain, (_, maximum, _) in DOMAINS.items():
        for n in range(256):
            for ext in [False] if domain == "format" else [False, True]:
                add(
                    f"enum_{domain}_{int(ext)}_{n}",
                    "enum_" + domain,
                    enum(domain, n, ext),
                    "accept" if n <= maximum else "enum_code",
                )
        for profile in ["emrtd", "additional"]:
            for n in dict.fromkeys([0, 1, 2, 3, 4, 5, maximum, maximum + 1]):
                ext = domain != "format"
                reason = (
                    "enum_code"
                    if n > maximum
                    else "profile"
                    if profile == "emrtd"
                    and (
                        domain == "gender"
                        and n == 0
                        or domain == "format"
                        and n not in [2, 3, 4]
                        or domain == "kind"
                        and n != 0
                    )
                    else "accept"
                )
                add(f"enum_{domain}_{profile}_{n}", "enum_" + domain, enum(domain, n, ext), reason, profile)
        add(f"enum_{domain}_future", "enum_" + domain, ctx(2, b"x"), "common_choice")
        add(f"enum_{domain}_extension", "enum_" + domain, enum(domain, ext=True, extras=[integer(1, 99)]))
    for n in range(-190, 191):
        add(
            f"angle_value_{str(n).replace('-', 'minus')}",
            "angle",
            sequence(integer(0, n)),
            "accept" if -180 <= n <= 180 else "range",
        )
    for n in range(191):
        add(
            f"angle_uncertainty_{n}",
            "angle",
            sequence(integer(0, 0), integer(1, n)),
            "accept" if n <= 180 else "range",
        )
    for kind in ["coordinate_2d", "coordinate_3d", "texture", "size"]:
        for n in [-1, 0, 1, 255, 256, 8192, 8193, 65535, 65536]:
            v = fields(kind)
            v[0] = integer(0, n)
            reason = (
                "common_integer"
                if n < 0
                else "range"
                if kind != "texture" and n > 65535
                else "dimension_limit"
                if kind == "size" and n > 8192
                else "accept"
            )
            add(f"{kind}_x_{str(n).replace('-', 'minus')}", kind, sequence(*v), reason)
    for n in [2**32, 2**63, 2**64, 2**127, 2**1000]:
        add(f"texture_wide_{n.bit_length()}", "texture", sequence(integer(0, n), integer(1, n)))
    for kind in ["landmark_coordinates", "anthropometric"]:
        for branch in range(3):
            for profile in ["iso", "emrtd"]:
                add(f"{kind}_{branch}_{profile}", kind, choice(kind, branch, profile), profile=profile)
    for kind in ["landmark_kind", "anthropometric", "landmark_coordinates", "image_representation"]:
        for profile in ["iso", "emrtd"]:
            add(
                f"{kind}_opaque_{profile}",
                kind,
                ctx(1, ctx(9, b"opaque"), True),
                "profile" if kind == "image_representation" and profile == "emrtd" else "accept",
                profile,
            )
            add(f"{kind}_undeclared_{profile}", kind, ctx(2, b"x"), "common_choice", profile)
    add(
        "image_3d_rejected",
        "image_representation",
        ctx(0, ctx(1, b"", True), True),
        "unsupported_representation",
    )
    for kind, element in [
        ("representation_list", "representation"),
        ("landmark_list", "landmark"),
        ("coordinate_list", "coordinate_2d"),
        ("colour_list", "colour_entry"),
    ]:
        for count in [0, 1, 2, 16, 17, 128, 129]:
            raw = sequence(*[sample(element)] * count)
            reason = (
                "common_list_limit"
                if count > (16 if element == "representation" else 128)
                else "representation_count"
                if kind == "representation_list" and count == 0
                else "accept"
            )
            add(f"{kind}_{count}", kind, raw, reason)
    for profile in ["iso", "emrtd"]:
        reps = sequence(sample("representation", profile), sample("representation", profile))
        raw = common.tlv("65", ctx(0, body(common.version()), True) + ctx(1, body(reps), True))
        add(
            "record_duplicate_ids_" + profile,
            "data",
            raw,
            "representation_count" if profile == "emrtd" else "duplicate_representation",
            profile,
        )

    # Exercise ICAO primary-image constraints through the whole record, so a
    # nested choice cannot bypass the restrictions on the first BIT instance.
    def primary_record(representations):
        return common.tlv("65", ctx(0, body(common.version()), True) + ctx(1, b"".join(representations), True))

    add("primary_profile_empty", "data", primary_record([]), "representation_count", "emrtd")
    add(
        "primary_profile_two",
        "data",
        primary_record([representation("emrtd", identifier=n) for n in [1, 2]]),
        "representation_count",
        "emrtd",
    )
    for label, reason in [
        ("unknown_gender", "profile"),
        ("png", "profile"),
        ("non_mrtd_kind", "profile"),
        ("opaque_image", "profile"),
    ]:
        rep_fields = fields("representation", "emrtd")
        if label == "unknown_gender":
            rep_fields.append(ctx(8, ctx(0, enum("gender", 0, True), True), True))
        elif label == "opaque_image":
            rep_fields[1] = ctx(1, ctx(1, ctx(9, b"opaque"), True), True)
        else:
            information = fields("information", "emrtd")
            if label == "png":
                information[0] = ctx(0, enum("format", 5), True)
            else:
                information.append(ctx(1, enum("kind", 1, True), True))
            image = sequence(ctx(0, JPEG), ctx(1, b"".join(information), True))
            rep_fields[1] = ctx(1, ctx(0, ctx(0, body(image), True), True), True)
        add("primary_profile_" + label, "data", primary_record([sequence(*rep_fields)]), reason, "emrtd")
    add("enum_format_empty_extension", "enum_format", enum("format", ext=True))
    for branch in range(3):
        for profile in ["iso", "emrtd"]:
            selected = choice("anthropometric", branch, profile)
            kind_choice = ctx(0, ctx(1, selected, True), True)
            add(f"kind_anthropometric_{branch}_{profile}", "landmark_kind", kind_choice, profile=profile)
            add(
                f"landmark_anthropometric_{branch}_{profile}",
                "landmark",
                sequence(ctx(0, kind_choice, True)),
                profile=profile,
            )
    for n in [1, 2, 2**64]:
        coordinate = ctx(0, ctx(1, body(sequence(integer(0, n), integer(1, 1))), True), True)
        landmark = sequence(ctx(0, choice("landmark_kind"), True), ctx(1, coordinate, True))
        add(
            f"texture_bound_{n.bit_length()}_{n % 10}",
            "representation",
            representation(landmark=landmark),
            "accept" if n < 2 else "coordinate_bounds",
        )
    add("image_header_size_mismatch", "representation", representation(size=(3, 2)))
    add(
        "image_encoding_mismatch",
        "representation",
        representation(picture=bytes.fromhex("ff4fff51") + bytes(12)),
        "image_encoding",
    )
    for profile in ["iso", "additional", "emrtd"]:
        add(
            "png_" + profile,
            "representation",
            representation(fmt=5, picture=b"\x89PNG\r\n\x1a\n" + bytes(8)),
            "profile" if profile == "emrtd" else "accept",
            profile,
        )
    for code, magic in [(6, b"P2"), (6, b"P5"), (7, b"P3"), (7, b"P6")]:
        payload = (
            magic
            + b"\n2 2\n255\n"
            + (b"0 " * (4 if code == 6 else 12) if magic in [b"P2", b"P3"] else bytes(4 if code == 6 else 12))
        )
        add("netpbm_" + magic.decode().lower(), "representation", representation(fmt=code, picture=payload))
    add(
        "netpbm_wrong_magic",
        "representation",
        representation(fmt=6, picture=b"P6\n2 2\n255\n" + bytes(12)),
        "image_encoding",
    )
    for n in [131072, 131073]:
        add(
            f"image_byte_limit_{n}",
            "representation",
            representation(picture=b"\xff\xd8\xff" + bytes(n - 3)),
            "accept" if n == 131072 else "image_limit",
        )
    add("integer_precision_limit", "texture", sequence(integer(0, 2**1024), integer(1, 0)), "integer_limit")
    landmarks = sample("landmark", full=True) * 64
    reps = [representation(landmark=landmarks, identifier=n) for n in range(4)]
    add(
        "aggregate_work_limit",
        "data",
        common.tlv("65", ctx(0, body(common.version()), True) + ctx(1, b"".join(reps), True)),
        "node_limit",
    )
    future = integer(0, 1)
    for _ in range(35):
        future = ctx(30, future, True)
    add("deep_extension", "expression", sequence(future), "common_der")
    return dict(schema_version=1, data_class="public_synthetic_iso39794_face", cases=rows)


def artifacts():
    png = representation("additional", fmt=5, picture=b"\x89PNG\r\n\x1a\n" + bytes(8))
    additional = common.tlv("65", ctx(0, body(common.version()), True) + ctx(1, png, True))
    return {
        "cases.json": (json.dumps(build(), indent=2) + "\n").encode(),
        "primary.der": sample("data", "emrtd", True),
        "general.der": sample("data", "iso", True),
        "additional.der": additional,
    }


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--check", action="store_true")
    a = p.parse_args()
    files = artifacts()
    files["SHA256SUMS"] = "".join(f"{hashlib.sha256(v).hexdigest()}  {k}\n" for k, v in files.items()).encode()
    if a.check:
        if any((ROOT / k).read_bytes() != v for k, v in files.items()):
            raise SystemExit("FACE_VECTORS_DIFFER")
        print("FACE_VECTORS_MATCH")
    else:
        for k, v in files.items():
            (ROOT / k).write_bytes(v)
        print("FACE_VECTORS_WRITTEN", len(build()["cases"]))


if __name__ == "__main__":
    main()
