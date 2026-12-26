"""Integrity checks for image and video annotation evidence.

Annotation work depends on trusting that the file reviewed is the file
that was labelled. This module proves identity with content hashes,
reads container metadata with the standard library only, detects exact
duplicates, flags timestamp gaps in a sequence and builds a hash chain
over a batch so later tampering with any item breaks verification.

It does not judge image content and it never uploads media anywhere.
"""

from __future__ import annotations

import hashlib
import json
import struct
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from .errors import InputTooLargeError, IntegrityError, ValidationError
from .models import fingerprint, isoformat

MAX_MEDIA_BYTES = 512 * 1024 * 1024
MAX_BATCH_ITEMS = 10_000
CHUNK_BYTES = 1024 * 1024

IMAGE_SUFFIXES = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".tiff"}
VIDEO_SUFFIXES = {".mp4", ".mov", ".webm", ".mkv", ".avi"}


def hash_bytes(data: bytes) -> dict[str, str]:
    return {
        "sha256": hashlib.sha256(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "md5": hashlib.md5(data).hexdigest(),
    }


def hash_file(path: str | Path) -> dict[str, Any]:
    hashed, _header = _hash_file_with_header(path)
    return hashed


def _hash_file_with_header(
    path: str | Path,
) -> tuple[dict[str, Any], bytes]:
    """Hash a file in one pass and keep its first megabyte as header.

    One pass means the hashes and the metadata header always describe
    the same bytes, even if the file changes on disk during review.
    Size is counted from bytes actually read, not from a prior stat.
    """
    file_path = Path(path)
    if not file_path.is_file():
        raise ValidationError(f"media file not found: {file_path}")
    sha256 = hashlib.sha256()
    sha1 = hashlib.sha1()
    md5 = hashlib.md5()
    header = bytearray()
    size = 0
    with file_path.open("rb") as handle:
        while True:
            chunk = handle.read(CHUNK_BYTES)
            if not chunk:
                break
            size += len(chunk)
            if size > MAX_MEDIA_BYTES:
                raise InputTooLargeError(
                    "media file", size, MAX_MEDIA_BYTES
                )
            if len(header) < CHUNK_BYTES:
                header.extend(chunk[: CHUNK_BYTES - len(header)])
            sha256.update(chunk)
            sha1.update(chunk)
            md5.update(chunk)
    hashed = {
        "path": str(file_path),
        "name": file_path.name,
        "size_bytes": size,
        "sha256": sha256.hexdigest(),
        "sha1": sha1.hexdigest(),
        "md5": md5.hexdigest(),
    }
    return hashed, bytes(header)


def sniff_format(header: bytes) -> str:
    if header.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if header.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if header.startswith((b"GIF87a", b"GIF89a")):
        return "gif"
    if header[:4] == b"RIFF" and header[8:12] == b"WEBP":
        return "webp"
    if header.startswith(b"BM"):
        return "bmp"
    if header[4:8] == b"ftyp":
        brand = header[8:12].decode("ascii", errors="ignore")
        return "mov" if brand.startswith("qt") else "mp4"
    if header.startswith(b"\x1aE\xdf\xa3"):
        return "webm or mkv"
    if header[:4] == b"RIFF" and header[8:12] == b"AVI ":
        return "avi"
    if header.startswith((b"II*\x00", b"MM\x00*")):
        return "tiff"
    return "unknown"


def media_kind(format_name: str, suffix: str = "") -> str:
    if format_name in {"png", "jpeg", "gif", "webp", "bmp", "tiff"}:
        return "image"
    if format_name in {"mp4", "mov", "webm or mkv", "avi"}:
        return "video"
    lowered = suffix.lower()
    if lowered in IMAGE_SUFFIXES:
        return "image"
    if lowered in VIDEO_SUFFIXES:
        return "video"
    return "unknown"


def png_dimensions(data: bytes) -> dict[str, Any]:
    if len(data) < 33 or not data.startswith(b"\x89PNG\r\n\x1a\n"):
        return {}
    width, height = struct.unpack(">II", data[16:24])
    bit_depth = data[24]
    colour_type = data[25]
    return {
        "width": width,
        "height": height,
        "bit_depth": bit_depth,
        "colour_type": colour_type,
    }


def gif_dimensions(data: bytes) -> dict[str, Any]:
    if len(data) < 10 or not data.startswith((b"GIF87a", b"GIF89a")):
        return {}
    width, height = struct.unpack("<HH", data[6:10])
    frames = data.count(b"\x21\xf9")
    return {"width": width, "height": height, "frame_markers": frames}


def jpeg_dimensions(data: bytes) -> dict[str, Any]:
    if not data.startswith(b"\xff\xd8"):
        return {}
    index = 2
    start_of_frame = {0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7,
                      0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF}
    while index + 4 <= len(data):
        if data[index] != 0xFF:
            index += 1
            continue
        marker = data[index + 1]
        if marker in {0xD8, 0xD9} or 0xD0 <= marker <= 0xD7:
            index += 2
            continue
        if index + 4 > len(data):
            break
        length = struct.unpack(">H", data[index + 2 : index + 4])[0]
        if length < 2:
            break
        if marker in start_of_frame and index + 9 <= len(data):
            height, width = struct.unpack(
                ">HH", data[index + 5 : index + 9]
            )
            return {
                "width": width,
                "height": height,
                "precision_bits": data[index + 4],
                "components": data[index + 9] if index + 9 < len(data) else 0,
            }
        index += 2 + length
    return {}


def webp_dimensions(data: bytes) -> dict[str, Any]:
    if len(data) < 30 or data[:4] != b"RIFF" or data[8:12] != b"WEBP":
        return {}
    chunk = data[12:16]
    if chunk == b"VP8X" and len(data) >= 30:
        width = 1 + int.from_bytes(data[24:27], "little")
        height = 1 + int.from_bytes(data[27:30], "little")
        return {"width": width, "height": height, "variant": "extended"}
    if chunk == b"VP8L" and len(data) >= 25:
        bits = int.from_bytes(data[21:25], "little")
        width = (bits & 0x3FFF) + 1
        height = ((bits >> 14) & 0x3FFF) + 1
        return {"width": width, "height": height, "variant": "lossless"}
    if chunk == b"VP8 " and len(data) >= 30:
        width = struct.unpack("<H", data[26:28])[0] & 0x3FFF
        height = struct.unpack("<H", data[28:30])[0] & 0x3FFF
        return {"width": width, "height": height, "variant": "lossy"}
    return {"variant": chunk.decode("ascii", errors="ignore")}


def bmp_dimensions(data: bytes) -> dict[str, Any]:
    if len(data) < 26 or not data.startswith(b"BM"):
        return {}
    width, height = struct.unpack("<ii", data[18:26])
    return {"width": abs(width), "height": abs(height)}


def mp4_boxes(data: bytes, limit: int = 64) -> list[dict[str, Any]]:
    boxes: list[dict[str, Any]] = []
    offset = 0
    while offset + 8 <= len(data) and len(boxes) < limit:
        size = struct.unpack(">I", data[offset : offset + 4])[0]
        kind = data[offset + 4 : offset + 8].decode("ascii", errors="ignore")
        header = 8
        if size == 1 and offset + 16 <= len(data):
            size = struct.unpack(">Q", data[offset + 8 : offset + 16])[0]
            header = 16
        elif size == 0:
            size = len(data) - offset
        if size < header:
            break
        boxes.append(
            {"box": kind, "offset": offset, "size_bytes": int(size)}
        )
        offset += int(size)
    return boxes


def mp4_duration(data: bytes) -> dict[str, Any]:
    """Read the mvhd timescale and duration when present in the header."""
    marker = data.find(b"mvhd")
    if marker < 0 or marker + 32 > len(data):
        return {}
    version = data[marker + 4]
    try:
        if version == 1:
            timescale = struct.unpack(
                ">I", data[marker + 24 : marker + 28]
            )[0]
            duration = struct.unpack(
                ">Q", data[marker + 28 : marker + 36]
            )[0]
        else:
            timescale = struct.unpack(
                ">I", data[marker + 16 : marker + 20]
            )[0]
            duration = struct.unpack(
                ">I", data[marker + 20 : marker + 24]
            )[0]
    except struct.error:
        return {}
    if not timescale:
        return {"timescale": 0, "duration_units": int(duration)}
    return {
        "timescale": int(timescale),
        "duration_units": int(duration),
        "duration_seconds": round(duration / timescale, 3),
    }


def extract_metadata(data: bytes, format_name: str) -> dict[str, Any]:
    readers = {
        "png": png_dimensions,
        "gif": gif_dimensions,
        "jpeg": jpeg_dimensions,
        "webp": webp_dimensions,
        "bmp": bmp_dimensions,
    }
    if format_name in readers:
        return readers[format_name](data)
    if format_name in {"mp4", "mov"}:
        metadata = mp4_duration(data)
        metadata["boxes"] = mp4_boxes(data[: 1024 * 1024])
        if len(data) >= 12:
            metadata["brand"] = data[8:12].decode("ascii", errors="ignore")
        return metadata
    return {}


@dataclass
class MediaRecord:
    name: str
    size_bytes: int
    sha256: str
    sha1: str
    md5: str
    format_name: str
    kind: str
    metadata: dict[str, Any] = field(default_factory=dict)
    captured_at: datetime | None = None
    label: str = ""
    annotator: str = ""
    warnings: list[str] = field(default_factory=list)

    @property
    def record_id(self) -> str:
        return fingerprint(
            {"name": self.name, "sha256": self.sha256, "size": self.size_bytes}
        )[:16]

    def to_dict(self) -> dict[str, Any]:
        return {
            "record_id": self.record_id,
            "name": self.name,
            "size_bytes": self.size_bytes,
            "sha256": self.sha256,
            "sha1": self.sha1,
            "md5": self.md5,
            "format": self.format_name,
            "kind": self.kind,
            "metadata": self.metadata,
            "captured_at": isoformat(self.captured_at),
            "label": self.label,
            "annotator": self.annotator,
            "warnings": list(self.warnings),
        }


def inspect_bytes(
    data: bytes,
    name: str = "inline media",
    captured_at: datetime | None = None,
    label: str = "",
    annotator: str = "",
) -> MediaRecord:
    if len(data) > MAX_MEDIA_BYTES:
        raise InputTooLargeError("media bytes", len(data), MAX_MEDIA_BYTES)
    hashes = hash_bytes(data)
    format_name = sniff_format(data[:64])
    suffix = Path(name).suffix.lower()
    warnings: list[str] = []
    if format_name == "unknown":
        warnings.append("container format not recognised from header bytes")
    expected = {
        ".png": "png",
        ".jpg": "jpeg",
        ".jpeg": "jpeg",
        ".gif": "gif",
        ".webp": "webp",
        ".bmp": "bmp",
        ".mp4": "mp4",
        ".mov": "mov",
    }.get(suffix)
    if expected and format_name != expected:
        warnings.append(
            f"file extension suggests {expected} but header bytes say {format_name}"
        )
    if len(data) == 0:
        warnings.append("file is empty")
    metadata = extract_metadata(data, format_name)
    if format_name in {"png", "jpeg", "gif", "webp", "bmp"} and not metadata:
        warnings.append("image dimensions could not be read from the header")
    return MediaRecord(
        name=name,
        size_bytes=len(data),
        sha256=hashes["sha256"],
        sha1=hashes["sha1"],
        md5=hashes["md5"],
        format_name=format_name,
        kind=media_kind(format_name, suffix),
        metadata=metadata,
        captured_at=captured_at,
        label=label,
        annotator=annotator,
        warnings=warnings,
    )


def inspect_file(
    path: str | Path,
    captured_at: datetime | None = None,
    label: str = "",
    annotator: str = "",
) -> MediaRecord:
    file_path = Path(path)
    hashed, header = _hash_file_with_header(file_path)
    record = inspect_bytes(
        header,
        name=file_path.name,
        captured_at=captured_at,
        label=label,
        annotator=annotator,
    )
    record.size_bytes = int(hashed["size_bytes"])
    record.sha256 = str(hashed["sha256"])
    record.sha1 = str(hashed["sha1"])
    record.md5 = str(hashed["md5"])
    if captured_at is None:
        modified = datetime.fromtimestamp(
            file_path.stat().st_mtime, tz=timezone.utc
        )
        record.captured_at = modified
        record.warnings.append(
            "captured_at taken from file modification time, not embedded metadata"
        )
    return record


def find_duplicates(records: Iterable[MediaRecord]) -> list[dict[str, Any]]:
    grouped: dict[str, list[MediaRecord]] = {}
    for record in records:
        grouped.setdefault(record.sha256, []).append(record)
    duplicates: list[dict[str, Any]] = []
    for digest, items in sorted(grouped.items()):
        if len(items) < 2:
            continue
        labels = sorted({item.label for item in items if item.label})
        duplicates.append(
            {
                "sha256": digest,
                "count": len(items),
                "names": [item.name for item in items],
                "labels": labels,
                "label_conflict": len(labels) > 1,
            }
        )
    return duplicates


def timestamp_gaps(
    records: Iterable[MediaRecord], max_gap_seconds: int = 3600
) -> list[dict[str, Any]]:
    if max_gap_seconds < 1:
        raise ValidationError("max_gap_seconds must be positive")
    timed = sorted(
        (item for item in records if item.captured_at is not None),
        key=lambda item: item.captured_at,  # type: ignore[arg-type]
    )
    gaps: list[dict[str, Any]] = []
    for previous, current in zip(timed, timed[1:]):
        if previous.captured_at is None or current.captured_at is None:
            continue
        delta = (current.captured_at - previous.captured_at).total_seconds()
        if delta > max_gap_seconds:
            gaps.append(
                {
                    "after": previous.name,
                    "before": current.name,
                    "gap_seconds": int(delta),
                    "gap_hours": round(delta / 3600, 2),
                    "previous_at": isoformat(previous.captured_at),
                    "next_at": isoformat(current.captured_at),
                }
            )
        elif delta < 0:
            gaps.append(
                {
                    "after": previous.name,
                    "before": current.name,
                    "gap_seconds": int(delta),
                    "warning": "timestamps run backwards in capture order",
                }
            )
    return gaps


def out_of_order(records: list[MediaRecord]) -> list[dict[str, Any]]:
    issues: list[dict[str, Any]] = []
    previous: MediaRecord | None = None
    for record in records:
        if (
            previous is not None
            and previous.captured_at is not None
            and record.captured_at is not None
            and record.captured_at < previous.captured_at
        ):
            issues.append(
                {
                    "name": record.name,
                    "captured_at": isoformat(record.captured_at),
                    "previous_name": previous.name,
                    "previous_at": isoformat(previous.captured_at),
                }
            )
        previous = record
    return issues


GENESIS = "0" * 64


def chain_entry(previous_hash: str, record: MediaRecord, index: int) -> dict[str, Any]:
    payload = {
        "index": index,
        "previous_hash": previous_hash,
        "name": record.name,
        "sha256": record.sha256,
        "size_bytes": record.size_bytes,
        "label": record.label,
        "annotator": record.annotator,
        "captured_at": isoformat(record.captured_at),
    }
    entry_hash = hashlib.sha256(
        json.dumps(payload, sort_keys=True).encode("utf-8")
    ).hexdigest()
    payload["entry_hash"] = entry_hash
    return payload


def build_hash_chain(records: Iterable[MediaRecord]) -> list[dict[str, Any]]:
    items = list(records)
    if len(items) > MAX_BATCH_ITEMS:
        raise InputTooLargeError("media batch", len(items), MAX_BATCH_ITEMS)
    chain: list[dict[str, Any]] = []
    previous = GENESIS
    for index, record in enumerate(items):
        entry = chain_entry(previous, record, index)
        chain.append(entry)
        previous = str(entry["entry_hash"])
    return chain


def verify_hash_chain(chain: list[dict[str, Any]]) -> dict[str, Any]:
    previous = GENESIS
    for index, entry in enumerate(chain):
        if entry.get("index") != index:
            return {
                "valid": False,
                "checked": index,
                "reason": f"entry {index} carries a wrong index",
            }
        if entry.get("previous_hash") != previous:
            return {
                "valid": False,
                "checked": index,
                "reason": f"entry {index} does not link to the previous hash",
            }
        payload = {key: value for key, value in entry.items() if key != "entry_hash"}
        expected = hashlib.sha256(
            json.dumps(payload, sort_keys=True).encode("utf-8")
        ).hexdigest()
        if expected != entry.get("entry_hash"):
            return {
                "valid": False,
                "checked": index,
                "reason": f"entry {index} hash does not match its contents",
            }
        previous = expected
    return {
        "valid": True,
        "checked": len(chain),
        "head_hash": previous if chain else GENESIS,
        "reason": "every entry links and hashes correctly",
    }


def verify_records_against_chain(
    records: list[MediaRecord], chain: list[dict[str, Any]]
) -> dict[str, Any]:
    structural = verify_hash_chain(chain)
    if not structural["valid"]:
        return structural
    if len(records) != len(chain):
        return {
            "valid": False,
            "checked": min(len(records), len(chain)),
            "reason": "record count differs from chain length",
        }
    for index, (record, entry) in enumerate(zip(records, chain)):
        if record.sha256 != entry.get("sha256"):
            return {
                "valid": False,
                "checked": index,
                "reason": f"record {index} content hash differs from the chain",
            }
        if record.name != entry.get("name"):
            return {
                "valid": False,
                "checked": index,
                "reason": f"record {index} name differs from the chain",
            }
    return {
        "valid": True,
        "checked": len(records),
        "head_hash": structural["head_hash"],
        "reason": "records match the sealed chain",
    }


def annotation_batch_report(
    records: list[MediaRecord], max_gap_seconds: int = 3600
) -> dict[str, Any]:
    if len(records) > MAX_BATCH_ITEMS:
        raise InputTooLargeError("media batch", len(records), MAX_BATCH_ITEMS)
    chain = build_hash_chain(records)
    duplicates = find_duplicates(records)
    gaps = timestamp_gaps(records, max_gap_seconds=max_gap_seconds)
    order_issues = out_of_order(records)
    kinds: dict[str, int] = {}
    formats: dict[str, int] = {}
    for record in records:
        kinds[record.kind] = kinds.get(record.kind, 0) + 1
        formats[record.format_name] = formats.get(record.format_name, 0) + 1
    label_conflicts = [item for item in duplicates if item["label_conflict"]]
    warnings = [
        {"name": record.name, "warning": warning}
        for record in records
        for warning in record.warnings
    ]
    return {
        "item_count": len(records),
        "kinds": kinds,
        "formats": formats,
        "total_bytes": sum(record.size_bytes for record in records),
        "duplicates": duplicates,
        "duplicate_groups": len(duplicates),
        "label_conflicts": label_conflicts,
        "timestamp_gaps": gaps,
        "out_of_order": order_issues,
        "warnings": warnings,
        "chain": chain,
        "chain_verification": verify_hash_chain(chain),
        "records": [record.to_dict() for record in records],
    }


def assert_chain_valid(chain: list[dict[str, Any]]) -> None:
    result = verify_hash_chain(chain)
    if not result["valid"]:
        raise IntegrityError(str(result["reason"]))
