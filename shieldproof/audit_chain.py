"""Tamper evident audit chain for analyst actions and evidence notes.

Each entry binds its payload to the hash of the entry before it. Editing,
deleting or reordering history breaks verification at the first touched
entry. The chain proves integrity of the record. It does not prove who
wrote an entry, and the module states that limit wherever it reports.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from .errors import InputTooLargeError, IntegrityError, ParseError, ValidationError
from .models import isoformat, stable_json
from .secrets import redact_text

GENESIS = "0" * 64
MAX_ENTRIES = 100_000
MAX_PAYLOAD_CHARS = 20_000


def entry_hash(payload: dict[str, Any]) -> str:
    return hashlib.sha256(stable_json(payload).encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class AuditEntry:
    index: int
    timestamp: datetime
    actor: str
    action: str
    detail: str
    previous_hash: str
    digest: str
    metadata: dict[str, Any] = field(default_factory=dict)

    def payload(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "timestamp": isoformat(self.timestamp),
            "actor": self.actor,
            "action": self.action,
            "detail": self.detail,
            "previous_hash": self.previous_hash,
            "metadata": self.metadata,
        }

    def to_dict(self) -> dict[str, Any]:
        data = self.payload()
        data["digest"] = self.digest
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "AuditEntry":
        from .ingest import parse_timestamp

        return cls(
            index=int(data["index"]),
            timestamp=parse_timestamp(data["timestamp"]),
            actor=str(data["actor"]),
            action=str(data["action"]),
            detail=str(data["detail"]),
            previous_hash=str(data["previous_hash"]),
            digest=str(data["digest"]),
            metadata=dict(data.get("metadata", {})),
        )


class AuditChain:
    """An append only chain held in memory with JSON export."""

    def __init__(self, entries: Iterable[AuditEntry] = ()) -> None:
        self._entries: list[AuditEntry] = list(entries)
        if len(self._entries) > MAX_ENTRIES:
            raise InputTooLargeError(
                "audit entries", len(self._entries), MAX_ENTRIES
            )

    def __len__(self) -> int:
        return len(self._entries)

    @property
    def entries(self) -> tuple[AuditEntry, ...]:
        return tuple(self._entries)

    @property
    def head_hash(self) -> str:
        if not self._entries:
            return GENESIS
        return self._entries[-1].digest

    def append(
        self,
        actor: str,
        action: str,
        detail: str,
        metadata: dict[str, Any] | None = None,
        timestamp: datetime | None = None,
        redact_secrets: bool = True,
    ) -> AuditEntry:
        if len(self._entries) >= MAX_ENTRIES:
            raise InputTooLargeError(
                "audit entries", len(self._entries) + 1, MAX_ENTRIES
            )
        clean_actor = str(actor).strip()
        clean_action = str(action).strip()
        clean_detail = str(detail).strip()
        if not clean_actor or not clean_action:
            raise ValidationError("actor and action must not be empty")
        if len(clean_detail) > MAX_PAYLOAD_CHARS:
            raise InputTooLargeError(
                "audit detail", len(clean_detail), MAX_PAYLOAD_CHARS
            )
        if redact_secrets:
            clean_detail = redact_text(clean_detail)
        moment = timestamp or datetime.now(timezone.utc)
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=timezone.utc)
        payload = {
            "index": len(self._entries),
            "timestamp": isoformat(moment),
            "actor": clean_actor[:256],
            "action": clean_action[:256],
            "detail": clean_detail,
            "previous_hash": self.head_hash,
            "metadata": dict(metadata or {}),
        }
        entry = AuditEntry(
            index=int(payload["index"]),
            timestamp=moment,
            actor=str(payload["actor"]),
            action=str(payload["action"]),
            detail=clean_detail,
            previous_hash=self.head_hash,
            digest=entry_hash(payload),
            metadata=dict(metadata or {}),
        )
        self._entries.append(entry)
        return entry

    def verify(self) -> dict[str, Any]:
        previous = GENESIS
        previous_time: datetime | None = None
        for index, entry in enumerate(self._entries):
            if entry.index != index:
                return self._failure(index, "index does not match position")
            if entry.previous_hash != previous:
                return self._failure(
                    index, "previous hash does not link to the prior entry"
                )
            if entry_hash(entry.payload()) != entry.digest:
                return self._failure(
                    index, "digest does not match the entry contents"
                )
            if previous_time is not None and entry.timestamp < previous_time:
                return self._failure(
                    index, "timestamp runs backwards against the prior entry"
                )
            previous = entry.digest
            previous_time = entry.timestamp
        return {
            "valid": True,
            "checked": len(self._entries),
            "head_hash": self.head_hash,
            "reason": "every entry links, hashes and orders correctly",
            "limit": (
                "integrity of the record is proven; authorship of an "
                "entry is not proven by the chain alone"
            ),
        }

    def _failure(self, index: int, reason: str) -> dict[str, Any]:
        return {
            "valid": False,
            "checked": index,
            "failed_index": index,
            "head_hash": self.head_hash,
            "reason": reason,
            "limit": (
                "integrity of the record is proven; authorship of an "
                "entry is not proven by the chain alone"
            ),
        }

    def assert_valid(self) -> None:
        result = self.verify()
        if not result["valid"]:
            raise IntegrityError(
                f"audit chain failed at entry {result['failed_index']}: "
                f"{result['reason']}"
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "entry_count": len(self._entries),
            "head_hash": self.head_hash,
            "verification": self.verify(),
            "entries": [entry.to_dict() for entry in self._entries],
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, sort_keys=True)

    def save(self, path: str | Path) -> Path:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(self.to_json() + "\n", encoding="utf-8")
        return target

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "AuditChain":
        raw_entries = data.get("entries")
        if not isinstance(raw_entries, list):
            raise ParseError("audit document must contain an entries list")
        if len(raw_entries) > MAX_ENTRIES:
            raise InputTooLargeError(
                "audit entries", len(raw_entries), MAX_ENTRIES
            )
        entries = []
        for index, item in enumerate(raw_entries):
            if not isinstance(item, dict):
                raise ParseError(f"audit entry {index} is not an object")
            try:
                entries.append(AuditEntry.from_dict(item))
            except (KeyError, TypeError, ValueError) as exc:
                raise ParseError(
                    f"audit entry {index} is malformed: {exc}"
                ) from exc
        return cls(entries)

    @classmethod
    def load(cls, path: str | Path) -> "AuditChain":
        file_path = Path(path)
        if not file_path.is_file():
            raise ParseError(f"audit file not found: {file_path}")
        if file_path.stat().st_size > 50 * 1024 * 1024:
            raise InputTooLargeError(
                "audit file", file_path.stat().st_size, 50 * 1024 * 1024
            )
        try:
            data = json.loads(file_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise ParseError(f"invalid audit JSON: {exc.msg}") from exc
        if not isinstance(data, dict):
            raise ParseError("audit document must contain an object")
        return cls.from_dict(data)

    def filter_by_actor(self, actor: str) -> list[AuditEntry]:
        return [entry for entry in self._entries if entry.actor == actor]

    def filter_by_action(self, action: str) -> list[AuditEntry]:
        return [entry for entry in self._entries if entry.action == action]

    def summary(self) -> dict[str, Any]:
        actors: dict[str, int] = {}
        actions: dict[str, int] = {}
        for entry in self._entries:
            actors[entry.actor] = actors.get(entry.actor, 0) + 1
            actions[entry.action] = actions.get(entry.action, 0) + 1
        return {
            "entry_count": len(self._entries),
            "head_hash": self.head_hash,
            "actors": dict(sorted(actors.items())),
            "actions": dict(sorted(actions.items())),
            "first_at": isoformat(self._entries[0].timestamp)
            if self._entries
            else None,
            "last_at": isoformat(self._entries[-1].timestamp)
            if self._entries
            else None,
            "verification": self.verify(),
        }
