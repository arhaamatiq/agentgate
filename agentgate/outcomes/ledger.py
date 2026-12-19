"""Durable SQLite execution ledger with idempotency and reconciliation state.

Records every proposed tool call, its AgentGate and Tenure decisions, its
dispatch/commit outcome, and any post-timeout reconciliation. Keyed by
idempotency_key so retries after dropped connections never silently duplicate
a committed write, and tracks task-level observation IDs so retries never
create extra Tenure evidence observations.
"""

from __future__ import annotations

import enum
import hashlib
import json
import sqlite3
import time
import uuid
from dataclasses import dataclass, field
from typing import Any


class IdempotencyConflictError(ValueError):
    """Raised when an existing idempotency_key is reused with different tool or arguments."""


class StepStatus(str, enum.Enum):
    PROPOSED = "proposed"
    BLOCKED = "blocked"
    HELD = "held"
    DISPATCHED = "dispatched"
    COMMITTED = "committed"
    FAILED = "failed"
    AMBIGUOUS = "ambiguous"
    RECONCILED = "reconciled"


def args_digest(arguments: dict[str, Any]) -> str:
    raw = json.dumps(arguments, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


@dataclass
class LedgerEntry:
    entry_id: str
    task_id: str
    step_index: int
    idempotency_key: str
    tool_name: str
    arguments: dict[str, Any]
    args_sha256: str
    category: str
    agentgate_verdict: str
    policy: str
    tenure_tier: str = ""
    tenure_decision: str = ""
    risk_score: float | None = None
    audit_selected: bool = False
    approval_id: str = ""
    human_corrected: bool = False
    status: StepStatus = StepStatus.PROPOSED
    result: dict[str, Any] = field(default_factory=dict)
    error: str = ""
    ts: float = field(default_factory=time.time)


_SCHEMA = """
CREATE TABLE IF NOT EXISTS ledger_entries (
    entry_id          TEXT PRIMARY KEY,
    task_id           TEXT NOT NULL,
    step_index        INTEGER NOT NULL,
    idempotency_key   TEXT NOT NULL UNIQUE,
    tool_name         TEXT NOT NULL,
    arguments_json    TEXT NOT NULL,
    args_sha256       TEXT NOT NULL,
    category          TEXT NOT NULL,
    agentgate_verdict TEXT NOT NULL,
    policy            TEXT NOT NULL,
    tenure_tier       TEXT NOT NULL DEFAULT '',
    tenure_decision   TEXT NOT NULL DEFAULT '',
    risk_score        REAL,
    audit_selected    INTEGER NOT NULL DEFAULT 0,
    approval_id       TEXT NOT NULL DEFAULT '',
    human_corrected   INTEGER NOT NULL DEFAULT 0,
    status            TEXT NOT NULL,
    result_json       TEXT NOT NULL DEFAULT '{}',
    error             TEXT NOT NULL DEFAULT '',
    ts                REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ledger_task ON ledger_entries (task_id, step_index);

CREATE TABLE IF NOT EXISTS task_observations (
    task_id        TEXT NOT NULL,
    version_key    TEXT NOT NULL,
    category       TEXT NOT NULL,
    observation_id TEXT NOT NULL,
    stream         TEXT NOT NULL,
    failed         INTEGER NOT NULL,
    recorded_at    REAL NOT NULL,
    PRIMARY KEY (version_key, category, observation_id)
);
"""


class ExecutionLedger:
    """Durable append-and-reconcile ledger backed by SQLite."""

    def __init__(self, path: str = ":memory:") -> None:
        self._path = path
        self._conn = sqlite3.connect(path, timeout=30.0, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA busy_timeout=30000")
        if path != ":memory:":
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=FULL")
        self._conn.executescript(_SCHEMA)
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()

    def record(
        self,
        *,
        task_id: str,
        step_index: int,
        idempotency_key: str,
        tool_name: str,
        arguments: dict[str, Any],
        category: str,
        agentgate_verdict: str,
        policy: str,
        status: StepStatus,
        tenure_tier: str = "",
        tenure_decision: str = "",
        risk_score: float | None = None,
        audit_selected: bool = False,
        approval_id: str = "",
        human_corrected: bool = False,
        result: dict[str, Any] | None = None,
        error: str = "",
    ) -> tuple[LedgerEntry, bool]:
        """Insert a step if idempotency_key is new; otherwise return existing entry.

        Verifies that tool_name and canonical args_sha256 match any existing
        record under the same idempotency_key, raising IdempotencyConflictError
        on mismatch. Returns (entry, created).
        """
        digest = args_digest(arguments)
        entry = LedgerEntry(
            entry_id=uuid.uuid4().hex,
            task_id=task_id,
            step_index=step_index,
            idempotency_key=idempotency_key,
            tool_name=tool_name,
            arguments=arguments,
            args_sha256=digest,
            category=category,
            agentgate_verdict=agentgate_verdict,
            policy=policy,
            tenure_tier=tenure_tier,
            tenure_decision=tenure_decision,
            risk_score=risk_score,
            audit_selected=audit_selected,
            approval_id=approval_id,
            human_corrected=human_corrected,
            status=status,
            result=result or {},
            error=error,
            ts=time.time(),
        )
        cur = self._conn.execute(
            """INSERT OR IGNORE INTO ledger_entries (
                entry_id, task_id, step_index, idempotency_key, tool_name, arguments_json,
                args_sha256, category, agentgate_verdict, policy, tenure_tier, tenure_decision,
                risk_score, audit_selected, approval_id, human_corrected, status, result_json, error, ts
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                entry.entry_id,
                entry.task_id,
                entry.step_index,
                entry.idempotency_key,
                entry.tool_name,
                json.dumps(entry.arguments, sort_keys=True),
                entry.args_sha256,
                entry.category,
                entry.agentgate_verdict,
                entry.policy,
                entry.tenure_tier,
                entry.tenure_decision,
                entry.risk_score,
                int(entry.audit_selected),
                entry.approval_id,
                int(entry.human_corrected),
                entry.status.value,
                json.dumps(entry.result, sort_keys=True),
                entry.error,
                entry.ts,
            ),
        )
        self._conn.commit()
        if cur.rowcount == 1:
            return entry, True

        existing = self.get_by_idempotency_key(idempotency_key)
        assert existing is not None
        if existing.tool_name != tool_name or existing.args_sha256 != digest:
            raise IdempotencyConflictError(
                f"idempotency_key {idempotency_key!r} already bound to "
                f"{existing.tool_name}({existing.args_sha256[:12]}), "
                f"cannot reuse for {tool_name}({digest[:12]})"
            )
        return existing, False

    def claim_transition(
        self,
        entry_id: str,
        expected_statuses: tuple[StepStatus, ...],
        new_status: StepStatus,
        *,
        result: dict[str, Any] | None = None,
        error: str | None = None,
        refresh_ts: bool = False,
    ) -> bool:
        """Atomically transition status if current status is in expected_statuses.

        Returns True iff this caller won the transition.
        """
        if not expected_statuses:
            return False
        placeholders = ", ".join("?" for _ in expected_statuses)
        sets = ["status = ?"]
        params: list[Any] = [new_status.value]
        if result is not None:
            sets.append("result_json = ?")
            params.append(json.dumps(result, sort_keys=True))
        if error is not None:
            sets.append("error = ?")
            params.append(error)
        if refresh_ts:
            sets.append("ts = ?")
            params.append(time.time())
        params.append(entry_id)
        params.extend(s.value for s in expected_statuses)
        cur = self._conn.execute(
            f"UPDATE ledger_entries SET {', '.join(sets)} WHERE entry_id = ? AND status IN ({placeholders})",
            tuple(params),
        )
        self._conn.commit()
        return cur.rowcount == 1

    def update_status(
        self,
        entry_id: str,
        status: StepStatus,
        *,
        result: dict[str, Any] | None = None,
        error: str | None = None,
    ) -> None:
        cur = self.get(entry_id)
        if cur is None:
            raise KeyError(f"unknown ledger entry {entry_id!r}")
        new_result = cur.result if result is None else result
        new_error = cur.error if error is None else error
        self._conn.execute(
            "UPDATE ledger_entries SET status = ?, result_json = ?, error = ? WHERE entry_id = ?",
            (status.value, json.dumps(new_result, sort_keys=True), new_error, entry_id),
        )
        self._conn.commit()

    def get(self, entry_id: str) -> LedgerEntry | None:
        row = self._conn.execute("SELECT * FROM ledger_entries WHERE entry_id = ?", (entry_id,)).fetchone()
        return _row_to_entry(row) if row is not None else None

    def get_by_idempotency_key(self, key: str) -> LedgerEntry | None:
        row = self._conn.execute("SELECT * FROM ledger_entries WHERE idempotency_key = ?", (key,)).fetchone()
        return _row_to_entry(row) if row is not None else None

    def entries_for_task(self, task_id: str) -> list[LedgerEntry]:
        rows = self._conn.execute(
            "SELECT * FROM ledger_entries WHERE task_id = ? ORDER BY step_index, ts",
            (task_id,),
        ).fetchall()
        return [_row_to_entry(r) for r in rows]

    def record_observation(
        self,
        *,
        task_id: str,
        version_key: str,
        category: str,
        observation_id: str,
        stream: str,
        failed: bool,
    ) -> bool:
        """Record a Tenure observation idempotently. Returns True if newly recorded."""
        cur = self._conn.execute(
            """INSERT OR IGNORE INTO task_observations
               (task_id, version_key, category, observation_id, stream, failed, recorded_at)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (task_id, version_key, category, observation_id, stream, int(failed), time.time()),
        )
        self._conn.commit()
        return cur.rowcount == 1


def _row_to_entry(row: sqlite3.Row) -> LedgerEntry:
    return LedgerEntry(
        entry_id=row["entry_id"],
        task_id=row["task_id"],
        step_index=row["step_index"],
        idempotency_key=row["idempotency_key"],
        tool_name=row["tool_name"],
        arguments=json.loads(row["arguments_json"]),
        args_sha256=row["args_sha256"],
        category=row["category"],
        agentgate_verdict=row["agentgate_verdict"],
        policy=row["policy"],
        tenure_tier=row["tenure_tier"],
        tenure_decision=row["tenure_decision"],
        risk_score=row["risk_score"],
        audit_selected=bool(row["audit_selected"]),
        approval_id=row["approval_id"],
        human_corrected=bool(row["human_corrected"]),
        status=StepStatus(row["status"]),
        result=json.loads(row["result_json"]),
        error=row["error"],
        ts=row["ts"],
    )
