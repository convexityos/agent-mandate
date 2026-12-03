"""Transactional SQLite spend store for Agent Mandate Protocol v1 (spec section 10).

Uses explicit `BEGIN IMMEDIATE` transactions with `isolation_level=None` and a
re-entrant lock so concurrent check-then-debit operations serialize without
overdraws. All scaled amounts (9-dp) are persisted as exact decimal integer
strings, never floating-point REAL columns.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping, Optional, Sequence, TypeVar

T = TypeVar("T")

HISTORY_RETENTION_SECONDS = 14 * 86400

SQLITE_SCHEMA = """
CREATE TABLE IF NOT EXISTS mandate_node (
  jti           TEXT PRIMARY KEY,
  parent        TEXT,
  root          TEXT NOT NULL,
  issuer        TEXT NOT NULL DEFAULT '',
  token_hash    TEXT NOT NULL,
  budget_scaled TEXT,
  currency      TEXT,
  spent_scaled  TEXT NOT NULL,
  rate          TEXT,
  rate_events   TEXT NOT NULL,
  revoked       INTEGER NOT NULL,
  status_idx    INTEGER,
  exp           INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS mandate_node_root ON mandate_node (root);

CREATE TABLE IF NOT EXISTS revocation (
  root TEXT NOT NULL,
  jti  TEXT NOT NULL,
  at   INTEGER NOT NULL,
  PRIMARY KEY (root, jti)
);

CREATE TABLE IF NOT EXISTS reservation (
  id            TEXT PRIMARY KEY,
  root          TEXT NOT NULL,
  status        TEXT NOT NULL,
  created_at    INTEGER NOT NULL,
  expires_at    INTEGER NOT NULL,
  has_directive INTEGER NOT NULL,
  escalated     INTEGER NOT NULL,
  doc           TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS reservation_sweep
  ON reservation (status, has_directive, expires_at);
CREATE INDEX IF NOT EXISTS reservation_order ON reservation (created_at, id);

CREATE TABLE IF NOT EXISTS spend_history (
  root          TEXT NOT NULL,
  ts            INTEGER NOT NULL,
  amount_scaled TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS spend_history_root_ts ON spend_history (root, ts);

CREATE TABLE IF NOT EXISTS task_total (
  task_id      TEXT PRIMARY KEY,
  total_scaled TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS merchant_seen (
  root TEXT NOT NULL,
  host TEXT NOT NULL,
  PRIMARY KEY (root, host)
);

CREATE TABLE IF NOT EXISTS step_up (
  handle            TEXT PRIMARY KEY,
  root              TEXT NOT NULL,
  resource          TEXT NOT NULL,
  max_amount_scaled TEXT NOT NULL,
  currency          TEXT NOT NULL,
  expires_at        INTEGER NOT NULL,
  used              INTEGER NOT NULL,
  state             TEXT NOT NULL,
  requested_at      INTEGER NOT NULL,
  agent             TEXT NOT NULL,
  task_id           TEXT,
  decision          TEXT
);
CREATE INDEX IF NOT EXISTS step_up_queue ON step_up (state, requested_at);

CREATE TABLE IF NOT EXISTS kill_switch (
  root TEXT PRIMARY KEY
);

CREATE TABLE IF NOT EXISTS nonce (
  nonce      TEXT PRIMARY KEY,
  expires_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS idempotency (
  key          TEXT PRIMARY KEY,
  request_hash TEXT NOT NULL,
  response     TEXT NOT NULL,
  created_at   INTEGER NOT NULL,
  expires_at   INTEGER NOT NULL
);
"""


@dataclass
class MandateNode:
    jti: str
    parent: Optional[str]
    root: str
    issuer: str
    token_hash: str
    budget_scaled: Optional[int]
    currency: Optional[str]
    spent_scaled: int
    rate: Optional[dict[str, Any]]
    rate_events: list[int]
    revoked: bool
    status_idx: Optional[int]
    exp: int


@dataclass
class SpendEvent:
    ts: int
    amount_scaled: int


@dataclass
class Reservation:
    id: str
    path: list[str]
    root: str
    agent: str
    task_id: Optional[str]
    merchant: str
    resource: str
    amount: dict[str, str]
    amount_scaled: int
    settle: str
    chain_hash: str
    status: str
    created_at: int
    expires_at: int
    quote_id: Optional[str] = None
    quote_hash: Optional[str] = None
    rail_name: Optional[str] = None
    rail_ref: Optional[str] = None
    refund_reason: Optional[str] = None
    extra: dict[str, Any] = field(default_factory=dict)

    def to_doc(self) -> dict[str, Any]:
        doc: dict[str, Any] = {
            "id": self.id,
            "path": list(self.path),
            "root": self.root,
            "agent": self.agent,
            "taskId": self.task_id,
            "merchant": self.merchant,
            "resource": self.resource,
            "amount": dict(self.amount),
            "amountScaled": {"$bigint": str(self.amount_scaled)},
            "settle": self.settle,
            "chainHash": self.chain_hash,
            "status": self.status,
            "createdAt": self.created_at,
            "expiresAt": self.expires_at,
        }
        if self.quote_id is not None:
            doc["quoteId"] = self.quote_id
        if self.quote_hash is not None:
            doc["quoteHash"] = self.quote_hash
        if self.rail_name is not None:
            doc["railName"] = self.rail_name
        if self.rail_ref is not None:
            doc["railRef"] = self.rail_ref
        if self.refund_reason is not None:
            doc["refundReason"] = self.refund_reason
        if self.extra:
            doc["extra"] = dict(self.extra)
        return doc

    @classmethod
    def from_doc(cls, doc: Mapping[str, Any]) -> "Reservation":
        raw_scaled = doc["amountScaled"]
        if isinstance(raw_scaled, Mapping) and "$bigint" in raw_scaled:
            scaled = int(raw_scaled["$bigint"])
        else:
            scaled = int(raw_scaled)
        return cls(
            id=str(doc["id"]),
            path=list(doc["path"]),
            root=str(doc["root"]),
            agent=str(doc["agent"]),
            task_id=doc.get("taskId"),
            merchant=str(doc["merchant"]),
            resource=str(doc["resource"]),
            amount=dict(doc["amount"]),
            amount_scaled=scaled,
            settle=str(doc["settle"]),
            chain_hash=str(doc["chainHash"]),
            status=str(doc["status"]),
            created_at=int(doc["createdAt"]),
            expires_at=int(doc["expiresAt"]),
            quote_id=doc.get("quoteId"),
            quote_hash=doc.get("quoteHash"),
            rail_name=doc.get("railName"),
            rail_ref=doc.get("railRef"),
            refund_reason=doc.get("refundReason"),
            extra=dict(doc.get("extra", {})),
        )


@dataclass
class IdempotencyRecord:
    key: str
    request_hash: str
    response: Any
    created_at: int
    expires_at: int


class SqliteTx:
    """Transactional operations exposed inside `SqliteStore.transact` / `read`."""

    def __init__(self, conn: sqlite3.Connection, clock: Callable[[], int]) -> None:
        self._conn = conn
        self._clock = clock

    def get_node(self, jti: str) -> Optional[MandateNode]:
        row = self._conn.execute("SELECT * FROM mandate_node WHERE jti = ?", (jti,)).fetchone()
        return None if row is None else self._row_to_node(row)

    def lock_path(self, path: Sequence[str]) -> list[Optional[MandateNode]]:
        return [self.get_node(jti) for jti in path]

    def put_node(self, node: MandateNode) -> None:
        self._conn.execute(
            """
            INSERT INTO mandate_node
              (jti, parent, root, issuer, token_hash, budget_scaled, currency,
               spent_scaled, rate, rate_events, revoked, status_idx, exp)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(jti) DO UPDATE SET
              parent = excluded.parent,
              root = excluded.root,
              issuer = excluded.issuer,
              token_hash = excluded.token_hash,
              budget_scaled = excluded.budget_scaled,
              currency = excluded.currency,
              spent_scaled = excluded.spent_scaled,
              rate = excluded.rate,
              rate_events = excluded.rate_events,
              revoked = excluded.revoked,
              status_idx = excluded.status_idx,
              exp = excluded.exp
            """,
            (
                node.jti,
                node.parent,
                node.root,
                node.issuer,
                node.token_hash,
                None if node.budget_scaled is None else str(node.budget_scaled),
                node.currency,
                str(node.spent_scaled),
                None if node.rate is None else json.dumps(node.rate),
                json.dumps(node.rate_events),
                1 if node.revoked else 0,
                node.status_idx,
                node.exp,
            ),
        )

    def find_nodes(self, root: str) -> list[MandateNode]:
        rows = self._conn.execute(
            "SELECT * FROM mandate_node WHERE root = ? ORDER BY jti", (root,)
        ).fetchall()
        return [self._row_to_node(r) for r in rows]

    def consume_nonce(self, nonce: str, expires_at: int) -> bool:
        self._conn.execute("DELETE FROM nonce WHERE expires_at < ?", (self._clock(),))
        hit = self._conn.execute("SELECT 1 FROM nonce WHERE nonce = ?", (nonce,)).fetchone()
        if hit is not None:
            return False
        self._conn.execute(
            "INSERT INTO nonce (nonce, expires_at) VALUES (?, ?)", (nonce, expires_at)
        )
        return True

    def put_revocation(self, root: str, jti: str, at: int) -> None:
        self._conn.execute(
            "INSERT INTO revocation (root, jti, at) VALUES (?, ?, ?) ON CONFLICT DO NOTHING",
            (root, jti, at),
        )

    def is_revoked(self, root: str, jti: str) -> bool:
        hit = self._conn.execute(
            "SELECT 1 FROM revocation WHERE root = ? AND jti = ?", (root, jti)
        ).fetchone()
        return hit is not None

    def get_idempotent(self, key: str) -> Optional[IdempotencyRecord]:
        row = self._conn.execute(
            "SELECT key, request_hash, response, created_at, expires_at FROM idempotency WHERE key = ? AND expires_at >= ?",
            (key, self._clock()),
        ).fetchone()
        if row is None:
            return None
        return IdempotencyRecord(
            key=row[0],
            request_hash=row[1],
            response=json.loads(row[2]),
            created_at=int(row[3]),
            expires_at=int(row[4]),
        )

    def put_idempotent(self, record: IdempotencyRecord) -> None:
        self._conn.execute("DELETE FROM idempotency WHERE expires_at < ?", (self._clock(),))
        self._conn.execute(
            """
            INSERT INTO idempotency (key, request_hash, response, created_at, expires_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(key) DO UPDATE SET
              request_hash = excluded.request_hash,
              response = excluded.response,
              created_at = excluded.created_at,
              expires_at = excluded.expires_at
            """,
            (
                record.key,
                record.request_hash,
                json.dumps(record.response),
                record.created_at,
                record.expires_at,
            ),
        )

    def get_reservation(self, spend_id: str) -> Optional[Reservation]:
        row = self._conn.execute(
            "SELECT doc FROM reservation WHERE id = ?", (spend_id,)
        ).fetchone()
        if row is None:
            return None
        return Reservation.from_doc(json.loads(row[0]))

    def put_reservation(self, res: Reservation) -> None:
        self._conn.execute(
            """
            INSERT INTO reservation
              (id, root, status, created_at, expires_at, has_directive, escalated, doc)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
              root = excluded.root,
              status = excluded.status,
              created_at = excluded.created_at,
              expires_at = excluded.expires_at,
              has_directive = excluded.has_directive,
              escalated = excluded.escalated,
              doc = excluded.doc
            """,
            (
                res.id,
                res.root,
                res.status,
                res.created_at,
                res.expires_at,
                0,
                0,
                json.dumps(res.to_doc()),
            ),
        )

    def append_history(self, root: str, event: SpendEvent) -> None:
        self._conn.execute(
            "INSERT INTO spend_history (root, ts, amount_scaled) VALUES (?, ?, ?)",
            (root, event.ts, str(event.amount_scaled)),
        )
        self._conn.execute(
            "DELETE FROM spend_history WHERE root = ? AND ts < ?",
            (root, self._clock() - HISTORY_RETENTION_SECONDS),
        )

    def history_since(self, root: str, since: int) -> list[SpendEvent]:
        rows = self._conn.execute(
            "SELECT ts, amount_scaled FROM spend_history WHERE root = ? AND ts >= ?",
            (root, since),
        ).fetchall()
        return [SpendEvent(ts=int(r[0]), amount_scaled=int(r[1])) for r in rows]

    def task_total(self, task_id: str) -> int:
        row = self._conn.execute(
            "SELECT total_scaled FROM task_total WHERE task_id = ?", (task_id,)
        ).fetchone()
        return 0 if row is None else int(row[0])

    def add_task_total(self, task_id: str, amount_scaled: int) -> None:
        next_val = self.task_total(task_id) + amount_scaled
        self._conn.execute(
            """
            INSERT INTO task_total (task_id, total_scaled) VALUES (?, ?)
            ON CONFLICT(task_id) DO UPDATE SET total_scaled = excluded.total_scaled
            """,
            (task_id, str(next_val)),
        )

    def merchant_seen(self, root: str, host: str) -> bool:
        hit = self._conn.execute(
            "SELECT 1 FROM merchant_seen WHERE root = ? AND host = ?", (root, host)
        ).fetchone()
        return hit is not None

    def mark_merchant(self, root: str, host: str) -> None:
        self._conn.execute(
            "INSERT INTO merchant_seen (root, host) VALUES (?, ?) ON CONFLICT DO NOTHING",
            (root, host),
        )

    def killed(self, root: str) -> bool:
        hit = self._conn.execute(
            "SELECT 1 FROM kill_switch WHERE root = ?", (root,)
        ).fetchone()
        return hit is not None

    def set_killed(self, root: str, on: bool) -> None:
        if on:
            self._conn.execute(
                "INSERT INTO kill_switch (root) VALUES (?) ON CONFLICT DO NOTHING", (root,)
            )
        else:
            self._conn.execute("DELETE FROM kill_switch WHERE root = ?", (root,))

    @staticmethod
    def _row_to_node(row: sqlite3.Row) -> MandateNode:
        return MandateNode(
            jti=row["jti"],
            parent=row["parent"],
            root=row["root"],
            issuer=row["issuer"] or "",
            token_hash=row["token_hash"],
            budget_scaled=None if row["budget_scaled"] is None else int(row["budget_scaled"]),
            currency=row["currency"],
            spent_scaled=int(row["spent_scaled"]),
            rate=None if row["rate"] is None else json.loads(row["rate"]),
            rate_events=json.loads(row["rate_events"]),
            revoked=bool(row["revoked"]),
            status_idx=None if row["status_idx"] is None else int(row["status_idx"]),
            exp=int(row["exp"]),
        )


class SqliteStore:
    """Durable, single-writer serialized SQLite spend store."""

    def __init__(
        self,
        location: str = ":memory:",
        *,
        clock: Optional[Callable[[], int]] = None,
        read_only: bool = False,
    ) -> None:
        self._clock = clock or (lambda: int(time.time()))
        self._read_only = read_only
        self._lock = threading.RLock()

        if read_only:
            if not location or location == ":memory:":
                raise ValueError("read_only SqliteStore requires an existing database file path")
            self._conn = sqlite3.connect(
                f"file:{location}?mode=ro",
                uri=True,
                isolation_level=None,
                check_same_thread=False,
            )
            self._conn.row_factory = sqlite3.Row
            self._conn.execute("PRAGMA query_only = ON")
            self._conn.execute("PRAGMA busy_timeout = 5000")
        else:
            self._conn = sqlite3.connect(
                location,
                isolation_level=None,
                check_same_thread=False,
            )
            self._conn.row_factory = sqlite3.Row
            if location != ":memory:":
                self._conn.execute("PRAGMA journal_mode = WAL")
            self._conn.execute("PRAGMA busy_timeout = 5000")
            self._conn.executescript(SQLITE_SCHEMA)

    def transact(self, fn: Callable[[SqliteTx], T]) -> T:
        """Execute `fn` inside a serialized `BEGIN IMMEDIATE` transaction."""
        if self._read_only:
            raise RuntimeError("this SqliteStore was opened read-only: transact is refused")
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                out = fn(SqliteTx(self._conn, self._clock))
                self._conn.execute("COMMIT")
                return out
            except BaseException:
                try:
                    self._conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise

    def read(self, fn: Callable[[SqliteTx], T]) -> T:
        """Execute a read-only closure without starting a write transaction."""
        with self._lock:
            return fn(SqliteTx(self._conn, self._clock))

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> "SqliteStore":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()
