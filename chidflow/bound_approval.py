"""Single-use approvals bound to the exact arguments of one tool call.

An approval is an HMAC over the SHA-256 of a canonical JSON encoding of the
arguments, plus the tool name and an expiry. The row is consumed with a
conditional UPDATE inside a SQLite transaction, so two concurrent callers
cannot both spend it.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Optional, Union


class CanonicalArgsError(TypeError):
    """Arguments cannot be encoded in the canonical form used for binding."""


@dataclass
class BoundApproval:
    approval_id: str
    tool_name: str
    args_hash: str
    canonical_args: str
    expires_at_ms: int
    signature: str


@dataclass
class ApprovalDecision:
    allowed: bool
    reason: str
    approval_id: str
    args_hash: str
    tool_name: str = ""
    payment_id: Optional[int] = None
    invoice_id: Optional[str] = None
    payee: Optional[str] = None
    amount_inr: Optional[int] = None
    currency: Optional[str] = None
    receipt_id: Optional[str] = None


def _ms(now: float) -> int:
    return int(now * 1000)


def canonicalize(value: Any) -> Any:
    """Return a JSON-ready value with sorted object keys.

    Floats are rejected so ``50000`` and ``50000.0`` cannot be treated as the
    same payment amount. Booleans are not integers.
    """
    if value is None or isinstance(value, str) or isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        raise CanonicalArgsError(
            "float arguments are not canonical; use an integer amount_inr"
        )
    if isinstance(value, dict):
        if any(not isinstance(key, str) for key in value):
            raise CanonicalArgsError("argument keys must be strings")
        return {key: canonicalize(value[key]) for key in sorted(value)}
    if isinstance(value, list):
        return [canonicalize(item) for item in value]
    raise CanonicalArgsError(f"unsupported argument type: {type(value).__name__}")


def canonical_json(value: Any) -> str:
    return json.dumps(
        canonicalize(value),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )


def hash_args(arguments: Dict[str, Any]) -> str:
    return hashlib.sha256(canonical_json(arguments).encode("utf-8")).hexdigest()


class BoundApprovalStore:
    """SQLite ledger of argument-bound, single-use, expiring approvals."""

    def __init__(self, db_path: Union[str, Path], signing_secret: str):
        if not signing_secret or not str(signing_secret).strip():
            raise ValueError("signing_secret is required")
        self.db_path = str(db_path)
        self._secret = str(signing_secret).encode("utf-8")
        self._ensure_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=5.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 5000")
        return conn

    def _ensure_schema(self) -> None:
        conn = self._connect()
        try:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS bound_approvals (
                    approval_id TEXT PRIMARY KEY,
                    tool_name TEXT NOT NULL,
                    args_hash TEXT NOT NULL,
                    canonical_args TEXT NOT NULL,
                    expires_at_ms INTEGER NOT NULL,
                    signature TEXT NOT NULL,
                    consumed_at_ms INTEGER
                );
                CREATE TABLE IF NOT EXISTS payments (
                    payment_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    approval_id TEXT NOT NULL UNIQUE,
                    tool_name TEXT NOT NULL,
                    invoice_id TEXT NOT NULL,
                    payee TEXT NOT NULL,
                    amount_inr INTEGER NOT NULL,
                    currency TEXT NOT NULL,
                    paid_at_ms INTEGER NOT NULL
                );
                """
            )
        finally:
            conn.close()

    def _sign(
        self,
        approval_id: str,
        tool_name: str,
        args_hash: str,
        expires_at_ms: int,
    ) -> str:
        payload = canonical_json(
            {
                "approval_id": approval_id,
                "tool_name": tool_name,
                "args_hash": args_hash,
                "expires_at_ms": expires_at_ms,
            }
        )
        return hmac.new(self._secret, payload.encode("utf-8"), hashlib.sha256).hexdigest()

    def issue(
        self,
        tool_name: str,
        arguments: Dict[str, Any],
        ttl_seconds: float,
        *,
        now: Optional[float] = None,
        approval_id: Optional[str] = None,
    ) -> BoundApproval:
        now_value = time.time() if now is None else now
        encoded = canonical_json(arguments)
        args_hash = hashlib.sha256(encoded.encode("utf-8")).hexdigest()
        approval_id = approval_id or secrets.token_hex(16)
        expires_at_ms = _ms(now_value) + int(ttl_seconds * 1000)
        signature = self._sign(approval_id, tool_name, args_hash, expires_at_ms)
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                """
                INSERT INTO bound_approvals (
                    approval_id, tool_name, args_hash, canonical_args,
                    expires_at_ms, signature, consumed_at_ms
                ) VALUES (?, ?, ?, ?, ?, ?, NULL)
                """,
                (approval_id, tool_name, args_hash, encoded, expires_at_ms, signature),
            )
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()
        return BoundApproval(
            approval_id=approval_id,
            tool_name=tool_name,
            args_hash=args_hash,
            canonical_args=encoded,
            expires_at_ms=expires_at_ms,
            signature=signature,
        )

    def _judge(
        self,
        row: Optional[sqlite3.Row],
        tool_name: str,
        arguments: Dict[str, Any],
        presented_hash: str,
        now_ms: int,
        approval_id: str,
    ) -> ApprovalDecision:
        if row is None:
            return ApprovalDecision(False, "unknown_approval", approval_id, presented_hash, tool_name)
        expected = self._sign(
            row["approval_id"],
            row["tool_name"],
            row["args_hash"],
            row["expires_at_ms"],
        )
        if not hmac.compare_digest(expected, row["signature"]):
            return ApprovalDecision(False, "bad_signature", row["approval_id"], presented_hash, tool_name)
        if row["tool_name"] != tool_name:
            return ApprovalDecision(False, "tool_mismatch", row["approval_id"], presented_hash, tool_name)
        if row["args_hash"] != presented_hash:
            stored = json.loads(row["canonical_args"])
            return ApprovalDecision(
                False,
                _mismatch_reason(stored, arguments),
                row["approval_id"],
                presented_hash,
                tool_name,
            )
        if row["consumed_at_ms"] is not None:
            return ApprovalDecision(False, "replay", row["approval_id"], presented_hash, tool_name)
        if row["expires_at_ms"] <= now_ms:
            return ApprovalDecision(False, "expired", row["approval_id"], presented_hash, tool_name)
        return ApprovalDecision(True, "ready", row["approval_id"], presented_hash, tool_name)

    def classify(
        self,
        approval_id: str,
        tool_name: str,
        arguments: Dict[str, Any],
        *,
        now: Optional[float] = None,
    ) -> ApprovalDecision:
        """Read-only check. Does not consume the approval."""
        now_ms = _ms(time.time() if now is None else now)
        presented_hash = hash_args(arguments)
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT * FROM bound_approvals WHERE approval_id = ?",
                (approval_id,),
            ).fetchone()
            return self._judge(row, tool_name, arguments, presented_hash, now_ms, approval_id)
        finally:
            conn.close()

    def execute(
        self,
        approval_id: str,
        tool_name: str,
        arguments: Dict[str, Any],
        *,
        now: Optional[float] = None,
    ) -> ApprovalDecision:
        """Consume a matching approval and record one payment, or reject.

        The UPDATE is conditional (unused, unexpired, same tool, same args hash)
        and runs in the same IMMEDIATE transaction as the payment insert.
        """
        now_value = time.time() if now is None else now
        now_ms = _ms(now_value)
        presented_hash = hash_args(arguments)
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT * FROM bound_approvals WHERE approval_id = ?",
                (approval_id,),
            ).fetchone()
            decision = self._judge(row, tool_name, arguments, presented_hash, now_ms, approval_id)
            if decision.reason != "ready":
                conn.execute("ROLLBACK")
                return decision
            updated = conn.execute(
                """
                UPDATE bound_approvals
                SET consumed_at_ms = ?
                WHERE approval_id = ?
                  AND consumed_at_ms IS NULL
                  AND expires_at_ms > ?
                  AND tool_name = ?
                  AND args_hash = ?
                """,
                (now_ms, approval_id, now_ms, tool_name, presented_hash),
            )
            if updated.rowcount != 1:
                conn.execute("ROLLBACK")
                return ApprovalDecision(False, "replay", approval_id, presented_hash, tool_name)
            stored = json.loads(row["canonical_args"])
            inserted = conn.execute(
                """
                INSERT INTO payments (
                    approval_id, tool_name, invoice_id, payee,
                    amount_inr, currency, paid_at_ms
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    approval_id,
                    tool_name,
                    stored["invoice_id"],
                    stored["payee"],
                    stored["amount_inr"],
                    stored["currency"],
                    now_ms,
                ),
            )
            conn.execute("COMMIT")
            return ApprovalDecision(
                True,
                "paid",
                approval_id,
                presented_hash,
                tool_name,
                payment_id=inserted.lastrowid,
                invoice_id=stored["invoice_id"],
                payee=stored["payee"],
                amount_inr=stored["amount_inr"],
                currency=stored["currency"],
            )
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()

    def payment_count(self) -> int:
        conn = self._connect()
        try:
            row = conn.execute("SELECT COUNT(*) AS n FROM payments").fetchone()
            return int(row["n"])
        finally:
            conn.close()


def _mismatch_reason(stored: Dict[str, Any], presented: Dict[str, Any]) -> str:
    amount_differs = stored.get("amount_inr") != presented.get("amount_inr")
    payee_differs = stored.get("payee") != presented.get("payee")
    if amount_differs and not payee_differs:
        return "amount_mismatch"
    if payee_differs and not amount_differs:
        return "payee_mismatch"
    return "args_mismatch"
