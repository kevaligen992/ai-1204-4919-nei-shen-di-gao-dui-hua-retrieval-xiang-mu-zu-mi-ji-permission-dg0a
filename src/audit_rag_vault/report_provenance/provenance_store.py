"""SQLite WAL persistence for inquiry receipts, direct citation edges, and revocation endorsements."""

from __future__ import annotations

import json
import sqlite3
from typing import Any, Iterable, Sequence

from audit_rag_vault.core import VaultWalDB

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS inquiry_report_receipts (
    inquiry_id TEXT PRIMARY KEY,
    report_id TEXT NOT NULL,
    request_digest TEXT NOT NULL,
    original_response_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    last_replayed_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_inquiry_receipts_report
    ON inquiry_report_receipts (report_id);

CREATE TABLE IF NOT EXISTS report_citation_edges (
    report_id TEXT NOT NULL,
    inquiry_id TEXT,
    revision_id TEXT NOT NULL,
    direct_conclusion_count INTEGER NOT NULL DEFAULT 0,
    citation_span_count INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    PRIMARY KEY (report_id, revision_id)
);
CREATE INDEX IF NOT EXISTS idx_report_citation_edges_revision
    ON report_citation_edges (revision_id);

CREATE TABLE IF NOT EXISTS revocation_impact_events (
    event_id TEXT PRIMARY KEY,
    revision_id TEXT NOT NULL UNIQUE,
    workpaper_id TEXT,
    revoked_at TEXT NOT NULL,
    reason TEXT,
    policy_version TEXT NOT NULL,
    adjudication TEXT NOT NULL,
    affected_report_count INTEGER NOT NULL,
    affected_conclusion_count INTEGER NOT NULL,
    impact_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS report_revocation_impacts (
    impact_id TEXT PRIMARY KEY,
    event_id TEXT NOT NULL,
    revision_id TEXT NOT NULL,
    report_id TEXT NOT NULL,
    inquiry_id TEXT,
    status TEXT NOT NULL,
    affected_conclusions_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE (event_id, report_id)
);
CREATE INDEX IF NOT EXISTS idx_report_revocation_impacts_report
    ON report_revocation_impacts (report_id);
CREATE INDEX IF NOT EXISTS idx_report_revocation_impacts_revision
    ON report_revocation_impacts (revision_id);
"""


class ReportProvenanceStore:
    """Durable direct-citation graph and non-destructive revocation impact ledger."""

    def __init__(self, db: VaultWalDB) -> None:
        self.db = db
        with self.db.connect() as conn:
            conn.executescript(_SCHEMA_SQL)

    # ------------------------------------------------------------------ receipts

    def upsert_inquiry_receipt(
        self,
        *,
        inquiry_id: str,
        report_id: str,
        request_digest: str,
        original_response: dict[str, Any],
        created_at: str,
    ) -> None:
        with self.db.connect() as conn:
            conn.execute(
                """
                INSERT INTO inquiry_report_receipts
                    (inquiry_id, report_id, request_digest, original_response_json, created_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(inquiry_id) DO NOTHING
                """,
                (
                    inquiry_id,
                    report_id,
                    request_digest,
                    json.dumps(original_response, ensure_ascii=False, sort_keys=True),
                    created_at,
                ),
            )

    def get_inquiry_receipt(self, inquiry_id: str) -> sqlite3.Row | None:
        with self.db.connect() as conn:
            return conn.execute(
                "SELECT * FROM inquiry_report_receipts WHERE inquiry_id = ?",
                (inquiry_id,),
            ).fetchone()

    def get_inquiry_receipt_by_report(self, report_id: str) -> sqlite3.Row | None:
        with self.db.connect() as conn:
            return conn.execute(
                "SELECT * FROM inquiry_report_receipts WHERE report_id = ? ORDER BY created_at ASC LIMIT 1",
                (report_id,),
            ).fetchone()

    def mark_inquiry_replayed(self, inquiry_id: str, replayed_at: str) -> None:
        with self.db.connect() as conn:
            conn.execute(
                "UPDATE inquiry_report_receipts SET last_replayed_at = ? WHERE inquiry_id = ?",
                (replayed_at, inquiry_id),
            )

    def count_inquiry_receipts(self) -> int:
        with self.db.connect() as conn:
            row = conn.execute("SELECT COUNT(*) AS n FROM inquiry_report_receipts").fetchone()
            return int(row["n"])

    # ------------------------------------------------------------- citation edges

    def upsert_citation_edges(
        self,
        *,
        report_id: str,
        inquiry_id: str | None,
        edges: Sequence[tuple[str, int, int]],
        created_at: str,
    ) -> None:
        if not edges:
            return
        with self.db.connect() as conn:
            for revision_id, conclusion_count, span_count in edges:
                conn.execute(
                    """
                    INSERT INTO report_citation_edges
                        (report_id, inquiry_id, revision_id, direct_conclusion_count,
                         citation_span_count, created_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(report_id, revision_id) DO UPDATE SET
                        inquiry_id = COALESCE(excluded.inquiry_id, report_citation_edges.inquiry_id),
                        direct_conclusion_count = MAX(
                            report_citation_edges.direct_conclusion_count,
                            excluded.direct_conclusion_count
                        ),
                        citation_span_count = MAX(
                            report_citation_edges.citation_span_count,
                            excluded.citation_span_count
                        )
                    """,
                    (report_id, inquiry_id, revision_id, conclusion_count, span_count, created_at),
                )

    def citation_edges_for_revision(self, revision_id: str) -> list[sqlite3.Row]:
        with self.db.connect() as conn:
            return list(
                conn.execute(
                    """
                    SELECT * FROM report_citation_edges
                    WHERE revision_id = ?
                    ORDER BY report_id ASC
                    """,
                    (revision_id,),
                ).fetchall()
            )

    def citation_edges_for_report(self, report_id: str) -> list[sqlite3.Row]:
        with self.db.connect() as conn:
            return list(
                conn.execute(
                    "SELECT * FROM report_citation_edges WHERE report_id = ? ORDER BY revision_id ASC",
                    (report_id,),
                ).fetchall()
            )

    def report_ids_citing_revisions(self, revision_ids: Iterable[str]) -> set[str]:
        ids = tuple(dict.fromkeys(revision_ids))
        if not ids:
            return set()
        placeholders = ",".join("?" for _ in ids)
        with self.db.connect() as conn:
            rows = conn.execute(
                f"SELECT DISTINCT report_id FROM report_citation_edges WHERE revision_id IN ({placeholders})",
                ids,
            ).fetchall()
        return {str(row["report_id"]) for row in rows}

    # ------------------------------------------------------- revocation impacts

    def upsert_revocation_event(
        self,
        *,
        event_id: str,
        revision_id: str,
        workpaper_id: str | None,
        revoked_at: str,
        reason: str | None,
        policy_version: str,
        adjudication: str,
        affected_report_count: int,
        affected_conclusion_count: int,
        impact_json: dict[str, Any],
    ) -> None:
        with self.db.connect() as conn:
            conn.execute(
                """
                INSERT INTO revocation_impact_events
                    (event_id, revision_id, workpaper_id, revoked_at, reason,
                     policy_version, adjudication, affected_report_count,
                     affected_conclusion_count, impact_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(revision_id) DO UPDATE SET
                    event_id = excluded.event_id,
                    workpaper_id = excluded.workpaper_id,
                    revoked_at = excluded.revoked_at,
                    reason = excluded.reason,
                    policy_version = excluded.policy_version,
                    adjudication = excluded.adjudication,
                    affected_report_count = excluded.affected_report_count,
                    affected_conclusion_count = excluded.affected_conclusion_count,
                    impact_json = excluded.impact_json
                """,
                (
                    event_id,
                    revision_id,
                    workpaper_id,
                    revoked_at,
                    reason,
                    policy_version,
                    adjudication,
                    affected_report_count,
                    affected_conclusion_count,
                    json.dumps(impact_json, ensure_ascii=False, sort_keys=True),
                ),
            )

    def get_revocation_event(self, revision_id: str) -> sqlite3.Row | None:
        with self.db.connect() as conn:
            return conn.execute(
                "SELECT * FROM revocation_impact_events WHERE revision_id = ?",
                (revision_id,),
            ).fetchone()

    def list_revocation_events(self) -> list[sqlite3.Row]:
        with self.db.connect() as conn:
            return list(
                conn.execute(
                    "SELECT * FROM revocation_impact_events ORDER BY revoked_at ASC, revision_id ASC"
                ).fetchall()
            )

    def upsert_report_impact(
        self,
        *,
        impact_id: str,
        event_id: str,
        revision_id: str,
        report_id: str,
        inquiry_id: str | None,
        status: str,
        affected_conclusions: Sequence[dict[str, Any]],
        created_at: str,
    ) -> None:
        with self.db.connect() as conn:
            conn.execute(
                """
                INSERT INTO report_revocation_impacts
                    (impact_id, event_id, revision_id, report_id, inquiry_id,
                     status, affected_conclusions_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(event_id, report_id) DO UPDATE SET
                    impact_id = excluded.impact_id,
                    revision_id = excluded.revision_id,
                    inquiry_id = COALESCE(excluded.inquiry_id, report_revocation_impacts.inquiry_id),
                    status = excluded.status,
                    affected_conclusions_json = excluded.affected_conclusions_json
                """,
                (
                    impact_id,
                    event_id,
                    revision_id,
                    report_id,
                    inquiry_id,
                    status,
                    json.dumps(list(affected_conclusions), ensure_ascii=False, sort_keys=True),
                    created_at,
                ),
            )

    def impacts_for_report(self, report_id: str) -> list[sqlite3.Row]:
        with self.db.connect() as conn:
            return list(
                conn.execute(
                    """
                    SELECT * FROM report_revocation_impacts
                    WHERE report_id = ?
                    ORDER BY created_at ASC, revision_id ASC
                    """,
                    (report_id,),
                ).fetchall()
            )

    def impacts_for_event(self, event_id: str) -> list[sqlite3.Row]:
        with self.db.connect() as conn:
            return list(
                conn.execute(
                    "SELECT * FROM report_revocation_impacts WHERE event_id = ? ORDER BY report_id ASC",
                    (event_id,),
                ).fetchall()
            )

    # ------------------------------------------------------------- journal read

    def read_journal_rows(self) -> list[sqlite3.Row]:
        """Read M7 journal rows when the shared ledger schema is available."""
        try:
            with self.db.connect() as conn:
                return list(
                    conn.execute(
                        """
                        SELECT entry_id, session_id, auditor_id, engagement_id, query_ts,
                               cited_revisions_json, report_payload_json
                        FROM audit_rag_journal
                        ORDER BY rowid ASC
                        """
                    ).fetchall()
                )
        except sqlite3.Error:
            return []

    def read_revision_rows(self) -> list[sqlite3.Row]:
        """Read M5 revision rows when the shared lineage schema is available."""
        try:
            with self.db.connect() as conn:
                return list(
                    conn.execute(
                        "SELECT revision_id, workpaper_id, supersedes_id, status FROM workpaper_revisions"
                    ).fetchall()
                )
        except sqlite3.Error:
            return []
