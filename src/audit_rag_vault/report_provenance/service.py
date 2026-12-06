"""Public facade for historical report provenance adjudication and inquiry idempotency."""

from __future__ import annotations

import datetime as dt
import json
from typing import Any, Mapping, Sequence

from audit_rag_vault.core import AuditVaultError, VaultWalDB, compute_stable_digest

from .contracts import (
    ADJUDICATION_ID,
    ADJUDICATION_RULING,
    IMPACT_STATUS_CONFIRMED,
    PROVENANCE_CLEAN,
    PROVENANCE_POLICY_VERSION,
    PROVENANCE_SOURCE_REVOKED,
    SCOPE_DIRECT_CITATION_ONLY,
    AffectedHistoricalConclusion,
    InquiryReplay,
    ReportProvenance,
    ReportRevocationImpact,
    RevocationImpactNotice,
)
from .provenance_store import ReportProvenanceStore


def _utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00", "Z")


class HistoricalReportProvenanceService:
    """Adjudicates later workpaper revocation against archived direct-citation reports.

    The service is intentionally append-oriented: journal/report originals are not
    mutated.  Revocation creates deterministic impact endorsements keyed by exact
    ``report_id + revision_id`` citation edges.
    """

    def __init__(self, db: VaultWalDB, policy_version: str = PROVENANCE_POLICY_VERSION) -> None:
        self.db = db
        self.policy_version = policy_version
        self.store = ReportProvenanceStore(db)

    # ------------------------------------------------------------- report intake

    def record_journal_entry(
        self,
        entry: Any,
        *,
        inquiry_id: str | None = None,
        original_response: dict[str, Any] | None = None,
        request_digest: str | None = None,
        recorded_at: str | None = None,
    ) -> ReportProvenance:
        """Index a persisted journal report's exact direct citation edges and receipt."""
        now = recorded_at or _utc_now_iso()
        report_id = str(entry.entry_id)
        inquiry_key = self._normalize_key(inquiry_id)
        cited_ids = tuple(str(rid) for rid in (getattr(entry, "cited_revision_ids", ()) or ()))
        payload = getattr(entry, "report_payload", None) or {}
        stats = self._citation_stats(payload, cited_ids)

        edges: list[tuple[str, int, int]] = []
        for revision_id in cited_ids:
            conclusion_count, span_count = stats.get(revision_id, (1, 0))
            edges.append((revision_id, max(1, conclusion_count), span_count))
        self.store.upsert_citation_edges(
            report_id=report_id,
            inquiry_id=inquiry_key,
            edges=edges,
            created_at=now,
        )

        if inquiry_key and original_response is not None:
            self.store.upsert_inquiry_receipt(
                inquiry_id=inquiry_key,
                report_id=report_id,
                request_digest=str(request_digest or compute_stable_digest(original_response)),
                original_response=original_response,
                created_at=now,
            )

        self._reconcile_existing_revocation_impacts(report_id)
        return self.get_report_provenance(report_id, inquiry_id=inquiry_key)

    # Backward-compatible expressive aliases for orchestration/tests.
    def register_report_receipt(self, *args: Any, **kwargs: Any) -> ReportProvenance:
        return self.record_journal_entry(*args, **kwargs)

    def issue_inquiry_receipt(self, *args: Any, **kwargs: Any) -> ReportProvenance:
        return self.record_journal_entry(*args, **kwargs)

    # --------------------------------------------------------- idempotent retry

    def get_inquiry_replay(
        self,
        inquiry_id: str,
        request_digest: str | None = None,
    ) -> InquiryReplay | None:
        """Return the original report for a retried inquiry number without re-executing it."""
        key = self._normalize_key(inquiry_id)
        if not key:
            return None
        row = self.store.get_inquiry_receipt(key)
        if row is None:
            return None

        stored_digest = str(row["request_digest"])
        if request_digest is not None and request_digest != stored_digest:
            raise AuditVaultError(
                "IDEMPOTENCY_KEY_CONFLICT",
                "Same inquiry_id was reused with a different request payload",
                {
                    "inquiry_id": key,
                    "stored_request_digest": stored_digest,
                    "request_digest": request_digest,
                },
            )

        response = json.loads(str(row["original_response_json"]))
        provenance = self.get_report_provenance(str(row["report_id"]), inquiry_id=key)
        response["inquiry_id"] = key
        response["report_id"] = str(row["report_id"])
        response["idempotent_replay"] = True
        response["report_provenance"] = provenance.to_dict()
        response["affected_historical_conclusions"] = provenance.to_dict()[
            "affected_historical_conclusions"
        ]
        self.store.mark_inquiry_replayed(key, _utc_now_iso())
        return InquiryReplay(
            inquiry_id=key,
            report_id=str(row["report_id"]),
            request_digest=stored_digest,
            idempotent_replay=True,
            response=response,
        )

    def replay_inquiry(self, inquiry_id: str, request_digest: str | None = None) -> dict[str, Any] | None:
        replay = self.get_inquiry_replay(inquiry_id, request_digest)
        return replay.response if replay is not None else None

    # ------------------------------------------------------- revocation linkage

    def adjudicate_revocation(
        self,
        revision_id: str,
        *,
        reason: str | None = None,
        revoked_at: str | None = None,
    ) -> RevocationImpactNotice:
        """Immediately link every archived report that directly cited ``revision_id``.

        Propagation uses exact citation edges only.  It does not walk
        ``supersedes_id`` and therefore never touches reports that cite a replacement.
        """
        target = str(revision_id)
        existing_event = self.store.get_revocation_event(target)
        event_id = str(existing_event["event_id"]) if existing_event else self._event_id(target)
        event_revoked_at = (
            str(existing_event["revoked_at"]) if existing_event else (revoked_at or _utc_now_iso())
        )
        event_reason = reason if reason is not None else (
            str(existing_event["reason"]) if existing_event and existing_event["reason"] is not None else None
        )

        revision_rows = self.store.read_revision_rows()
        revision_by_id = {str(r["revision_id"]): r for r in revision_rows}
        target_revision = revision_by_id.get(target)
        workpaper_id = (
            str(target_revision["workpaper_id"]) if target_revision is not None and target_revision["workpaper_id"] is not None else None
        )

        journal_rows = self.store.read_journal_rows()
        journal_by_id = {str(r["entry_id"]): r for r in journal_rows}

        affected_report_ids = {str(r["report_id"]) for r in self.store.citation_edges_for_revision(target)}

        # Fallback for ledger rows written through M7 before a provenance edge exists.
        for row in journal_rows:
            try:
                cited = json.loads(str(row["cited_revisions_json"] or "[]"))
            except json.JSONDecodeError:
                cited = []
            if target in {str(rid) for rid in cited}:
                affected_report_ids.add(str(row["entry_id"]))
                self._index_journal_row_edges(row, target)

        report_impacts: list[ReportRevocationImpact] = []
        all_conclusions: list[AffectedHistoricalConclusion] = []

        for report_id in sorted(affected_report_ids):
            journal_row = journal_by_id.get(report_id)
            edge_row = next(
                (e for e in self.store.citation_edges_for_report(report_id) if str(e["revision_id"]) == target),
                None,
            )
            receipt_row = self.store.get_inquiry_receipt_by_report(report_id)
            inquiry_id = (
                str(edge_row["inquiry_id"]) if edge_row is not None and edge_row["inquiry_id"] else None
            ) or (str(receipt_row["inquiry_id"]) if receipt_row is not None else None)

            payload: dict[str, Any] = {}
            session_id = auditor_id = engagement_id = query_ts = None
            if journal_row is not None:
                session_id = journal_row["session_id"]
                auditor_id = journal_row["auditor_id"]
                engagement_id = journal_row["engagement_id"]
                query_ts = journal_row["query_ts"]
                try:
                    payload = json.loads(str(journal_row["report_payload_json"] or "{}"))
                except json.JSONDecodeError:
                    payload = {}

            conclusions = self._extract_conclusions(
                report_id=report_id,
                inquiry_id=inquiry_id,
                report_query_ts=str(query_ts) if query_ts is not None else None,
                payload=payload,
                revision_id=target,
                workpaper_id=workpaper_id,
            )
            if not conclusions:
                conclusions = (
                    AffectedHistoricalConclusion(
                        report_id=report_id,
                        inquiry_id=inquiry_id,
                        conclusion_id=f"{report_id}:CITATION:{target}",
                        sentence_index=None,
                        conclusion_text=(
                            f"该历史核验报告曾直接引用已撤销底稿版本 {target}；"
                            "原始结论按出具时点归档，现其来源已废止。"
                        ),
                        revision_id=target,
                        workpaper_id=workpaper_id,
                        report_query_ts=str(query_ts) if query_ts is not None else None,
                    ),
                )

            impact_id = self._impact_id(event_id, report_id)
            impact = ReportRevocationImpact(
                report_id=report_id,
                inquiry_id=inquiry_id,
                session_id=str(session_id) if session_id is not None else None,
                auditor_id=str(auditor_id) if auditor_id is not None else None,
                engagement_id=str(engagement_id) if engagement_id is not None else None,
                report_query_ts=str(query_ts) if query_ts is not None else None,
                revision_id=target,
                event_id=event_id,
                impact_id=impact_id,
                status=IMPACT_STATUS_CONFIRMED,
                affected_historical_conclusions=tuple(conclusions),
            )
            report_impacts.append(impact)
            all_conclusions.extend(conclusions)

            self.store.upsert_report_impact(
                impact_id=impact_id,
                event_id=event_id,
                revision_id=target,
                report_id=report_id,
                inquiry_id=inquiry_id,
                status=impact.status,
                affected_conclusions=impact.to_dict()["affected_historical_conclusions"],
                created_at=event_revoked_at,
            )

        excluded_same_workpaper = self._reports_citing_other_versions(
            target=target,
            workpaper_id=workpaper_id,
            revision_by_id=revision_by_id,
            affected_report_ids=affected_report_ids,
        )
        notice = RevocationImpactNotice(
            event_id=event_id,
            revision_id=target,
            workpaper_id=workpaper_id,
            revoked_at=event_revoked_at,
            reason=event_reason,
            policy_version=self.policy_version,
            adjudication=ADJUDICATION_ID,
            ruling=ADJUDICATION_RULING,
            scope=SCOPE_DIRECT_CITATION_ONLY,
            direct_citation_only=True,
            traverses_supersedes_chain=False,
            affected_report_count=len(report_impacts),
            affected_conclusion_count=len(all_conclusions),
            affected_reports=tuple(report_impacts),
            same_workpaper_other_revision_reports_excluded=tuple(excluded_same_workpaper),
        )
        self.store.upsert_revocation_event(
            event_id=event_id,
            revision_id=target,
            workpaper_id=workpaper_id,
            revoked_at=event_revoked_at,
            reason=event_reason,
            policy_version=self.policy_version,
            adjudication=ADJUDICATION_ID,
            affected_report_count=notice.affected_report_count,
            affected_conclusion_count=notice.affected_conclusion_count,
            impact_json=notice.to_dict(),
        )
        return notice

    def link_revocation(self, revision_id: str, **kwargs: Any) -> RevocationImpactNotice:
        """Semantic alias used by orchestration entrypoints."""
        return self.adjudicate_revocation(revision_id, **kwargs)

    def get_revocation_impact_dict(self, revision_id: str) -> dict[str, Any] | None:
        row = self.store.get_revocation_event(revision_id)
        if row is None:
            return None
        try:
            return dict(json.loads(str(row["impact_json"] or "{}")))
        except json.JSONDecodeError:
            return None

    def list_revocation_events(self) -> list[dict[str, Any]]:
        result: list[dict[str, Any]] = []
        for row in self.store.list_revocation_events():
            try:
                result.append(dict(json.loads(str(row["impact_json"] or "{}"))))
            except json.JSONDecodeError:
                result.append(
                    {
                        "event_id": str(row["event_id"]),
                        "revision_id": str(row["revision_id"]),
                        "revoked_at": str(row["revoked_at"]),
                    }
                )
        return result

    # ------------------------------------------------------------- provenance

    def get_report_provenance(
        self,
        report_id: str,
        *,
        inquiry_id: str | None = None,
    ) -> ReportProvenance:
        edges = self.store.citation_edges_for_report(report_id)
        cited_ids = tuple(sorted({str(e["revision_id"]) for e in edges}))
        resolved_inquiry_id = self._normalize_key(inquiry_id)
        if resolved_inquiry_id is None:
            edge_inquiry = next(
                (str(e["inquiry_id"]) for e in edges if e["inquiry_id"] is not None),
                None,
            )
            receipt_row = self.store.get_inquiry_receipt_by_report(report_id)
            resolved_inquiry_id = edge_inquiry or (
                str(receipt_row["inquiry_id"]) if receipt_row is not None else None
            )
        impact_rows = self.store.impacts_for_report(report_id)

        conclusions: list[AffectedHistoricalConclusion] = []
        affected_revisions: set[str] = set()
        events: list[dict[str, Any]] = []

        for row in impact_rows:
            revision_id = str(row["revision_id"])
            affected_revisions.add(revision_id)
            try:
                raw_conclusions = json.loads(str(row["affected_conclusions_json"] or "[]"))
            except json.JSONDecodeError:
                raw_conclusions = []
            for raw in raw_conclusions:
                spans = tuple(raw.get("citation_spans") or ())
                conclusions.append(
                    AffectedHistoricalConclusion(
                        report_id=str(raw.get("report_id", report_id)),
                        inquiry_id=raw.get("inquiry_id") or inquiry_id,
                        conclusion_id=str(raw.get("conclusion_id", f"{report_id}:{revision_id}")),
                        sentence_index=raw.get("sentence_index"),
                        conclusion_text=str(raw.get("conclusion_text", "")),
                        revision_id=str(raw.get("revision_id", revision_id)),
                        workpaper_id=raw.get("workpaper_id"),
                        report_query_ts=raw.get("report_query_ts"),
                        status=str(raw.get("status", IMPACT_STATUS_CONFIRMED)),
                        citation_spans=spans,
                    )
                )
            event_row = self.store.get_revocation_event(revision_id)
            if event_row is not None:
                events.append(
                    {
                        "event_id": str(event_row["event_id"]),
                        "revision_id": revision_id,
                        "workpaper_id": event_row["workpaper_id"],
                        "revoked_at": str(event_row["revoked_at"]),
                        "reason": event_row["reason"],
                        "policy_version": str(event_row["policy_version"]),
                        "adjudication": str(event_row["adjudication"]),
                    }
                )

        status = PROVENANCE_SOURCE_REVOKED if impact_rows else PROVENANCE_CLEAN
        return ReportProvenance(
            report_id=report_id,
            inquiry_id=resolved_inquiry_id,
            status=status,
            policy_version=self.policy_version,
            adjudication=ADJUDICATION_ID,
            archive_preserved=True,
            report_voided=False,
            direct_cited_revision_ids=cited_ids,
            affected_revision_ids=tuple(sorted(affected_revisions)),
            affected_historical_conclusions=tuple(conclusions),
            revocation_events=tuple(events),
        )

    def annotate_journal_entry(self, entry: Any) -> dict[str, Any]:
        return self.get_report_provenance(str(entry.entry_id)).to_dict()

    def registry_snapshot(self) -> dict[str, Any]:
        events = self.list_revocation_events()
        return {
            "policy_version": self.policy_version,
            "adjudication": ADJUDICATION_ID,
            "ruling": ADJUDICATION_RULING,
            "scope": SCOPE_DIRECT_CITATION_ONLY,
            "inquiry_receipt_count": self.store.count_inquiry_receipts(),
            "revocation_event_count": len(events),
            "revocation_events": events,
        }

    # ------------------------------------------------------------- internals

    def _reconcile_existing_revocation_impacts(self, report_id: str) -> None:
        for edge in self.store.citation_edges_for_report(report_id):
            revision_id = str(edge["revision_id"])
            if self.store.get_revocation_event(revision_id) is not None:
                self.adjudicate_revocation(revision_id)

    def _index_journal_row_edges(self, row: Any, target_revision: str) -> None:
        try:
            payload = json.loads(str(row["report_payload_json"] or "{}"))
        except json.JSONDecodeError:
            payload = {}
        cited = json.loads(str(row["cited_revisions_json"] or "[]"))
        stats = self._citation_stats(payload, [str(rid) for rid in cited])
        edges = [(target_revision, *stats.get(target_revision, (1, 0)))]
        self.store.upsert_citation_edges(
            report_id=str(row["entry_id"]),
            inquiry_id=None,
            edges=edges,
            created_at=_utc_now_iso(),
        )

    @staticmethod
    def _citation_stats(
        payload: Mapping[str, Any],
        cited_revision_ids: Sequence[str],
    ) -> dict[str, tuple[int, int]]:
        stats: dict[str, list[int]] = {rid: [0, 0] for rid in cited_revision_ids}
        verification = payload.get("verification") if isinstance(payload, Mapping) else None
        sentences = verification.get("sentences") if isinstance(verification, Mapping) else None
        if isinstance(sentences, Sequence) and not isinstance(sentences, (str, bytes)):
            for sentence in sentences:
                if not isinstance(sentence, Mapping):
                    continue
                citations = sentence.get("citations") or ()
                matching_revisions: set[str] = set()
                for citation in citations:
                    if not isinstance(citation, Mapping):
                        continue
                    rid = citation.get("revision_id")
                    if rid is None:
                        continue
                    rid = str(rid)
                    stats.setdefault(rid, [0, 0])
                    stats[rid][1] += 1
                    matching_revisions.add(rid)
                for rid in matching_revisions:
                    stats[rid][0] += 1
        for rid in cited_revision_ids:
            if stats.get(rid, [0, 0])[0] == 0:
                stats[rid][0] = 1
        return {rid: (counts[0], counts[1]) for rid, counts in stats.items()}

    @staticmethod
    def _extract_conclusions(
        *,
        report_id: str,
        inquiry_id: str | None,
        report_query_ts: str | None,
        payload: Mapping[str, Any],
        revision_id: str,
        workpaper_id: str | None,
    ) -> tuple[AffectedHistoricalConclusion, ...]:
        conclusions: list[AffectedHistoricalConclusion] = []
        verification = payload.get("verification") if isinstance(payload, Mapping) else None
        sentences = verification.get("sentences") if isinstance(verification, Mapping) else None
        if not isinstance(sentences, Sequence) or isinstance(sentences, (str, bytes)):
            return ()

        for sentence in sentences:
            if not isinstance(sentence, Mapping):
                continue
            citations = sentence.get("citations") or ()
            matching_spans = tuple(
                dict(citation)
                for citation in citations
                if isinstance(citation, Mapping) and str(citation.get("revision_id") or "") == revision_id
            )
            if not matching_spans:
                continue
            sentence_index = sentence.get("sentence_index")
            try:
                index_value = int(sentence_index) if sentence_index is not None else None
            except (TypeError, ValueError):
                index_value = None
            span_workpaper = next(
                (span.get("workpaper_id") for span in matching_spans if span.get("workpaper_id")),
                workpaper_id,
            )
            conclusions.append(
                AffectedHistoricalConclusion(
                    report_id=report_id,
                    inquiry_id=inquiry_id,
                    conclusion_id=f"{report_id}:S{index_value if index_value is not None else len(conclusions)}:{revision_id}",
                    sentence_index=index_value,
                    conclusion_text=str(sentence.get("sentence_text") or "历史核验结论"),
                    revision_id=revision_id,
                    workpaper_id=str(span_workpaper) if span_workpaper is not None else None,
                    report_query_ts=report_query_ts,
                    citation_spans=matching_spans,
                )
            )
        return tuple(conclusions)

    def _reports_citing_other_versions(
        self,
        *,
        target: str,
        workpaper_id: str | None,
        revision_by_id: Mapping[str, Any],
        affected_report_ids: set[str],
    ) -> list[str]:
        if not workpaper_id:
            return []
        other_revision_ids = [
            rid
            for rid, row in revision_by_id.items()
            if rid != target and str(row["workpaper_id"]) == workpaper_id
        ]
        candidate_ids = self.store.report_ids_citing_revisions(other_revision_ids)
        return sorted(candidate_ids - affected_report_ids)

    @staticmethod
    def _normalize_key(value: str | None) -> str | None:
        if value is None:
            return None
        key = str(value).strip()
        return key or None

    @staticmethod
    def _event_id(revision_id: str) -> str:
        return f"RIE-{compute_stable_digest({'revision_id': revision_id})[:16].upper()}"

    @staticmethod
    def _impact_id(event_id: str, report_id: str) -> str:
        return f"RPI-{compute_stable_digest({'event_id': event_id, 'report_id': report_id})[:16].upper()}"
