"""Contracts for historical report provenance, revocation impact, and inquiry idempotency.

The adjudication deliberately avoids two extremes:

* It never rewrites or globally voids an archived verification report.
* It does not leave the linkage as an unowned "pending review" hint.

Instead, a later revocation creates a deterministic, durable endorsement on the
exact report conclusions that directly cited the revoked revision.  The original
report remains an immutable point-in-time audit artifact; the endorsement makes
the stale provenance unambiguous for every later receipt and export.
"""

from __future__ import annotations

import dataclasses
from typing import Any

PROVENANCE_POLICY_VERSION = "historical-report-provenance-2026.12.06"

# The system's formal ruling over the two unsuitable options in the task.
ADJUDICATION_ID = (
    "IMMUTABLE_ARCHIVED_REPORT_WITH_DIRECT_CITATION_REVOCATION_ENDORSEMENT"
)
ADJUDICATION_RULING = (
    "历史核验报告是出具时点的归档证据，事后撤销底稿不溯及改写或整体标废原报告；"
    "系统实时锁定曾直接引用被撤销 revision 的具体结论，在报告回执与合规台账上追加"
    "“来源已废止、结论不得作为当前依据”的确定性溯源背书。未直接引用该 revision 的报告"
    "（包括仅采信替代稿或同工作底稿其他版本的报告）不进入波及集合，也不沿替代链扩散。"
)

PROVENANCE_CLEAN = "PROVENANCE_CLEAN"
PROVENANCE_SOURCE_REVOKED = "DIRECT_CITATION_SOURCE_REVOKED_AFFECTED"

IMPACT_STATUS_CONFIRMED = "CONFIRMED_SOURCE_REVOKED_HISTORICAL_CONCLUSION"
CONCLUSION_STATUS_SOURCE_REVOKED = "SOURCE_REVOKED_STALE_HISTORICAL_CONCLUSION"

SCOPE_DIRECT_CITATION_ONLY = "EXACT_DIRECT_CITATION_EDGES_ONLY"


@dataclasses.dataclass(frozen=True)
class AffectedHistoricalConclusion:
    """One archived conclusion/sentence whose verified citation includes a revoked revision."""

    report_id: str
    inquiry_id: str | None
    conclusion_id: str
    sentence_index: int | None
    conclusion_text: str
    revision_id: str
    workpaper_id: str | None
    report_query_ts: str | None
    status: str = CONCLUSION_STATUS_SOURCE_REVOKED
    citation_spans: tuple[dict[str, Any], ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "report_id": self.report_id,
            "inquiry_id": self.inquiry_id,
            "conclusion_id": self.conclusion_id,
            "sentence_index": self.sentence_index,
            "conclusion_text": self.conclusion_text,
            "revision_id": self.revision_id,
            "workpaper_id": self.workpaper_id,
            "report_query_ts": self.report_query_ts,
            "status": self.status,
            "citation_spans": [dict(span) for span in self.citation_spans],
        }


@dataclasses.dataclass(frozen=True)
class ReportRevocationImpact:
    """Impact bundle attached to one historical report for one revoked revision."""

    report_id: str
    inquiry_id: str | None
    session_id: str | None
    auditor_id: str | None
    engagement_id: str | None
    report_query_ts: str | None
    revision_id: str
    event_id: str
    impact_id: str
    status: str
    affected_historical_conclusions: tuple[AffectedHistoricalConclusion, ...]

    def to_dict(self) -> dict[str, Any]:
        conclusions = [c.to_dict() for c in self.affected_historical_conclusions]
        return {
            "report_id": self.report_id,
            "inquiry_id": self.inquiry_id,
            "session_id": self.session_id,
            "auditor_id": self.auditor_id,
            "engagement_id": self.engagement_id,
            "report_query_ts": self.report_query_ts,
            "revision_id": self.revision_id,
            "event_id": self.event_id,
            "impact_id": self.impact_id,
            "status": self.status,
            "report_voided": False,
            "archive_preserved": True,
            "affected_historical_conclusions": conclusions,
            "affected_conclusions": conclusions,
            "affected_conclusion_count": len(conclusions),
        }


@dataclasses.dataclass(frozen=True)
class RevocationImpactNotice:
    """Real-time revocation linkage result returned by the revocation entrypoint."""

    event_id: str
    revision_id: str
    workpaper_id: str | None
    revoked_at: str
    reason: str | None
    policy_version: str
    adjudication: str
    ruling: str
    scope: str
    direct_citation_only: bool
    traverses_supersedes_chain: bool
    affected_report_count: int
    affected_conclusion_count: int
    affected_reports: tuple[ReportRevocationImpact, ...]
    same_workpaper_other_revision_reports_excluded: tuple[str, ...] = ()

    @property
    def affected_historical_conclusions(self) -> tuple[AffectedHistoricalConclusion, ...]:
        result: list[AffectedHistoricalConclusion] = []
        for report in self.affected_reports:
            result.extend(report.affected_historical_conclusions)
        return tuple(result)

    def to_dict(self) -> dict[str, Any]:
        conclusions = [c.to_dict() for c in self.affected_historical_conclusions]
        reports = [r.to_dict() for r in self.affected_reports]
        return {
            "event_id": self.event_id,
            "revision_id": self.revision_id,
            "workpaper_id": self.workpaper_id,
            "revoked_at": self.revoked_at,
            "reason": self.reason,
            "policy_version": self.policy_version,
            "adjudication": self.adjudication,
            "ruling": self.ruling,
            "scope": self.scope,
            "direct_citation_only": self.direct_citation_only,
            "traverses_supersedes_chain": self.traverses_supersedes_chain,
            "affected_report_count": self.affected_report_count,
            "affected_conclusion_count": self.affected_conclusion_count,
            "affected_reports": reports,
            "reports": reports,
            "affected_historical_conclusions": conclusions,
            "impacted_reports": [
                {
                    "report_id": r.report_id,
                    "inquiry_id": r.inquiry_id,
                    "affected_conclusion_count": len(r.affected_historical_conclusions),
                }
                for r in self.affected_reports
            ],
            "same_workpaper_other_revision_reports_excluded": list(
                self.same_workpaper_other_revision_reports_excluded
            ),
        }


@dataclasses.dataclass(frozen=True)
class ReportProvenance:
    """Live provenance receipt view for one archived report/entry."""

    report_id: str
    inquiry_id: str | None
    status: str
    policy_version: str
    adjudication: str
    archive_preserved: bool
    report_voided: bool
    direct_cited_revision_ids: tuple[str, ...]
    affected_revision_ids: tuple[str, ...]
    affected_historical_conclusions: tuple[AffectedHistoricalConclusion, ...]
    revocation_events: tuple[dict[str, Any], ...]

    def to_dict(self) -> dict[str, Any]:
        conclusions = [c.to_dict() for c in self.affected_historical_conclusions]
        return {
            "report_id": self.report_id,
            "inquiry_id": self.inquiry_id,
            "status": self.status,
            "policy_version": self.policy_version,
            "adjudication": self.adjudication,
            "ruling": ADJUDICATION_RULING,
            "archive_preserved": self.archive_preserved,
            "report_voided": self.report_voided,
            "direct_cited_revision_ids": list(self.direct_cited_revision_ids),
            "affected_revision_ids": list(self.affected_revision_ids),
            "affected_historical_conclusions": conclusions,
            "affected_conclusions": conclusions,
            "affected_conclusion_count": len(conclusions),
            "revocation_events": [dict(event) for event in self.revocation_events],
        }


@dataclasses.dataclass(frozen=True)
class InquiryReplay:
    """Idempotent replay result for a timeout-retried inquiry number."""

    inquiry_id: str
    report_id: str
    request_digest: str
    idempotent_replay: bool
    response: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "inquiry_id": self.inquiry_id,
            "report_id": self.report_id,
            "request_digest": self.request_digest,
            "idempotent_replay": self.idempotent_replay,
            "response": self.response,
        }
