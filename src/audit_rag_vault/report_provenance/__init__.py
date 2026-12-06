"""Historical report provenance, direct-citation revocation impact, and inquiry idempotency."""

from .contracts import (
    ADJUDICATION_ID,
    ADJUDICATION_RULING,
    PROVENANCE_POLICY_VERSION,
    PROVENANCE_CLEAN,
    PROVENANCE_SOURCE_REVOKED,
    SCOPE_DIRECT_CITATION_ONLY,
    AffectedHistoricalConclusion,
    InquiryReplay,
    ReportProvenance,
    ReportRevocationImpact,
    RevocationImpactNotice,
)
from .service import HistoricalReportProvenanceService

# Concise alias for callers that prefer the domain concept "ReportProvenanceService".
ReportProvenanceService = HistoricalReportProvenanceService

__all__ = [
    "ADJUDICATION_ID",
    "ADJUDICATION_RULING",
    "AffectedHistoricalConclusion",
    "HistoricalReportProvenanceService",
    "InquiryReplay",
    "PROVENANCE_CLEAN",
    "PROVENANCE_POLICY_VERSION",
    "PROVENANCE_SOURCE_REVOKED",
    "ReportProvenance",
    "ReportProvenanceService",
    "ReportRevocationImpact",
    "RevocationImpactNotice",
    "SCOPE_DIRECT_CITATION_ONLY",
]
