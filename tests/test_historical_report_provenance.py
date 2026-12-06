"""Regression tests for historical report provenance adjudication, inquiry idempotency,
direct-citation-only revocation propagation, and expired-workpaper quota isolation."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from audit_rag_vault.api import AuditVaultRouter, dispatch
from audit_rag_vault.clearance_acl_gate.contracts import ClearanceGrant
from audit_rag_vault.core import VaultWalDB
from audit_rag_vault.dual_evidence_retriever.contracts import RetrievalConfig
from audit_rag_vault.dual_evidence_retriever.service import DualEvidenceRetrieverService
from audit_rag_vault.cli import AuditRagVaultEngine
from audit_rag_vault.revision_expiry_chain.contracts import WorkpaperRevisionRecord
from audit_rag_vault.revision_expiry_chain.service import RevisionExpiryChainService
from audit_rag_vault.workpaper_chunk_indexer.contracts import WorkpaperSourceDoc
from audit_rag_vault.workpaper_chunk_indexer.service import WorkpaperChunkIndexerService


class TestHistoricalReportProvenance(unittest.TestCase):
    def setUp(self) -> None:
        self.engine = AuditRagVaultEngine(db_path=":memory:")
        self.engine.load_sample_vault()
        self.router = AuditVaultRouter(self.engine)

    def tearDown(self) -> None:
        self.engine.close()

    def _query(self, inquiry_id: str, question: str, *, session_id: str = "SES-PROV"):
        payload = {
            "session_id": session_id,
            "auditor_id": "auditor_lin",
            "engagement_id": "ENG-2026-FIN-01",
            "query_ts": "2026-08-15T10:30:00Z",
            "utterance": question,
            "inquiry_id": inquiry_id,
        }
        code, body = dispatch("POST", "/api/query", payload, router=self.router)
        self.assertEqual(code, 200, body)
        return body

    def test_same_inquiry_id_timeout_retry_returns_original_without_double_booking(self) -> None:
        question = "核查科目 1405.02-RMB 库存商品冷链配件库龄超过365天呆滞料余额和存货跌价准备"
        first = self._query("INQ-TIMEOUT-001", question, session_id="SES-IDEM")
        self.assertEqual(first["cited_revision_ids"], ["REV-INV-402-V1"])
        self.assertFalse(first["idempotent_replay"])
        self.assertEqual(first["report_provenance"]["status"], "PROVENANCE_CLEAN")
        first_entry_id = first["entry_id"]

        # Simulate a client timeout and an automatic retry carrying the same inquiry number.
        retry = self._query("INQ-TIMEOUT-001", question, session_id="SES-IDEM")
        self.assertTrue(retry["idempotent_replay"])
        self.assertEqual(retry["entry_id"], first_entry_id)
        self.assertEqual(retry["report_id"], first_entry_id)
        self.assertEqual(retry["cited_revision_ids"], first["cited_revision_ids"])

        summary = self.engine.journal.summarize()
        self.assertEqual(summary.total_queries, 1)
        self.assertEqual(len(self.engine.journal.list_entries(limit=100)), 1)

        # Same idempotency key with a different request fingerprint is a conflict, not a new report.
        code, conflict = dispatch(
            "POST",
            "/api/query",
            {
                "session_id": "SES-IDEM",
                "auditor_id": "auditor_lin",
                "engagement_id": "ENG-2026-FIN-01",
                "query_ts": "2026-08-15T10:30:00Z",
                "utterance": "一个完全不同的重试载荷",
                "inquiry_id": "INQ-TIMEOUT-001",
            },
            router=self.router,
        )
        self.assertEqual(code, 409)
        self.assertEqual(conflict["error"]["code"], "IDEMPOTENCY_KEY_CONFLICT")
        self.assertEqual(self.engine.journal.summarize().total_queries, 1)

    def test_revocation_receipt_marks_only_reports_directly_citing_revoked_revision(self) -> None:
        old_question = "核查科目 1405.02-RMB 库存商品冷链配件库龄超过365天呆滞料余额和存货跌价准备"
        replacement_question = (
            "核查科目 1122.01-RMB 华东区应收账款最新函证余额和坏账计提比例"
        )
        old_report = self._query("INQ-DIRECT-INV", old_question, session_id="SES-IMPACT-OLD")
        replacement_report = self._query(
            "INQ-REPLACEMENT-AR", replacement_question, session_id="SES-IMPACT-NEW"
        )
        self.assertEqual(old_report["cited_revision_ids"], ["REV-INV-402-V1"])
        self.assertEqual(replacement_report["cited_revision_ids"], ["REV-AR-101-V2"])

        code, revocation = dispatch(
            "POST",
            "/api/revisions/revoke",
            {"revision_id": "REV-INV-402-V1", "reason": "事后更正废止"},
            router=self.router,
        )
        self.assertEqual(code, 200, revocation)
        self.assertTrue(revocation["revoked"])
        impact = revocation["impact"]
        self.assertEqual(impact["scope"], "EXACT_DIRECT_CITATION_EDGES_ONLY")
        self.assertTrue(impact["direct_citation_only"])
        self.assertFalse(impact["traverses_supersedes_chain"])
        self.assertEqual(impact["affected_report_count"], 1)
        self.assertEqual(
            impact["affected_reports"][0]["report_id"], old_report["entry_id"]
        )
        self.assertEqual(
            impact["affected_historical_conclusions"][0]["revision_id"], "REV-INV-402-V1"
        )
        self.assertIn("1405.02-RMB", impact["affected_historical_conclusions"][0]["conclusion_text"])
        self.assertFalse(impact["affected_reports"][0]["report_voided"])
        self.assertTrue(impact["affected_reports"][0]["archive_preserved"])

        # The report that cites the unrelated replacement/active AR workpaper is untouched.
        code, replacement_prov = dispatch(
            "GET",
            f"/api/provenance/reports?report_id={replacement_report['entry_id']}",
            None,
            router=self.router,
        )
        self.assertEqual(code, 200)
        self.assertEqual(replacement_prov["report_provenance"]["status"], "PROVENANCE_CLEAN")
        self.assertEqual(
            replacement_prov["report_provenance"]["affected_historical_conclusions"], []
        )

        code, old_prov = dispatch(
            "GET",
            f"/api/provenance/reports?report_id={old_report['entry_id']}",
            None,
            router=self.router,
        )
        self.assertEqual(code, 200)
        self.assertEqual(
            old_prov["report_provenance"]["status"],
            "DIRECT_CITATION_SOURCE_REVOKED_AFFECTED",
        )
        self.assertGreaterEqual(
            old_prov["report_provenance"]["affected_conclusion_count"], 1
        )

        code, report_alias = dispatch(
            "GET", f"/api/reports/{old_report['entry_id']}", None, router=self.router
        )
        self.assertEqual(code, 200)
        self.assertEqual(
            report_alias["report_provenance"]["status"],
            "DIRECT_CITATION_SOURCE_REVOKED_AFFECTED",
        )
        code, inquiry_report = dispatch(
            "GET", "/api/reports?inquiry_id=INQ-DIRECT-INV", None, router=self.router
        )
        self.assertEqual(code, 200)
        self.assertTrue(inquiry_report["idempotent_replay"])
        self.assertEqual(inquiry_report["report_id"], old_report["entry_id"])

        # A timeout retry after revocation returns the same original report but carries the new endorsement.
        retried = self._query("INQ-DIRECT-INV", old_question, session_id="SES-IMPACT-OLD")
        self.assertTrue(retried["idempotent_replay"])
        self.assertEqual(retried["entry_id"], old_report["entry_id"])
        self.assertEqual(
            retried["report_provenance"]["status"],
            "DIRECT_CITATION_SOURCE_REVOKED_AFFECTED",
        )
        self.assertGreaterEqual(len(retried["affected_historical_conclusions"]), 1)
        self.assertEqual(self.engine.journal.summarize().total_queries, 2)

        # Journal list/export surface the same durable marker.
        code, journal = dispatch("GET", "/api/journal", None, router=self.router)
        self.assertEqual(code, 200)
        by_id = {entry["entry_id"]: entry for entry in journal["entries"]}
        self.assertEqual(
            by_id[old_report["entry_id"]]["provenance"]["status"],
            "DIRECT_CITATION_SOURCE_REVOKED_AFFECTED",
        )
        self.assertIn("report_provenance_registry", journal)

        with tempfile.TemporaryDirectory() as tmpdir:
            export_path = Path(tmpdir) / "journal.json"
            exported = self.engine.journal.export_json(export_path)
            payload = json.loads(export_path.read_text(encoding="utf-8"))
            exported_by_id = {entry["entry_id"]: entry for entry in payload["entries"]}
            self.assertEqual(
                exported_by_id[old_report["entry_id"]]["provenance"]["status"],
                "DIRECT_CITATION_SOURCE_REVOKED_AFFECTED",
            )
            self.assertGreaterEqual(
                payload["report_provenance_registry"]["revocation_event_count"], 1
            )
            self.assertEqual(payload["snapshot_digest"], exported.snapshot_digest)

    def test_direct_revision_service_revocation_also_triggers_real_time_link(self) -> None:
        old_report = self._query(
            "INQ-DIRECT-LISTENER",
            "核查科目 1405.02-RMB 库存商品冷链配件库龄超过365天呆滞料余额和存货跌价准备",
            session_id="SES-LISTENER",
        )
        self.assertTrue(self.engine.revisions.revoke_revision("REV-INV-402-V1"))
        impact = self.engine.provenance.get_revocation_impact_dict("REV-INV-402-V1")
        self.assertIsNotNone(impact)
        self.assertEqual(impact["affected_report_count"], 1)
        self.assertEqual(impact["affected_reports"][0]["report_id"], old_report["entry_id"])
        provenance = self.engine.provenance.get_report_provenance(old_report["entry_id"])
        self.assertEqual(
            provenance.status, "DIRECT_CITATION_SOURCE_REVOKED_AFFECTED"
        )

    def test_revocation_does_not_spread_to_report_citing_successor_same_workpaper(self) -> None:
        engine = AuditRagVaultEngine(db_path=":memory:")
        router = AuditVaultRouter(engine)
        try:
            engine.acl.register_grant(
                ClearanceGrant(
                    grant_id="G-PROV-SCOPE",
                    auditor_id="auditor_lin",
                    role="SENIOR_AUDITOR",
                    engagement_id="ENG-SCOPE",
                    max_clearance="INTERNAL",
                    grant_start="2026-01-01T00:00:00Z",
                    grant_end="2027-01-01T00:00:00Z",
                )
            )
            engine.revisions.register_revision(
                WorkpaperRevisionRecord(
                    revision_id="WP-SCOPE-OLD",
                    workpaper_id="WP-SCOPE",
                    engagement_id="ENG-SCOPE",
                    title="事后废止旧稿",
                    clearance_level="INTERNAL",
                    status="ACTIVE",
                    supersedes_id=None,
                    effective_start="2026-01-01T00:00:00Z",
                    effective_end="2027-01-01T00:00:00Z",
                    content="科目 1122.01-RMB 旧结论坏账比例 8.0%，余额 ￥100.00。",
                )
            )
            old = engine.query_turn(
                "SES-SCOPE-OLD",
                "auditor_lin",
                "ENG-SCOPE",
                "2026-03-01T00:00:00Z",
                "核查 1122.01-RMB 坏账比例",
                inquiry_id="INQ-SCOPE-OLD",
            )

            engine.revisions.register_revision(
                WorkpaperRevisionRecord(
                    revision_id="WP-SCOPE-NEW",
                    workpaper_id="WP-SCOPE",
                    engagement_id="ENG-SCOPE",
                    title="采信替代稿",
                    clearance_level="INTERNAL",
                    status="ACTIVE",
                    supersedes_id="WP-SCOPE-OLD",
                    effective_start="2026-06-01T00:00:00Z",
                    effective_end="2027-01-01T00:00:00Z",
                    content="科目 1122.01-RMB 替代复核结论坏账比例 15.0%，余额 ￥200.00。",
                )
            )
            new = engine.query_turn(
                "SES-SCOPE-NEW",
                "auditor_lin",
                "ENG-SCOPE",
                "2026-08-01T00:00:00Z",
                "核查 1122.01-RMB 坏账比例",
                inquiry_id="INQ-SCOPE-NEW",
            )
            self.assertEqual(old["cited_revision_ids"], ["WP-SCOPE-OLD"])
            self.assertEqual(new["cited_revision_ids"], ["WP-SCOPE-NEW"])

            code, result = dispatch(
                "POST",
                "/api/revisions/revoke",
                {"revision_id": "WP-SCOPE-OLD"},
                router=router,
            )
            self.assertEqual(code, 200, result)
            impact = result["impact"]
            self.assertEqual([r["report_id"] for r in impact["affected_reports"]], [old["entry_id"]])
            self.assertIn(new["entry_id"], impact["same_workpaper_other_revision_reports_excluded"])

            new_prov = engine.provenance.get_report_provenance(new["entry_id"])
            self.assertEqual(new_prov.status, "PROVENANCE_CLEAN")
            self.assertEqual(new_prov.affected_historical_conclusions, ())
        finally:
            engine.close()


class TestExpiredWorkpaperQuotaRejection(unittest.TestCase):
    def test_expired_revision_is_rejected_before_scoring_and_top_k_quota(self) -> None:
        db = VaultWalDB(":memory:")
        try:
            from audit_rag_vault.clearance_acl_gate.service import ClearanceAclGateService

            acl_service = ClearanceAclGateService(db)
            acl_service.register_grant(
                ClearanceGrant(
                    grant_id="G-EXP-1",
                    auditor_id="auditor_exp",
                    role="AUDITOR",
                    engagement_id="ENG-EXP",
                    max_clearance="INTERNAL",
                    grant_start="2026-01-01T00:00:00Z",
                    grant_end="2027-01-01T00:00:00Z",
                )
            )
            revisions = RevisionExpiryChainService(db)
            indexer = WorkpaperChunkIndexerService()
            revisions.register_revision(
                WorkpaperRevisionRecord(
                    revision_id="REV-EXPIRED",
                    workpaper_id="WP-EXP",
                    engagement_id="ENG-EXP",
                    title="已过生效窗底稿",
                    clearance_level="INTERNAL",
                    status="ACTIVE",
                    supersedes_id=None,
                    effective_start="2026-01-01T00:00:00Z",
                    effective_end="2026-02-01T00:00:00Z",
                    content=(
                        "科目代码 1405.02-RMB 库存商品冷链配件呆滞料余额 ￥94,200.00；"
                        "1405.02-RMB 库龄365天 呆滞料 跌价准备 过期强相关词。"
                    ),
                    historical_exposure_rank=1,
                )
            )
            revisions.register_revision(
                WorkpaperRevisionRecord(
                    revision_id="REV-CURRENT",
                    workpaper_id="WP-CUR",
                    engagement_id="ENG-EXP",
                    title="现行底稿",
                    clearance_level="INTERNAL",
                    status="ACTIVE",
                    supersedes_id=None,
                    effective_start="2026-01-01T00:00:00Z",
                    effective_end="2027-01-01T00:00:00Z",
                    content="科目代码 1405.02-RMB 库存商品冷链配件现行盘点覆盖率 96.4%，余额 ￥10.00。",
                    historical_exposure_rank=8,
                )
            )
            chunks = indexer.index_batch(
                [
                    WorkpaperSourceDoc(
                        revision_id="REV-EXPIRED",
                        workpaper_id="WP-EXP",
                        engagement_id="ENG-EXP",
                        title="已过生效窗底稿",
                        clearance_level="INTERNAL",
                        content=revisions.get_revision("REV-EXPIRED").content,
                        historical_exposure_rank=1,
                    ),
                    WorkpaperSourceDoc(
                        revision_id="REV-CURRENT",
                        workpaper_id="WP-CUR",
                        engagement_id="ENG-EXP",
                        title="现行底稿",
                        clearance_level="INTERNAL",
                        content=revisions.get_revision("REV-CURRENT").content,
                        historical_exposure_rank=8,
                    ),
                ]
            )
            retriever = DualEvidenceRetrieverService(
                acl_service=acl_service,
                revision_service=revisions,
                indexer_service=indexer,
                config=RetrievalConfig(top_k=1),
            )
            result = retriever.retrieve(
                "1405.02-RMB 呆滞料 库龄 跌价准备",
                "auditor_exp",
                "ENG-EXP",
                "2026-08-01T00:00:00Z",
                chunks,
                bypass_cache=True,
            )
            self.assertEqual(result.expired_revision_ids, ("REV-EXPIRED",))
            self.assertEqual(result.expired_rejected_count, 1)
            self.assertIn("REV-EXPIRED", result.pruned_revision_ids)
            self.assertEqual(len(result.hits), 1)
            self.assertEqual(result.hits[0].revision_id, "REV-CURRENT")
            self.assertEqual(
                {hit.revision_id for hit in result.hits}, {"REV-CURRENT"}
            )
        finally:
            db.close()


if __name__ == "__main__":
    unittest.main()
