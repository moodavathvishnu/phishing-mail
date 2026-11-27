import sys
import os
import unittest

# Add phising 2 root to sys.path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from backend.orchestrator.agent_orchestrator import agent_orchestrator, OrchestratorPipelineResult
from backend.database.db import init_db

class Test10StageAgenticPhishingPipeline(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        init_db()

    def test_phishing_m365_credential_harvest(self):
        """Test Case 1: Microsoft 365 credential phish through the complete 10-Stage Pipeline."""
        subject = "URGENT: Your Microsoft 365 Password Expires in 24 Hours"
        sender = "\"Microsoft IT Security\" <support@sec-micros0ft-auth.xyz>"
        body = "Your password is about to expire. Click here immediately to verify your account: https://login.microsoft.com.sec-micros0ft-auth.xyz/auth?id=992"
        headers = {
            "From": sender,
            "Authentication-Results": "spf=fail (domain not authorized); dkim=fail; dmarc=fail action=reject",
            "Return-Path": "<bounce@sec-micros0ft-auth.xyz>"
        }

        result: OrchestratorPipelineResult = agent_orchestrator.analyze_email(
            subject=subject,
            body_plain=body,
            sender=sender,
            headers=headers
        )

        print("\n=== TEST 1: M365 10-Stage Phishing Pipeline Result ===")
        print(f"Stage 1 Features: {len(result.stage1_email_features.tokens)} tokens, {result.stage1_email_features.url_count} URLs")
        print(f"Stage 2 BERT: {result.stage2_bert_encoder.token_count} tokens embedded, Energy: {result.stage2_bert_encoder.semantic_energy}")
        print(f"Stage 3 Attention: {result.stage3_multi_head_attention.num_heads} heads, Focus: {result.stage3_multi_head_attention.critical_focus_tokens}")
        print(f"Stage 4 BiGRU: {result.stage4_bigru.bidirectional_dim}-dim pooled state, Velocity: {result.stage4_bigru.temporal_threat_velocity}")
        print(f"Stage 5 Feature Rep: Composite Score {result.stage5_feature_representation.neural_composite_risk_score}/100, Mode: {result.stage5_feature_representation.routing_triggers.priority_investigation_mode}")
        print(f"Stage 6 Agentic Graph: {len(result.stage6_agentic_graph.active_path)} nodes scheduled")
        print(f"Stage 7 Multi-Agent: Content {result.stage7_multi_agent_investigation.content_findings.risk_level}, URL {result.stage7_multi_agent_investigation.url_findings.risk_level}")
        print(f"Stage 8 MCP: {len(result.stage8_mcp_telemetry.tool_calls_executed)} tool calls executed")
        print(f"Stage 9 Correlation: Fused Score {result.stage9_evidence_correlation.fused_correlation_score}/100, Corroborations: {len(result.stage9_evidence_correlation.corroborating_evidence)}")
        print(f"Stage 10 Decision: {result.stage10_decision_engine.verdict} ({result.stage10_decision_engine.final_risk_score}/100, Conf: {result.stage10_decision_engine.confidence_score}%)")

        # Assert all 10 stages
        self.assertIsNotNone(result.stage1_email_features)
        self.assertIsNotNone(result.stage2_bert_encoder)
        self.assertIsNotNone(result.stage3_multi_head_attention)
        self.assertIsNotNone(result.stage4_bigru)
        self.assertIsNotNone(result.stage5_feature_representation)
        self.assertIsNotNone(result.stage6_agentic_graph)
        self.assertIsNotNone(result.stage7_multi_agent_investigation)
        self.assertIsNotNone(result.stage8_mcp_telemetry)
        self.assertIsNotNone(result.stage9_evidence_correlation)
        self.assertIsNotNone(result.stage10_decision_engine)

        self.assertEqual(result.stage10_decision_engine.verdict, "PHISHING")
        self.assertGreaterEqual(result.stage10_decision_engine.final_risk_score, 70.0)
        self.assertEqual(len(result.execution_traces), 10)

    def test_phishing_ceo_wire_bec(self):
        """Test Case 2: Executive Wire Fraud BEC through 10-Stage Pipeline."""
        subject = "Confidential: Immediate Wire Transfer Needed"
        sender = "\"John Doe (CEO)\" <ceo.john.doe.personal@gmail.com>"
        body = "Hi, I am in a confidential meeting. Please wire $35,000 to the attached vendor routing number today. Do not call, reply here."
        headers = {
            "From": sender,
            "Authentication-Results": "spf=pass (google.com); dkim=pass; dmarc=none",
            "Reply-To": "exec-private77@protonmail.com"
        }

        result: OrchestratorPipelineResult = agent_orchestrator.analyze_email(
            subject=subject,
            body_plain=body,
            sender=sender,
            headers=headers
        )

        print("\n=== TEST 2: CEO BEC Wire Fraud 10-Stage Result ===")
        print(f"Mode: {result.stage5_feature_representation.routing_triggers.priority_investigation_mode}")
        print(f"Decision: {result.stage10_decision_engine.verdict} ({result.stage10_decision_engine.final_risk_score}/100)")

        self.assertEqual(result.stage10_decision_engine.verdict, "PHISHING")
        self.assertEqual(len(result.execution_traces), 10)

    def test_safe_enterprise_newsletter(self):
        """Test Case 3: Legitimate enterprise newsletter through 10-Stage Pipeline."""
        subject = "Monthly Infrastructure Engineering Report"
        sender = "\"DevOps Digest\" <newsletter@cloud-infra-engineering.org>"
        body = "Here is the monthly summary of cloud performance and best practices. Read full article at https://cloud-infra-engineering.org/report-july-2026. Unsubscribe at https://cloud-infra-engineering.org/opt-out"
        headers = {
            "From": sender,
            "Authentication-Results": "spf=pass (cloud-infra-engineering.org); dkim=pass header.i=@cloud-infra-engineering.org; dmarc=pass header.from=cloud-infra-engineering.org",
            "Received-SPF": "pass",
            "DKIM-Signature": "v=1; a=rsa-sha256; d=cloud-infra-engineering.org; s=202601"
        }

        result: OrchestratorPipelineResult = agent_orchestrator.analyze_email(
            subject=subject,
            body_plain=body,
            sender=sender,
            headers=headers
        )

        print("\n=== TEST 3: Safe Email 10-Stage Result ===")
        print(f"Decision: {result.stage10_decision_engine.verdict} ({result.stage10_decision_engine.final_risk_score}/100)")

        self.assertEqual(result.stage10_decision_engine.verdict, "SAFE")
        self.assertLessEqual(result.stage10_decision_engine.final_risk_score, 35.0)
        self.assertEqual(len(result.execution_traces), 10)

    def test_safe_promotional_rapido_marketing(self):
        """Test Case 4: Authenticated promotional offer (Rapido) through 10-Stage Pipeline."""
        subject = "EXCLUSIVE INVITE for moodavath Vishnu! 💌"
        sender = "Rapido <hello@updates.rapido.bike>"
        body = "Hi Vishnu, You have an exclusive invite for discounted rides. Open Rapido app now: https://updates.rapido.bike/invite?code=123"
        headers = {
            "From": sender,
            "Authentication-Results": "spf=pass (updates.rapido.bike); dkim=pass header.i=@updates.rapido.bike; dmarc=pass header.from=updates.rapido.bike",
            "Received-SPF": "pass",
            "DKIM-Signature": "v=1; a=rsa-sha256; d=updates.rapido.bike; s=2026"
        }

        result: OrchestratorPipelineResult = agent_orchestrator.analyze_email(
            subject=subject,
            body_plain=body,
            sender=sender,
            headers=headers
        )

        print("\n=== TEST 4: Rapido Promotional Email 10-Stage Result ===")
        print(f"Verdict: {result.stage10_decision_engine.verdict} ({result.stage10_decision_engine.final_risk_score}/100)")
        print(f"Triggered Rules: {[r.rule_name for r in result.stage10_decision_engine.triggered_rules]}")
        print(f"Executive Summary: {result.stage10_decision_engine.executive_summary.encode('ascii', 'replace').decode('ascii')}")

        self.assertEqual(result.stage10_decision_engine.verdict, "SAFE")
        self.assertLessEqual(result.stage10_decision_engine.final_risk_score, 25.0)
        self.assertEqual(len(result.execution_traces), 10)

    def test_benign_freemail_with_substring_name_not_false_positive(self):
        """Regression Test 5: Benign Gmail email from 'Claire' (contains 'ai') mentioning account/meeting must NOT be PHISHING."""
        subject = "Project meeting notes and account login details follow-up"
        sender = "\"Claire Bennett\" <claire.bennett@gmail.com>"
        body = "Hi team, following up on our sync earlier today. I updated the project slide deck and shared the calendar invite. Let's discuss tomorrow at 10 AM."
        headers = {
            "From": sender,
            "Authentication-Results": "spf=pass (google.com); dkim=pass; dmarc=pass"
        }

        result: OrchestratorPipelineResult = agent_orchestrator.analyze_email(
            subject=subject,
            body_plain=body,
            sender=sender,
            headers=headers
        )

        self.assertFalse(result.auth_risk.display_name_spoofed)
        self.assertNotEqual(result.stage10_decision_engine.verdict, "PHISHING")

    def test_phishing_homoglyph_without_brand_subdomain(self):
        """Regression Test 6: Direct homoglyph domain (sec-micros0ft-auth.xyz) without brand subdomain is caught."""
        subject = "Security Verification Required"
        sender = "\"IT Helpdesk\" <alert@sec-micros0ft-auth.xyz>"
        body = "Please confirm your corporate SSO credentials immediately at https://sec-micros0ft-auth.xyz/sso"
        headers = {
            "From": sender,
            "Authentication-Results": "spf=pass; dkim=pass; dmarc=pass"
        }

        result: OrchestratorPipelineResult = agent_orchestrator.analyze_email(
            subject=subject,
            body_plain=body,
            sender=sender,
            headers=headers
        )

        self.assertEqual(result.stage10_decision_engine.verdict, "PHISHING")
        self.assertGreaterEqual(result.stage10_decision_engine.final_risk_score, 70.0)
        self.assertTrue(any(u.is_homoglyph for u in result.url_risk.url_forensic_breakdown))
        self.assertGreater(result.stage9_evidence_correlation.mcp_tool_contribution, 5.0)

    def test_bec_routing_mode_and_stage9_mcp_rag_integration(self):
        """Regression Test 7: CEO BEC routes to AUTH_SPOOF and Stage 9 integrates MCP & RAG contributions."""
        subject = "Confidential: Immediate Wire Transfer Needed"
        sender = "\"John Doe (CEO)\" <ceo.john.doe.personal@gmail.com>"
        body = "Hi, I am in a confidential board meeting. Please wire $35,000 to the vendor routing number today. Do not call."
        headers = {
            "From": sender,
            "Authentication-Results": "spf=pass (google.com); dkim=pass; dmarc=none",
            "Reply-To": "exec-private77@protonmail.com"
        }

        result: OrchestratorPipelineResult = agent_orchestrator.analyze_email(
            subject=subject,
            body_plain=body,
            sender=sender,
            headers=headers
        )

        self.assertEqual(result.stage5_feature_representation.routing_triggers.priority_investigation_mode, "AUTH_SPOOF")
        self.assertEqual(result.stage10_decision_engine.verdict, "PHISHING")
        self.assertGreater(result.stage9_evidence_correlation.rag_knowledge_contribution, 0.0)

if __name__ == "__main__":
    unittest.main()
