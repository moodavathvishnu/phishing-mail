import re
import time
from typing import Dict, Any, List, Optional
from pydantic import BaseModel, Field
from backend.utils.structured_logger import log_agent_metric


class AuthRiskOutput(BaseModel):
    auth_risk_score: float = Field(..., ge=0.0, le=1.0, description="Overall email authentication risk score")
    risk_level: str = Field(..., description="Authentication risk category: LOW, MEDIUM, HIGH, CRITICAL")
    spf_status: str = Field(..., description="SPF verification verdict (PASS, FAIL, SOFTFAIL, NONE, NEUTRAL)")
    dkim_status: str = Field(..., description="DKIM verification verdict (PASS, FAIL, PRESENT_UNVERIFIED, NONE)")
    dmarc_status: str = Field(..., description="DMARC verification verdict (PASS, FAIL, NONE, BESTGUESS)")
    alignment_status: str = Field(..., description="Domain alignment (ALIGNED, MISALIGNED, UNKNOWN)")
    display_name_spoofed: bool = Field(False, description="Whether display name impersonation was detected")
    reply_to_mismatch: bool = Field(False, description="Whether Reply-To diverges from From address")
    sender_domain: str = ""
    return_path_domain: str = ""
    hop_count: int = 0
    auth_anomalies: List[str] = Field(default_factory=list)
    reasoning_summary: str = Field(..., description="Concise explanation of authentication forensics")
    agent_name: str = "Header Analysis Agent"


class HeaderAnalysisAgent:
    """
    Sub-Agent dedicated to RFC 5322 header forensics:
    SPF, DKIM, DMARC, Domain Alignment, Display Name Spoofing,
    Sender Domain Homoglyphs/Typosquatting, and Reply-To Diversion.
    """

    FREE_EMAIL_DOMAINS = {
        "gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "aol.com",
        "proton.me", "protonmail.com", "zoho.com", "mail.com", "yandex.com", "gmx.com"
    }

    PROTECTED_BRANDS = {
        "microsoft": ["microsoft.com", "office.com", "office365.com", "live.com", "outlook.com", "microsoftonline.com"],
        "google": ["google.com", "gmail.com", "googlemail.com", "youtube.com"],
        "apple": ["apple.com", "icloud.com"],
        "paypal": ["paypal.com", "paypal-communication.com"],
        "amazon": ["amazon.com", "amazon.in", "amazon.co.uk"],
        "netflix": ["netflix.com"],
        "chase": ["chase.com", "jpmorganchase.com"],
        "docusign": ["docusign.com", "docusign.net"],
        "github": ["github.com"],
        "dropbox": ["dropbox.com"],
        "adobe": ["adobe.com"],
        "dhl": ["dhl.com"],
        "fedex": ["fedex.com"],
    }

    HOMOGLYPH_MAP = str.maketrans({
        "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b",
        "а": "a", "с": "c", "е": "e", "о": "o", "р": "p", "ѕ": "s",
        "х": "x", "у": "y", "і": "i", "ј": "j", "ο": "o", "ν": "v", "ρ": "p"
    })

    def _detect_sender_homoglyph(self, sender_domain: str) -> Optional[str]:
        if not sender_domain:
            return None
        if "xn--" in sender_domain:
            return "IDN Punycode"
        norm = sender_domain.translate(self.HOMOGLYPH_MAP).replace("rn", "m").replace("vv", "w")
        for brand, official_list in self.PROTECTED_BRANDS.items():
            if any(sender_domain == o or sender_domain.endswith("." + o) for o in official_list):
                continue
            if re.search(r"(?:^|[\.\-_])" + re.escape(brand) + r"(?:[\.\-_]|$)", norm):
                return brand.capitalize()
            if brand in norm and norm != sender_domain:
                return brand.capitalize()
        return None

    def analyze(
        self,
        headers: Optional[Dict[str, Any]] = None,
        sender_raw: str = "",
        return_path: str = "",
        reply_to: str = ""
    ) -> AuthRiskOutput:
        """Performs deep header authentication and routing forensics."""
        t_start = time.time()
        headers = headers or {}
        anomalies: List[str] = []
        score = 0.05

        headers_lower = {str(k).lower(): v for k, v in headers.items()}

        # 1. Parse Sender Details & Display Name
        sender_display_name, sender_email, sender_domain = self._parse_address(
            sender_raw or str(headers_lower.get("from", ""))
        )
        _, _, return_path_domain = self._parse_address(
            return_path or str(headers_lower.get("return-path", ""))
        )
        _, reply_to_email, reply_to_domain = self._parse_address(
            reply_to or str(headers_lower.get("reply-to", ""))
        )

        # 2. Extract Authentication-Results & Received-SPF
        auth_results_header = str(
            headers_lower.get("authentication-results", "")
            or headers_lower.get("arc-authentication-results", "")
        ).lower()
        received_spf_header = str(
            headers_lower.get("received-spf", "") or headers_lower.get("spf", "")
        ).lower()
        dkim_sig_header = str(
            headers_lower.get("dkim-signature", "") or headers_lower.get("dkim", "")
        )
        direct_dmarc = str(headers_lower.get("dmarc", "")).lower()

        # SPF Evaluation
        spf_status = self._extract_spf_status(auth_results_header, received_spf_header)
        if spf_status in ["FAIL", "PERMERROR"]:
            score += 0.40
            anomalies.append(f"SPF Verification FAILED ({spf_status}) - IP not authorized for sender domain")
        elif spf_status in ["SOFTFAIL", "NEUTRAL"]:
            score += 0.20
            anomalies.append("SPF SoftFail / Neutral - Weak sender authorization policy")
        elif spf_status == "NONE":
            score += 0.08
            anomalies.append("No SPF record found for sender domain")

        # DKIM Evaluation
        dkim_status = self._extract_dkim_status(auth_results_header, dkim_sig_header)
        if dkim_status == "FAIL":
            score += 0.35
            anomalies.append("DKIM Cryptographic Signature Verification FAILED (tampered/invalid)")
        elif dkim_status == "NONE":
            score += 0.08
            anomalies.append("Email lacks cryptographic DKIM digital signature")

        # DMARC Evaluation
        dmarc_status = self._extract_dmarc_status(auth_results_header, direct_dmarc)
        if dmarc_status == "FAIL":
            score += 0.45
            anomalies.append("DMARC Enforcement Policy FAILED - Spoofing attempt highly probable")
        elif dmarc_status == "NONE":
            score += 0.05

        # 3. Domain Alignment Check (From vs Return-Path)
        alignment_status = "UNKNOWN"
        if sender_domain and return_path_domain:
            sender_root = ".".join(sender_domain.split(".")[-2:]) if len(sender_domain.split(".")) >= 2 else sender_domain
            return_path_root = ".".join(return_path_domain.split(".")[-2:]) if len(return_path_domain.split(".")) >= 2 else return_path_domain

            is_esp_infrastructure = any(
                return_path_domain == esp or return_path_domain.endswith("." + esp)
                for esp in [
                    "sendgrid.net", "sendgrid.info", "amazonses.com", "mailgun.org", "mailgun.net",
                    "mandrillapp.com", "postmarkapp.com", "braze.com", "constantcontact.com",
                    "hubspot.com", "mailchimp.com"
                ]
            )

            if (
                sender_domain == return_path_domain
                or sender_domain.endswith(f".{return_path_domain}")
                or return_path_domain.endswith(f".{sender_domain}")
                or sender_root == return_path_root
                or (is_esp_infrastructure and spf_status == "PASS")
            ):
                alignment_status = "ALIGNED"
            else:
                alignment_status = "MISALIGNED"
                score += 0.25
                anomalies.append(f"Envelope Return-Path ({return_path_domain}) is MISALIGNED with Header From ({sender_domain})")

        # 4. Sender Domain Homoglyph / Typosquatting Check
        typo_target = self._detect_sender_homoglyph(sender_domain)
        if typo_target:
            score += 0.55
            anomalies.append(f"Sender Domain Homoglyph / Typosquatting: '{sender_domain}' mimics '{typo_target}'")

        # 5. Display Name Spoofing Check (strict word boundaries to prevent substring false positives)
        display_name_spoofed = False
        if sender_display_name:
            embedded_email = re.search(r"[\w\.-]+@[\w\.-]+\.\w+", sender_display_name)
            if embedded_email:
                disp_email = embedded_email.group(0).lower()
                disp_domain = disp_email.split("@")[-1]
                if sender_domain and disp_domain != sender_domain and not (
                    disp_domain.endswith("." + sender_domain) or sender_domain.endswith("." + disp_domain)
                ):
                    display_name_spoofed = True
                    score += 0.45
                    anomalies.append(
                        f"Display Name Deception: Embedded email '{disp_email}' contradicts real sender domain '{sender_domain}'"
                    )

            disp_lower = sender_display_name.lower()
            # Brand spoofing in display name against non-official domain
            for brand, official_list in self.PROTECTED_BRANDS.items():
                if re.search(r"\b" + re.escape(brand) + r"\b", disp_lower):
                    if sender_domain and not any(
                        sender_domain == o or sender_domain.endswith("." + o) for o in official_list
                    ):
                        display_name_spoofed = True
                        score += 0.45
                        anomalies.append(
                            f"Display Name Brand Spoofing: '{sender_display_name}' claims '{brand.capitalize()}' from domain '{sender_domain}'"
                        )
                        break

            # Executive / Authority role from public freemail
            if not display_name_spoofed and sender_domain in self.FREE_EMAIL_DOMAINS:
                authority_keywords = [
                    "support", "helpdesk", "admin", "security", "billing", "it team",
                    "it helpdesk", "system administrator", "ceo", "cfo", "cto",
                    "chief executive", "human resources", "payroll", "compliance",
                    "fraud", "bank", "verification", "account security"
                ]
                if any(re.search(r"\b" + re.escape(k) + r"\b", disp_lower) for k in authority_keywords):
                    display_name_spoofed = True
                    score += 0.45
                    anomalies.append(
                        f"Display Name Impersonation: '{sender_display_name}' claims authority/executive role from free webmail provider '{sender_domain}'"
                    )

        # 6. Reply-To Divergence
        reply_to_mismatch = False
        if reply_to_domain and sender_domain and reply_to_domain != sender_domain:
            if not (reply_to_domain.endswith("." + sender_domain) or sender_domain.endswith("." + reply_to_domain)):
                reply_to_mismatch = True
                score += 0.25
                anomalies.append(f"Reply-To Mismatch: Responses will be routed to '{reply_to_email}' instead of sender")

        # 7. Hop Count & Routing
        received_headers = headers.get("Received", [])
        if isinstance(received_headers, str):
            received_headers = [received_headers] if received_headers else []
        hop_count = len(received_headers)
        if hop_count > 8:
            score += 0.10
            anomalies.append(f"Anomalous Mail Relay Path: {hop_count} routing hops detected")

        # Pristine cryptographic authentication without anomalies
        if spf_status == "PASS" and dkim_status == "PASS" and dmarc_status == "PASS" and not anomalies:
            score = 0.02

        score = min(0.99, max(0.02, score))
        if score >= 0.70:
            level = "CRITICAL" if score >= 0.85 else "HIGH"
        elif score >= 0.35:
            level = "MEDIUM"
        else:
            level = "LOW"

        if anomalies:
            summary = (
                f"Authentication Risk {level}: {len(anomalies)} anomaly(s) identified. "
                f"SPF: {spf_status}, DKIM: {dkim_status}, DMARC: {dmarc_status}, Alignment: {alignment_status}."
            )
        else:
            summary = f"Authentication Clean: SPF ({spf_status}), DKIM ({dkim_status}), DMARC ({dmarc_status}) all verified with aligned domains."

        res = AuthRiskOutput(
            auth_risk_score=round(score, 3),
            risk_level=level,
            spf_status=spf_status,
            dkim_status=dkim_status,
            dmarc_status=dmarc_status,
            alignment_status=alignment_status,
            display_name_spoofed=display_name_spoofed,
            reply_to_mismatch=reply_to_mismatch,
            sender_domain=sender_domain,
            return_path_domain=return_path_domain,
            hop_count=hop_count,
            auth_anomalies=anomalies,
            reasoning_summary=summary.strip(),
        )
        latency_ms = round((time.time() - t_start) * 1000, 2)
        log_agent_metric(
            agent="Header Authentication Agent",
            latency_ms=latency_ms,
            score=res.auth_risk_score,
            used_llm=False,
            fallback_used=False,
            json_parse_status="N/A",
            model="rfc5322_crypto",
            details=f"Level: {res.risk_level}, SPF: {res.spf_status}, DKIM: {res.dkim_status}, DMARC: {res.dmarc_status}",
        )
        return res

    def _parse_address(self, raw: str) -> tuple[str, str, str]:
        if not raw:
            return "", "", ""
        match = re.search(r'(.*?)(?:<([\w\.\+-]+@[\w\.-]+)>)?$', raw.strip())
        if match:
            display = match.group(1).strip(' "\'')
            email_addr = match.group(2) or ""
            if not email_addr and "@" in display:
                email_addr = display
                display = ""
            domain = email_addr.split("@")[-1].lower() if "@" in email_addr else ""
            return display, email_addr.lower(), domain
        return "", "", ""

    def _extract_spf_status(self, auth_header: str, spf_header: str) -> str:
        combined = f"{auth_header} {spf_header}"
        if re.search(r"\bspf=fail\b|\bspf=permerror\b", combined) or spf_header.strip() == "fail":
            return "FAIL"
        if re.search(r"\bspf=softfail\b", combined) or spf_header.strip().startswith("softfail"):
            return "SOFTFAIL"
        if re.search(r"\bspf=neutral\b", combined) or spf_header.strip().startswith("neutral"):
            return "NEUTRAL"
        if re.search(r"\bspf=pass\b|\bpass\s*\(", combined) or spf_header.strip() == "pass":
            return "PASS"
        return "NONE"

    def _extract_dkim_status(self, auth_header: str, dkim_sig: str) -> str:
        dkim_l = dkim_sig.lower().strip()
        if re.search(r"\bdkim=fail\b", auth_header) or dkim_l == "fail":
            return "FAIL"
        if re.search(r"\bdkim=pass\b", auth_header) or dkim_l == "pass":
            return "PASS"
        if dkim_l:
            return "PRESENT_UNVERIFIED"
        return "NONE"

    def _extract_dmarc_status(self, auth_header: str, direct_dmarc: str) -> str:
        combined = f"{auth_header} {direct_dmarc}"
        if re.search(r"\bdmarc=fail\b", combined) or direct_dmarc.strip() == "fail":
            return "FAIL"
        if re.search(r"\bdmarc=pass\b", combined) or direct_dmarc.strip() == "pass":
            return "PASS"
        if re.search(r"\bdmarc=bestguesspass\b", combined):
            return "BESTGUESS"
        return "NONE"


header_analysis_agent = HeaderAnalysisAgent()
