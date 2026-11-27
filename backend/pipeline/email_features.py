import re
import math
from typing import Dict, Any, List, Optional
from pydantic import BaseModel, Field


class ExtractedEmailFeatures(BaseModel):
    # Lexical & Structural
    subject_length: int = 0
    body_length: int = 0
    uppercase_ratio: float = 0.0
    special_char_ratio: float = 0.0
    has_html: bool = False
    html_tag_count: int = 0
    hidden_element_count: int = 0
    script_tag_count: int = 0

    # Sender & Header Authentication
    sender_address: str = ""
    sender_domain: str = ""
    claimed_display_name: str = ""
    return_path: str = ""
    is_display_name_spoofed: bool = False
    is_free_mail_provider: bool = False
    reply_to_mismatch: bool = False
    spf_status: str = "NONE"      # PASS, FAIL, SOFTFAIL, NEUTRAL, NONE
    dkim_status: str = "NONE"     # PASS, FAIL, PRESENT_UNVERIFIED, NONE
    dmarc_status: str = "NONE"    # PASS, FAIL, BESTGUESS, NONE
    auth_alignment_score: float = 0.0  # 0.0 (misaligned) to 1.0 (fully aligned)

    # URL & Links
    url_count: int = 0
    extracted_urls: List[str] = Field(default_factory=list)
    has_ip_literal_url: bool = False
    has_shortened_url: bool = False
    has_punycode_url: bool = False
    has_homoglyph_url: bool = False
    is_typosquatted_url: bool = False
    has_anchor_mismatch: bool = False
    max_url_entropy: float = 0.0
    max_subdomain_depth: int = 0

    # Psychological & Intent Cues
    urgency_cue_count: int = 0
    fear_intimidation_count: int = 0
    financial_lure_count: int = 0
    authority_impersonation_count: int = 0
    credential_harvest_call_count: int = 0
    legit_signal_count: int = 0

    # Preserved raw body snippet for downstream rule/agent inspection
    body_plain: str = ""

    # Token Sequences for Neural Encoding
    tokens: List[str] = Field(default_factory=list)
    raw_feature_vector: List[float] = Field(default_factory=list)


class EmailFeatureExtractor:
    """
    Stage 1: Email Features Extraction Engine.
    Converts raw RFC 5322 headers, plaintext, HTML body, and URLs into a
    structured multi-modal feature set and normalized token sequence.
    """

    FREE_MAIL_DOMAINS = {
        "gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "aol.com",
        "mail.com", "protonmail.com", "proton.me", "zoho.com", "yandex.com",
        "icloud.com", "gmx.com"
    }

    SHORTENERS = {
        "bit.ly", "tinyurl.com", "t.co", "is.gd", "rb.gy", "cutt.ly",
        "ow.ly", "buff.ly", "rebrand.ly", "lnkd.in", "goo.gl"
    }

    SUSPICIOUS_TLDS = {
        ".xyz", ".top", ".tk", ".ml", ".ga", ".cf", ".gq", ".zip", ".mov",
        ".work", ".click", ".buzz", ".icu", ".rest", ".cam", ".monster"
    }

    HOMOGLYPH_CHAR_MAP = str.maketrans({
        "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b",
        "а": "a", "с": "c", "е": "e", "о": "o", "р": "p", "ѕ": "s",
        "х": "x", "у": "y", "і": "i", "ј": "j", "ο": "o", "ν": "v", "ρ": "p"
    })

    PROTECTED_BRANDS = {
        "microsoft", "office365", "outlook", "google", "apple", "icloud",
        "paypal", "amazon", "netflix", "chase", "wellsfargo", "bankofamerica",
        "docusign", "dropbox", "adobe", "dhl", "fedex", "ups", "usps",
        "coinbase", "binance", "github", "slack", "zoom", "stripe"
    }

    OFFICIAL_BRAND_ROOTS = {
        "microsoft": {"microsoft.com", "office.com", "office365.com", "live.com", "outlook.com", "microsoftonline.com"},
        "google": {"google.com", "gmail.com", "googleapis.com", "gstatic.com", "youtube.com"},
        "apple": {"apple.com", "icloud.com"},
        "paypal": {"paypal.com", "paypal-communication.com"},
        "amazon": {"amazon.com", "amazon.in", "amazon.co.uk", "amazonaws.com"},
        "netflix": {"netflix.com"},
        "chase": {"chase.com", "jpmorganchase.com"},
        "docusign": {"docusign.com", "docusign.net"},
        "github": {"github.com"},
        "dropbox": {"dropbox.com"},
        "adobe": {"adobe.com"},
        "dhl": {"dhl.com"},
        "fedex": {"fedex.com"},
    }

    URGENCY_WORDS = {
        "urgent", "immediately", "action required", "24 hours", "48 hours",
        "suspended", "expire", "expires", "terminate", "terminated",
        "deadline", "promptly", "account blocked", "freeze", "locked",
        "confidential", "asap"
    }
    FEAR_WORDS = {
        "breach", "unauthorized", "compromised", "locked", "fraud", "illegal",
        "security alert", "restricted", "penalty", "violation", "blocked",
        "suspended", "terminated", "deactivated", "legal action"
    }
    FINANCIAL_WORDS = {
        "invoice", "wire transfer", "wire", "payment", "refund", "remittance",
        "crypto", "bitcoin", "usdt", "payroll", "direct deposit", "routing number",
        "gift card", "swift code", "bank account", "acquisition"
    }
    AUTHORITY_WORDS = {
        "it helpdesk", "system admin", "system administrator", "support team",
        "ceo", "cfo", "chief executive", "security officer", "human resources",
        "compliance", "bank security", "global admin", "it security"
    }
    CREDENTIAL_WORDS = {
        "verify password", "verify your password", "update login",
        "click here to verify", "click to verify", "reset credentials",
        "reset your password", "sign in here", "validate account",
        "confirm identity", "verify your identity", "verify identity",
        "verify your account", "verify your credentials", "password expires"
    }
    LEGIT_WORDS = {
        "unsubscribe", "manage preferences", "privacy policy", "all rights reserved",
        "view in browser", "newsletter", "weekly digest", "order confirmation",
        "tracking number", "terms of service", "opt-out", "opt out"
    }

    _URGENCY_PATTERNS = [re.compile(r"\b" + re.escape(p) + r"\b") for p in URGENCY_WORDS]
    _FEAR_PATTERNS = [re.compile(r"\b" + re.escape(p) + r"\b") for p in FEAR_WORDS]
    _FINANCIAL_PATTERNS = [re.compile(r"\b" + re.escape(p) + r"\b") for p in FINANCIAL_WORDS]
    _AUTHORITY_PATTERNS = [re.compile(r"\b" + re.escape(p) + r"\b") for p in AUTHORITY_WORDS]
    _CREDENTIAL_PATTERNS = [re.compile(r"\b" + re.escape(p) + r"\b") for p in CREDENTIAL_WORDS]
    _LEGIT_PATTERNS = [re.compile(r"\b" + re.escape(p) + r"\b") for p in LEGIT_WORDS]
    _BRAND_PATTERNS = [(b, re.compile(r"(?:^|[\.\-_])" + re.escape(b) + r"(?:[\.\-_]|$)")) for b in PROTECTED_BRANDS]
    _URL_RE = re.compile(r"https?://[^\s<>\"'()]+")

    def _calc_entropy(self, text: str) -> float:
        if not text:
            return 0.0
        prob = [float(text.count(c)) / len(text) for c in set(text)]
        return -sum([p * math.log2(p) for p in prob if p > 0])

    @staticmethod
    def _count_phrase_hits(text_lower: str, compiled_patterns: list) -> int:
        return sum(1 for pat in compiled_patterns if pat.search(text_lower))

    @staticmethod
    def _parse_email_field(raw: str) -> tuple[str, str, str]:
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

    def _detect_domain_homoglyph(self, domain: str) -> bool:
        if not domain:
            return False
        if "xn--" in domain:
            return True
        norm = domain.translate(self.HOMOGLYPH_CHAR_MAP).replace("rn", "m").replace("vv", "w")
        for brand, pat in self._BRAND_PATTERNS:
            official = self.OFFICIAL_BRAND_ROOTS.get(brand, {f"{brand}.com"})
            if any(domain == o or domain.endswith(f".{o}") for o in official):
                continue
            if pat.search(norm):
                return True
        return False

    def extract(
        self,
        subject: str = "",
        body_plain: str = "",
        body_html: Optional[str] = None,
        sender: str = "",
        return_path: str = "",
        reply_to: str = "",
        headers: Optional[Dict[str, Any]] = None,
        urls: Optional[List[str]] = None
    ) -> ExtractedEmailFeatures:
        headers = headers or {}
        combined_raw = f"{subject} {body_plain}".strip()
        combined_text = combined_raw[:4000]
        text_lower = combined_text.lower()

        # 1. Lexical & Structural
        sub_len = len(subject)
        body_len = len(body_plain)
        total_chars = max(1, len(combined_text))
        upper_chars = sum(1 for c in combined_text if c.isupper())
        special_chars = sum(1 for c in combined_text if not c.isalnum() and not c.isspace())

        has_html = bool(body_html and len(body_html.strip()) > 0)
        html_tags = len(re.findall(r"<[^>]+>", body_html or "")) if has_html else 0
        hidden_elems = len(re.findall(
            r"display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0",
            body_html or "",
            re.IGNORECASE
        ))
        script_tags = len(re.findall(r"<script[^>]*>", body_html or "", re.IGNORECASE))

        # 2. Sender & Header Authentication
        headers_lower = {str(k).lower(): str(v) for k, v in headers.items()}
        display_name, sender_email, sender_domain = self._parse_email_field(
            sender or headers_lower.get("from", "")
        )
        _, _, return_path_domain = self._parse_email_field(
            return_path or headers_lower.get("return-path", "")
        )
        _, _, reply_to_domain = self._parse_email_field(
            reply_to or headers_lower.get("reply-to", "")
        )

        is_free_mail = sender_domain in self.FREE_MAIL_DOMAINS
        reply_to_mismatch = bool(
            reply_to_domain and sender_domain
            and reply_to_domain != sender_domain
            and not (reply_to_domain.endswith(f".{sender_domain}") or sender_domain.endswith(f".{reply_to_domain}"))
        )

        # Display name spoofing: brand mismatch OR executive/authority role from freemail OR embedded divergent email
        is_spoofed_display = False
        if display_name:
            disp_lower = display_name.lower()
            embedded_email = re.search(r"[\w\.-]+@([\w\.-]+\.\w+)", disp_lower)
            if embedded_email and sender_domain and embedded_email.group(1) != sender_domain:
                is_spoofed_display = True

            for brand in self.PROTECTED_BRANDS:
                if re.search(r"\b" + re.escape(brand) + r"\b", disp_lower):
                    official = self.OFFICIAL_BRAND_ROOTS.get(brand, {f"{brand}.com"})
                    if not any(sender_domain == o or sender_domain.endswith(f".{o}") for o in official):
                        is_spoofed_display = True
                        break

            if not is_spoofed_display and is_free_mail:
                exec_roles = [
                    "ceo", "cfo", "cto", "chief executive", "director", "president",
                    "it helpdesk", "it security", "system admin", "admin", "support",
                    "helpdesk", "billing", "payroll", "security", "human resources", "bank"
                ]
                if any(re.search(r"\b" + re.escape(r) + r"\b", disp_lower) for r in exec_roles):
                    is_spoofed_display = True

        # Also check if sender_domain itself is a homoglyph/typosquat
        sender_has_homoglyph = self._detect_domain_homoglyph(sender_domain)
        if sender_has_homoglyph:
            is_spoofed_display = True

        # Authentication headers (strict regex matching consistent with HeaderAnalysisAgent)
        auth_results = (
            headers_lower.get("authentication-results", "")
            or headers_lower.get("arc-authentication-results", "")
        ).lower()
        spf_hdr = (headers_lower.get("received-spf", "") or headers_lower.get("spf", "")).lower()
        dkim_hdr = (headers_lower.get("dkim-signature", "") or headers_lower.get("dkim", "")).lower()
        dmarc_hdr = headers_lower.get("dmarc", "").lower()

        combined_spf = f"{auth_results} {spf_hdr}"
        if re.search(r"\bspf=pass\b|\bpass\s*\(", combined_spf) or spf_hdr.strip() == "pass":
            spf_status = "PASS"
        elif re.search(r"\bspf=fail\b|\bspf=permerror\b", combined_spf) or spf_hdr.strip() == "fail":
            spf_status = "FAIL"
        elif re.search(r"\bspf=softfail\b", combined_spf) or spf_hdr.strip().startswith("softfail"):
            spf_status = "SOFTFAIL"
        elif re.search(r"\bspf=neutral\b", combined_spf):
            spf_status = "NEUTRAL"
        else:
            spf_status = "NONE"

        if re.search(r"\bdkim=pass\b", auth_results) or dkim_hdr.strip() == "pass":
            dkim_status = "PASS"
        elif re.search(r"\bdkim=fail\b", auth_results) or dkim_hdr.strip() == "fail":
            dkim_status = "FAIL"
        elif dkim_hdr.strip():
            dkim_status = "PRESENT_UNVERIFIED"
        else:
            dkim_status = "NONE"

        combined_dmarc = f"{auth_results} {dmarc_hdr}"
        if re.search(r"\bdmarc=pass\b", combined_dmarc) or dmarc_hdr.strip() == "pass":
            dmarc_status = "PASS"
        elif re.search(r"\bdmarc=fail\b", combined_dmarc) or dmarc_hdr.strip() == "fail":
            dmarc_status = "FAIL"
        elif re.search(r"\bdmarc=bestguesspass\b", combined_dmarc):
            dmarc_status = "BESTGUESS"
        else:
            dmarc_status = "NONE"

        alignment_score = 1.0
        if is_spoofed_display:
            alignment_score -= 0.50
        if spf_status == "FAIL":
            alignment_score -= 0.30
        elif spf_status in ("SOFTFAIL", "NEUTRAL"):
            alignment_score -= 0.15
        if dkim_status == "FAIL":
            alignment_score -= 0.30
        elif dkim_status == "NONE":
            alignment_score -= 0.10
        if dmarc_status == "FAIL":
            alignment_score -= 0.30
        if return_path_domain and sender_domain and return_path_domain != sender_domain:
            s_root = ".".join(sender_domain.split(".")[-2:])
            r_root = ".".join(return_path_domain.split(".")[-2:])
            if s_root != r_root:
                alignment_score -= 0.20
        if reply_to_mismatch:
            alignment_score -= 0.20
        alignment_score = max(0.0, min(1.0, alignment_score))

        # 3. URL Extraction & Forensics
        extracted_urls = (
            urls
            if urls is not None
            else re.findall(r"https?://[^\s<>\"'()]+", f"{body_plain} {body_html or ''}")
        )
        has_ip = False
        has_short = False
        has_puny = False
        has_homoglyph_url = False
        is_typosquatted_url = False
        max_ent = 0.0
        max_sub = 0

        for u in extracted_urls:
            ent = self._calc_entropy(u)
            if ent > max_ent:
                max_ent = ent

            clean_host = re.sub(r"^https?://", "", u.lower()).split("/")[0].split(":")[0]
            if re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", clean_host):
                has_ip = True
            if any(clean_host == s or clean_host.endswith("." + s) for s in self.SHORTENERS):
                has_short = True
            if "xn--" in clean_host:
                has_puny = True
                has_homoglyph_url = True
            if self._detect_domain_homoglyph(clean_host):
                has_homoglyph_url = True
                is_typosquatted_url = True
            dots = clean_host.count(".")
            if dots > max_sub:
                max_sub = dots

        # Check anchor text mismatch in HTML
        has_anchor_mismatch = False
        if body_html:
            href_matches = re.findall(
                r'<a\s+[^>]*href=["\']([^"\']+)["\'][^>]*>(.*?)</a>',
                body_html,
                re.IGNORECASE | re.DOTALL
            )
            for href, anchor_text in href_matches:
                anchor_clean = re.sub(r"<[^>]+>", "", anchor_text).strip()
                if re.match(r"^https?://", anchor_clean, re.IGNORECASE):
                    href_host = re.sub(r"^https?://", "", href.lower()).split("/")[0]
                    anch_host = re.sub(r"^https?://", "", anchor_clean.lower()).split("/")[0]
                    if href_host != anch_host:
                        has_anchor_mismatch = True
                        break

        # 4. Psychological Cues (precompiled word-boundary hits)
        urgency_count = self._count_phrase_hits(text_lower, self._URGENCY_PATTERNS)
        fear_count = self._count_phrase_hits(text_lower, self._FEAR_PATTERNS)
        financial_count = self._count_phrase_hits(text_lower, self._FINANCIAL_PATTERNS)
        authority_count = self._count_phrase_hits(text_lower, self._AUTHORITY_PATTERNS)
        credential_count = self._count_phrase_hits(text_lower, self._CREDENTIAL_PATTERNS)
        legit_count = self._count_phrase_hits(text_lower, self._LEGIT_PATTERNS)

        # 5. Tokenize for Neural Encoder
        from backend.models.neural_phishing_net import tokenize_email_text
        tokens = tokenize_email_text(combined_text, max_tokens=94)

        # 6. Tabular Raw Feature Vector (Normalized 16-dimensional structural vector)
        raw_vector = [
            min(1.0, float(sub_len) / 100.0),
            min(1.0, float(body_len) / 2000.0),
            upper_chars / total_chars,
            special_chars / total_chars,
            1.0 if has_html else 0.0,
            1.0 if is_spoofed_display else 0.0,
            1.0 if is_free_mail else 0.0,
            alignment_score,
            min(1.0, len(extracted_urls) / 5.0),
            1.0 if (has_ip or has_homoglyph_url) else 0.0,
            1.0 if has_short else 0.0,
            1.0 if has_anchor_mismatch else 0.0,
            min(1.0, max_ent / 6.0),
            min(1.0, urgency_count / 3.0),
            min(1.0, (fear_count + financial_count) / 3.0),
            min(1.0, credential_count / 2.0),
        ]

        return ExtractedEmailFeatures(
            subject_length=sub_len,
            body_length=body_len,
            uppercase_ratio=round(upper_chars / total_chars, 4),
            special_char_ratio=round(special_chars / total_chars, 4),
            has_html=has_html,
            html_tag_count=html_tags,
            hidden_element_count=hidden_elems,
            script_tag_count=script_tags,
            sender_address=sender_email,
            sender_domain=sender_domain,
            claimed_display_name=display_name,
            return_path=return_path,
            is_display_name_spoofed=is_spoofed_display,
            is_free_mail_provider=is_free_mail,
            reply_to_mismatch=reply_to_mismatch,
            spf_status=spf_status,
            dkim_status=dkim_status,
            dmarc_status=dmarc_status,
            auth_alignment_score=round(alignment_score, 3),
            url_count=len(extracted_urls),
            extracted_urls=extracted_urls,
            has_ip_literal_url=has_ip,
            has_shortened_url=has_short,
            has_punycode_url=has_puny,
            has_homoglyph_url=has_homoglyph_url,
            is_typosquatted_url=is_typosquatted_url,
            has_anchor_mismatch=has_anchor_mismatch,
            max_url_entropy=round(max_ent, 3),
            max_subdomain_depth=max_sub,
            urgency_cue_count=urgency_count,
            fear_intimidation_count=fear_count,
            financial_lure_count=financial_count,
            authority_impersonation_count=authority_count,
            credential_harvest_call_count=credential_count,
            legit_signal_count=legit_count,
            body_plain=body_plain[:4000],
            tokens=tokens,
            raw_feature_vector=[round(x, 4) for x in raw_vector]
        )


email_feature_extractor = EmailFeatureExtractor()
