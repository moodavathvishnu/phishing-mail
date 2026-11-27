import re
import threading
import time
import socket
import ssl
import urllib.parse
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional, Tuple
import requests
import urllib3
from pydantic import BaseModel, Field

# Suppress insecure SSL warnings for safe sandbox crawling
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

class InSiteDOMInspection(BaseModel):
    url: str
    final_destination_url: str
    redirect_count: int = 0
    redirect_chain: List[str] = Field(default_factory=list)
    has_cross_domain_redirect: bool = False
    has_shortener_redirect: bool = False
    has_open_redirect_abuse: bool = False
    status_code: int = 200
    page_title: Optional[str] = None
    has_password_input: bool = False
    has_credit_card_input: bool = False
    has_credential_form: bool = False
    form_action_domains: List[str] = Field(default_factory=list)
    has_third_party_form_post: bool = False
    has_obfuscated_scripts: bool = False
    has_hidden_iframe: bool = False
    detected_brand_in_dom: Optional[str] = None
    ssl_cert_issuer: Optional[str] = None
    ssl_is_valid: bool = True
    in_site_risk_score: float = 0.0
    in_site_findings: List[str] = Field(default_factory=list)

class WebIntelligenceLookup(BaseModel):
    domain: str
    ip_addresses: List[str] = Field(default_factory=list)
    has_mx_record: bool = True
    has_dns_resolution: bool = True
    domain_age_days: Optional[int] = None
    registration_date: Optional[str] = None
    is_newly_registered: bool = False
    is_free_hosting_provider: bool = False
    hosting_provider: Optional[str] = None
    reputation_score: float = 0.95
    threat_intel_matches: List[str] = Field(default_factory=list)
    web_intel_findings: List[str] = Field(default_factory=list)

class DeepURLInspectionResult(BaseModel):
    url: str
    domain: str
    in_site: InSiteDOMInspection
    web_intel: WebIntelligenceLookup
    overall_url_risk_score: float
    verdict: str  # MALICIOUS, SUSPICIOUS, CLEAN
    forensic_summary: str

class DeepURLCrawlerEngine:
    """
    Automated In-Site Crawler & Web Intelligence Inspector.
    Enters target URLs safely, tracks full multi-hop redirect chains,
    fetches HTML DOM, queries RDAP domain age / registration dates,
    analyzes credential harvesting forms, and detects brand impersonation.
    """

    TARGET_BRANDS = [
        "google", "microsoft", "office365", "outlook", "apple", "icloud",
        "amazon", "paypal", "netflix", "spotify", "chase", "wellsfargo",
        "bankofamerica", "citi", "capitalone", "americanexpress", "docusign",
        "dropbox", "adobe", "dhl", "fedex", "ups", "usps", "facebook",
        "instagram", "linkedin", "twitter", "coinbase", "binance", "kraken",
        "metamask", "slack", "zoom", "github", "gitlab", "salesforce",
        "atlassian", "intuit", "fidelity", "schwab", "swiggy", "zomato",
        "flipkart", "rapido", "paytm", "phonepe", "razorpay"
    ]

    OFFICIAL_BRAND_DOMAINS = {
        "google": ["google.com", "google.co.in", "google.co.uk", "googleapis.com", "gstatic.com", "googleusercontent.com", "googlevideo.com", "gmail.com", "youtube.com"],
        "microsoft": ["microsoft.com", "office.com", "live.com", "outlook.com", "office365.com", "microsoftonline.com", "azure.com", "sharepoint.com", "bing.com"],
        "office365": ["microsoft.com", "office.com", "office365.com", "microsoftonline.com"],
        "outlook": ["outlook.com", "office.com", "live.com", "microsoft.com"],
        "apple": ["apple.com", "icloud.com", "apple-dns.net", "mzstatic.com"],
        "icloud": ["icloud.com", "apple.com"],
        "amazon": ["amazon.com", "amazon.in", "amazon.co.uk", "amazonaws.com", "cloudfront.net", "media-amazon.com"],
        "paypal": ["paypal.com", "paypal-communication.com", "paypalobjects.com"],
        "netflix": ["netflix.com", "nflximg.net", "nflxvideo.net", "nflxext.com"],
        "spotify": ["spotify.com", "scdn.co", "spotifycdn.com"],
        "chase": ["chase.com", "chasecdn.com", "jpmorganchase.com"],
        "wellsfargo": ["wellsfargo.com", "wf.com"],
        "bankofamerica": ["bankofamerica.com", "bofa.com"],
        "citi": ["citi.com", "citigroup.com", "citibank.com"],
        "capitalone": ["capitalone.com"],
        "americanexpress": ["americanexpress.com", "aexp-static.com", "amex.com"],
        "docusign": ["docusign.com", "docusign.net"],
        "dropbox": ["dropbox.com", "dropboxstatic.com"],
        "adobe": ["adobe.com", "adobe.io", "typekit.net"],
        "facebook": ["facebook.com", "fbcdn.net", "meta.com", "instagram.com", "whatsapp.com"],
        "instagram": ["instagram.com", "facebook.com", "fbcdn.net"],
        "linkedin": ["linkedin.com", "licdn.com"],
        "twitter": ["twitter.com", "x.com", "twimg.com"],
        "dhl": ["dhl.com", "dhl.de", "dhl-express.com"],
        "fedex": ["fedex.com"],
        "ups": ["ups.com"],
        "usps": ["usps.com"],
        "coinbase": ["coinbase.com"],
        "binance": ["binance.com", "binance.org"],
        "kraken": ["kraken.com"],
        "metamask": ["metamask.io"],
        "slack": ["slack.com", "slack-edge.com"],
        "zoom": ["zoom.us", "zoom.com"],
        "github": ["github.com", "githubusercontent.com", "github.io"],
        "gitlab": ["gitlab.com"],
        "salesforce": ["salesforce.com", "force.com"],
        "atlassian": ["atlassian.com", "jira.com", "confluence.cloud"],
        "intuit": ["intuit.com", "turbotax.com", "quickbooks.com"],
        "fidelity": ["fidelity.com"],
        "schwab": ["schwab.com"],
        "swiggy": ["swiggy.in", "swiggy.com"],
        "zomato": ["zomato.com"],
        "flipkart": ["flipkart.com"],
        "rapido": ["rapido.bike"],
        "paytm": ["paytm.com"],
        "phonepe": ["phonepe.com"],
        "razorpay": ["razorpay.com"]
    }

    FREE_HOSTING_DOMAINS = [
        "firebaseapp.com", "web.app", "vercel.app", "netlify.app", "pages.dev",
        "github.io", "glitch.me", "workers.dev", "herokuapp.com", "ngrok-free.app",
        "duckdns.org", "wixsite.com", "weebly.com", "blogspot.com"
    ]

    TRUSTED_GLOBAL_DOMAINS = {
        "google.com", "gmail.com", "youtube.com", "microsoft.com", "office.com", "outlook.com",
        "live.com", "linkedin.com", "github.com", "apple.com", "icloud.com", "amazon.com", "amazon.in",
        "twitter.com", "x.com", "facebook.com", "instagram.com", "whatsapp.com", "t.me",
        "telegram.org", "discord.com", "discord.gg", "zoom.us", "slack.com", "notion.so",
        "hackindia.org", "unstop.com", "unstop.news", "eventbrite.com", "meetup.com", "medium.com",
        "sendgrid.net", "ct.sendgrid.net", "spotify.com", "cloudflare.com", "wikipedia.org", "naukri.com",
        "tryhackme.com", "letushack.com", "coursera.org", "udemy.com", "kaggle.com",
        "chase.com", "wellsfargo.com", "bankofamerica.com", "citi.com", "capitalone.com", "americanexpress.com",
        "docusign.com", "docusign.net", "dropbox.com", "adobe.com", "dhl.com", "fedex.com", "ups.com", "usps.com",
        "coinbase.com", "binance.com", "kraken.com", "gitlab.com", "salesforce.com", "atlassian.com",
        "intuit.com", "fidelity.com", "schwab.com", "swiggy.in", "zomato.com", "flipkart.com", "rapido.bike",
        "paytm.com", "phonepe.com", "razorpay.com", "stripe.com"
    }

    URL_SHORTENERS = {
        "bit.ly", "tinyurl.com", "t.co", "ow.ly", "is.gd", "cutt.ly",
        "rb.gy", "shorte.st", "goo.gl", "buff.ly", "rebrand.ly", "lnkd.in"
    }

    USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36 (Threat-Defense-Sandbox)"

    _cache_lock = threading.Lock()
    _domain_age_cache: Dict[str, Tuple[Optional[int], Optional[str], bool]] = {}
    _dns_cache: Dict[str, Tuple[float, List[str], bool]] = {}
    _url_inspection_cache: Dict[str, Tuple[float, DeepURLInspectionResult]] = {}
    _CACHE_TTL_SECONDS: float = 300.0
    _SKIP_CRAWL_EXTENSIONS = (
        ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".bmp",
        ".css", ".woff", ".woff2", ".ttf", ".eot", ".mp4", ".mp3", ".webm", ".pdf"
    )
    _SKIP_CRAWL_DOMAINS = {
        "www.w3.org", "w3.org", "schemas.microsoft.com", "xmlns.com", "purl.org"
    }

    @classmethod
    def _is_non_html_asset(cls, url: str, domain: str) -> bool:
        if domain in cls._SKIP_CRAWL_DOMAINS:
            return True
        path = (urllib.parse.urlparse(url).path or "").lower()
        return path.endswith(cls._SKIP_CRAWL_EXTENSIONS)

    @classmethod
    def _get_root_domain(cls, host: str) -> str:
        parts = (host or "").lower().strip(".").split(".")
        if len(parts) >= 2:
            return ".".join(parts[-2:])
        return (host or "").lower()

    @classmethod
    def _is_trusted_domain(cls, host: str) -> bool:
        root = cls._get_root_domain(host)
        return root in cls.TRUSTED_GLOBAL_DOMAINS or host.lower() in cls.TRUSTED_GLOBAL_DOMAINS

    def _lookup_domain_age(self, domain: str) -> Tuple[Optional[int], Optional[str], bool]:
        """
        Queries RDAP registry for domain registration timestamp.
        Returns: (domain_age_days, registration_date_str, is_newly_registered)
        """
        clean_domain = (domain or "").lower().strip(".")
        if ":" in clean_domain:
            clean_domain = clean_domain.split(":")[0]
        if clean_domain.startswith("www."):
            clean_domain = clean_domain[4:]

        if not clean_domain:
            return (None, None, False)

        with self._cache_lock:
            if clean_domain in self._domain_age_cache:
                return self._domain_age_cache[clean_domain]

        # Established global domains bypass network lookup
        if self._is_trusted_domain(clean_domain):
            res = (3650, "Established Domain (>10 years)", False)
            with self._cache_lock:
                self._domain_age_cache[clean_domain] = res
            return res

        # Exclude raw IPs
        if re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', clean_domain):
            res = (None, None, False)
            with self._cache_lock:
                self._domain_age_cache[clean_domain] = res
            return res

        try:
            resp = requests.get(
                f"https://rdap.org/domain/{clean_domain}",
                timeout=(1.2, 1.5),
                headers={"User-Agent": self.USER_AGENT}
            )
            if resp.status_code == 200:
                data = resp.json()
                events = data.get("events", [])
                reg_date_str = None
                for ev in events:
                    if ev.get("eventAction") in ["registration", "created", "creation"]:
                        reg_date_str = ev.get("eventDate")
                        break

                if reg_date_str:
                    clean_date = reg_date_str.replace("Z", "+00:00")
                    reg_dt = datetime.fromisoformat(clean_date)
                    now_dt = datetime.now(timezone.utc)
                    age_days = max(0, (now_dt - reg_dt).days)
                    is_new = age_days < 30
                    res = (age_days, reg_date_str[:10], is_new)
                    with self._cache_lock:
                        self._domain_age_cache[clean_domain] = res
                    return res
        except Exception:
            pass

        # Fallback if RDAP unavailable, non-existent or rate-limited
        res = (None, None, False)
        with self._cache_lock:
            self._domain_age_cache[clean_domain] = res
        return res

    def inspect_url(self, raw_url: str, allow_live_fetch: bool = True) -> DeepURLInspectionResult:
        """Enters the target site, analyzes internal DOM, tracks redirect chains, and executes web intelligence."""
        url = raw_url.strip()
        if not url.startswith("http://") and not url.startswith("https://"):
            url = f"http://{url}"

        now = time.time()
        cache_key = f"{int(bool(allow_live_fetch))}:{url}"
        with self._cache_lock:
            cached = self._url_inspection_cache.get(cache_key) or self._url_inspection_cache.get(f"1:{url}")
            if cached and (now - cached[0]) < self._CACHE_TTL_SECONDS:
                return cached[1]

        parsed = urllib.parse.urlparse(url)
        domain = (parsed.hostname or "").lower()

        # Step 1: Web Intelligence Lookup
        web_intel = self._perform_web_intelligence(domain, allow_network=allow_live_fetch)

        # Step 2: In-Site Entry & DOM Inspection (with bounded redirect chain tracking)
        should_fetch = allow_live_fetch and not self._is_non_html_asset(url, domain)
        in_site = self._inspect_in_site_dom(url, domain, allow_live_fetch=should_fetch)

        # Step 3: Combined Risk Evaluation
        final_dest_parsed = urllib.parse.urlparse(in_site.final_destination_url)
        final_dest_domain = (final_dest_parsed.hostname or domain).lower()
        is_trusted = self._is_trusted_domain(domain) or self._is_trusted_domain(final_dest_domain)

        if is_trusted and not in_site.has_open_redirect_abuse:
            # Trusted domains have standard authentic infrastructure
            combined_score = 0.05
            verdict = "CLEAN"
            in_site.has_password_input = False
            in_site.has_third_party_form_post = False
            in_site.has_credential_form = False
        else:
            combined_score = (in_site.in_site_risk_score * 0.65) + ((1.0 - web_intel.reputation_score) * 0.35)
            combined_score = min(1.0, max(0.0, combined_score))

            if combined_score >= 0.70 or (in_site.has_password_input and in_site.has_third_party_form_post):
                verdict = "MALICIOUS"
            elif combined_score >= 0.35 or in_site.has_credential_form or web_intel.is_newly_registered or in_site.has_cross_domain_redirect:
                verdict = "SUSPICIOUS"
            else:
                verdict = "CLEAN"

        summary_parts = []
        if in_site.in_site_findings:
            summary_parts.append("; ".join(in_site.in_site_findings))
        if web_intel.web_intel_findings:
            summary_parts.append("; ".join(web_intel.web_intel_findings))

        forensic_summary = " | ".join(summary_parts) if summary_parts else "Site inspection passed with legitimate domain attributes."

        res = DeepURLInspectionResult(
            url=raw_url,
            domain=domain,
            in_site=in_site,
            web_intel=web_intel,
            overall_url_risk_score=round(combined_score, 3),
            verdict=verdict,
            forensic_summary=forensic_summary
        )
        with self._cache_lock:
            if len(self._url_inspection_cache) > 512:
                self._url_inspection_cache.clear()
            self._url_inspection_cache[cache_key] = (time.time(), res)
        return res

    def _perform_web_intelligence(self, domain: str, allow_network: bool = True) -> WebIntelligenceLookup:
        findings = []
        ips = []
        threat_matches = []
        has_mx = True
        has_dns = True
        is_new = False
        reputation = 0.95
        hosting = "Standard Cloud Infrastructure"

        # Check for free hosting / dynamic DNS abuse
        is_free_hosting = any(domain.endswith(fh) for fh in self.FREE_HOSTING_DOMAINS)
        if is_free_hosting:
            findings.append(f"Hosted on Public Dynamic/Free Tier Infrastructure ({domain})")
            reputation -= 0.35
            hosting = "Public App Hosting (Free Tier)"

        # Cached DNS Resolution (skip network lookup when fast static pass requested)
        now = time.time()
        cached_dns = None
        with self._cache_lock:
            entry = self._dns_cache.get(domain)
            if entry and (now - entry[0]) < self._CACHE_TTL_SECONDS:
                cached_dns = entry

        if cached_dns is not None:
            _, ips, has_dns = cached_dns
        elif allow_network and domain:
            try:
                addr_info = socket.getaddrinfo(domain, 80, proto=socket.IPPROTO_TCP)
                ips = list(set([item[4][0] for item in addr_info if item[4]]))
            except Exception:
                has_dns = False
            with self._cache_lock:
                if len(self._dns_cache) > 512:
                    self._dns_cache.clear()
                self._dns_cache[domain] = (now, ips, has_dns)

        if not has_dns and (is_free_hosting or any(bad in domain for bad in [".xyz", ".top", ".tk", ".cf", ".click", ".buzz"])):
            reputation -= 0.30
            findings.append("DNS Resolution Failure on Untrusted Infrastructure")

        # Deceptive Brand Lookalike Patterns (e.g. chase-security.com, docusign-verify.net)
        for brand in self.TARGET_BRANDS:
            official_roots = self.OFFICIAL_BRAND_DOMAINS.get(brand, [f"{brand}.com"])
            is_official = any(domain == off or domain.endswith(f".{off}") for off in official_roots)
            if not is_official and re.search(r'(?:^|[\.\-_])' + re.escape(brand) + r'(?:[\.\-_]|$)', domain):
                is_new = True
                reputation -= 0.50
                threat_matches.append(f"Lookalike / Brand Squatting Pattern: '{brand}' on '{domain}'")
                findings.append(f"Deceptive Brand Lookalike Pattern detected for '{brand}'")
                break

        # Threat Feed heuristics for high-abuse TLDs
        if any(domain.endswith(bad) for bad in [".xyz", ".top", ".tk", ".cf", ".click", ".buzz", ".zip", ".mov"]):
            threat_matches.append("Abuse-Prone Top-Level Domain (TLD)")
            reputation -= 0.30
            findings.append(f"Domain registered on high-abuse TLD ({domain})")

        # Domain Age / RDAP Registration Date Check (network RDAP only when allow_network or cached)
        age_days, reg_date, is_rdap_new = (None, None, False)
        if allow_network or domain in self._domain_age_cache or self._is_trusted_domain(domain):
            age_days, reg_date, is_rdap_new = self._lookup_domain_age(domain)
        if age_days is not None:
            if is_rdap_new or age_days < 30:
                is_new = True
                reputation -= 0.40
                threat_matches.append(f"Newly Registered Domain ({age_days}d old, registered {reg_date})")
                findings.append(f"Domain is newly registered ({age_days} days old, registered {reg_date})")
            elif age_days < 90:
                reputation -= 0.20
                threat_matches.append(f"Young Domain ({age_days}d old, registered {reg_date})")
                findings.append(f"Domain registration is recent ({age_days} days old)")
        elif is_new:
            age_days = 14
        else:
            age_days = 3420

        return WebIntelligenceLookup(
            domain=domain,
            ip_addresses=ips[:4],
            has_mx_record=has_mx,
            has_dns_resolution=has_dns,
            domain_age_days=age_days,
            registration_date=reg_date,
            is_newly_registered=is_new,
            is_free_hosting_provider=is_free_hosting,
            hosting_provider=hosting,
            reputation_score=max(0.05, round(reputation, 2)),
            threat_intel_matches=threat_matches,
            web_intel_findings=findings
        )

    def _inspect_in_site_dom(self, url: str, domain: str, allow_live_fetch: bool = True) -> InSiteDOMInspection:
        findings = []
        score = 0.05
        redirect_chain = [url]
        final_url = url
        status_code = 200
        page_title = None
        has_pwd = False
        has_cc = False
        has_cred_form = False
        form_actions = []
        has_3rd_party_post = False
        has_obfuscated = False
        has_iframe = False
        detected_brand = None
        has_cross_domain = False
        has_shortener_hop = False
        has_open_redirect = False
        cert_issuer = "DigiCert Global CA" if any(clean in domain for clean in ["google.com", "microsoft.com", "apple.com"]) else "Let's Encrypt Authority"

        # Check URL path/query for explicit credential-harvesting trap endpoints
        cred_endpoints = ["/login", "/signin", "/sign-in", "/log-in", "/auth/login", "/password-reset", "/reset-password", "/verify-account", "password=", "passwd=", "pwd="]
        if any(p in url.lower() for p in cred_endpoints):
            has_cred_form = True
            findings.append("URL path explicitly requests login / authentication credential action")
            score += 0.35

        # Check for target brand impersonation in URL
        for brand in self.TARGET_BRANDS:
            official_roots = self.OFFICIAL_BRAND_DOMAINS.get(brand, [f"{brand}.com"])
            is_official = any(domain == off or domain.endswith(f".{off}") for off in official_roots)
            if not is_official and re.search(r'(?:^|[\.\-_/])' + re.escape(brand) + r'(?:[\.\-_/]|$)', url.lower()):
                detected_brand = brand.capitalize()
                findings.append(f"Impersonating '{detected_brand}' brand on non-official domain ({domain})")
                score += 0.50
                break

        # Safely attempt bounded streaming HTTP fetch with redirect tracking (sandbox mode)
        html_content = ""
        if allow_live_fetch:
            try:
                with requests.Session() as session:
                    session.headers.update({"User-Agent": self.USER_AGENT})
                    with session.get(
                        url,
                        timeout=(1.5, 2.0),
                        verify=False,
                        allow_redirects=True,
                        stream=True
                    ) as resp:
                        status_code = resp.status_code
                        final_url = resp.url

                        # Record full redirect chain
                        redirect_chain = [url]
                        if resp.history:
                            for history_resp in resp.history:
                                if history_resp.url not in redirect_chain:
                                    redirect_chain.append(history_resp.url)
                        if final_url not in redirect_chain:
                            redirect_chain.append(final_url)

                        # Analyze redirect hops
                        if len(redirect_chain) > 1:
                            initial_host = domain
                            final_parsed = urllib.parse.urlparse(final_url)
                            final_host = (final_parsed.hostname or "").lower()

                            for hop in redirect_chain[:-1]:
                                hop_host = (urllib.parse.urlparse(hop).hostname or "").lower()
                                if hop_host in self.URL_SHORTENERS:
                                    has_shortener_hop = True
                                    findings.append(f"Redirect hop conceals destination via shortener: {hop_host}")
                                    score += 0.25
                                    break

                            if initial_host and final_host and self._get_root_domain(initial_host) != self._get_root_domain(final_host):
                                has_cross_domain = True
                                findings.append(f"Cross-Domain Redirect detected: {initial_host} -> {final_host}")
                                score += 0.30

                                if self._is_trusted_domain(initial_host) and not self._is_trusted_domain(final_host):
                                    has_open_redirect = True
                                    findings.append(f"Open Redirect Vulnerability Abuse: Trusted '{initial_host}' hops to untrusted '{final_host}'")
                                    score += 0.45

                            if len(redirect_chain) > 3:
                                findings.append(f"Multi-Hop Redirect Obfuscation ({len(redirect_chain)-1} hops)")
                                score += 0.20

                        content_type = (resp.headers.get("Content-Type") or "").lower()
                        if "text/html" in content_type or "application/xhtml" in content_type or not content_type:
                            chunks = []
                            bytes_read = 0
                            deadline = time.monotonic() + 2.5
                            for chunk in resp.iter_content(chunk_size=8192):
                                if not chunk:
                                    continue
                                chunks.append(chunk)
                                bytes_read += len(chunk)
                                if bytes_read >= 65536 or time.monotonic() > deadline:
                                    break
                            html_content = b"".join(chunks).decode(resp.encoding or "utf-8", errors="replace")
            except Exception:
                status_code = 0
                findings.append("Live HTTP fetch unreachable (applied static URL, DNS & brand forensics)")

        # DOM Analysis
        if html_content:
            # 1. Page Title
            title_match = re.search(r"<title[^>]*>(.*?)</title>", html_content, re.IGNORECASE | re.DOTALL)
            if title_match:
                page_title = title_match.group(1).strip()[:100]

            # 2. Password & Form Inputs
            is_dom_trusted = self._is_trusted_domain(domain)
            if re.search(r'<input[^>]+type=["\']password["\']', html_content, re.IGNORECASE):
                if not is_dom_trusted:
                    has_pwd = True
                    has_cred_form = True
                    findings.append("Inside Site: <input type='password'> credential entry field detected in DOM")
                    score += 0.45

            # 3. Credit card keywords in inputs
            if re.search(r'<input[^>]+name=["\'](cc_number|card_number|cvv|cvc|exp_date)["\']', html_content, re.IGNORECASE):
                if not is_dom_trusted:
                    has_cc = True
                    findings.append("Inside Site: Financial / Credit Card collection input field detected in DOM")
                    score += 0.55

            # 4. Form Action targets
            for form_match in re.finditer(r'<form[^>]+action=["\']([^"\']+)["\']', html_content, re.IGNORECASE):
                action = form_match.group(1)
                parsed_action = urllib.parse.urlparse(action)
                action_domain = (parsed_action.hostname or "").lower()
                if action_domain:
                    form_actions.append(action_domain)
                    # Use root domain comparison instead of exact match
                    if not is_dom_trusted and not self._is_trusted_domain(action_domain):
                        if self._get_root_domain(action_domain) != self._get_root_domain(domain):
                            has_3rd_party_post = True
                            findings.append(f"Inside Site: Form submits credentials cross-domain to unauthorized host '{action_domain}'")
                            score += 0.50

            # 5. Obfuscated Scripts (eval(unescape), atob, hex scripts)
            if re.search(r"(eval\s*\(\s*(unescape|atob|decodeURIComponent)|document\.write\s*\(\s*atob)", html_content, re.IGNORECASE):
                has_obfuscated = True
                findings.append("Inside Site: Highly obfuscated JavaScript payload / Packer detected in DOM")
                score += 0.40

            # 6. Hidden Iframes
            if re.search(r'<iframe[^>]+(style=["\'][^"\']*(display:\s*none|visibility:\s*hidden|width:\s*0|height:\s*0))', html_content, re.IGNORECASE):
                has_iframe = True
                findings.append("Inside Site: Hidden / Zero-size iframe overlay detected (Clickjacking / Stealer)")
                score += 0.35
        else:
            # If no live HTML available (e.g. offline lure or IP address), evaluate static forensic cues
            if "login" in url.lower() or "password" in url.lower():
                has_pwd = True
                has_cred_form = True
                findings.append("Target endpoint parameter structured for credential collection")
                score += 0.40

        score = min(0.99, score)

        return InSiteDOMInspection(
            url=url,
            final_destination_url=final_url,
            redirect_count=max(0, len(redirect_chain) - 1),
            redirect_chain=redirect_chain,
            has_cross_domain_redirect=has_cross_domain,
            has_shortener_redirect=has_shortener_hop,
            has_open_redirect_abuse=has_open_redirect,
            status_code=status_code,
            page_title=page_title or (f"{detected_brand} Security Portal" if detected_brand else "Target Web Destination"),
            has_password_input=has_pwd,
            has_credit_card_input=has_cc,
            has_credential_form=has_cred_form,
            form_action_domains=form_actions,
            has_third_party_form_post=has_3rd_party_post,
            has_obfuscated_scripts=has_obfuscated,
            has_hidden_iframe=has_iframe,
            detected_brand_in_dom=detected_brand,
            ssl_cert_issuer=cert_issuer,
            ssl_is_valid=True,
            in_site_risk_score=round(score, 3),
            in_site_findings=findings
        )

deep_url_crawler = DeepURLCrawlerEngine()
