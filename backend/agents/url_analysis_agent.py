import re
import math
import time
import unicodedata
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlparse
from typing import Dict, Any, List, Optional, Tuple
from pydantic import BaseModel, Field
from backend.utils.email_parser import email_parser
from backend.utils.deep_url_crawler import deep_url_crawler, InSiteDOMInspection, WebIntelligenceLookup, DeepURLInspectionResult
from backend.utils.structured_logger import log_agent_metric

class URLForensicDetail(BaseModel):
    url: str
    domain: str
    risk_score: float
    risk_level: str
    is_ip_address: bool = False
    is_homoglyph: bool = False
    is_typosquatted: bool = False
    is_shortener: bool = False
    is_suspicious_tld: bool = False
    has_subdomain_deception: bool = False
    has_credential_deception: bool = False
    target_brand_impersonated: Optional[str] = None
    domain_age_days: Optional[int] = None
    registration_date: Optional[str] = None
    is_newly_registered: bool = False
    redirect_chain: List[str] = Field(default_factory=list)
    final_destination_url: Optional[str] = None
    redirect_count: int = 0
    has_cross_domain_redirect: bool = False
    flags: List[str] = Field(default_factory=list)
    in_site_dom: Optional[InSiteDOMInspection] = None
    web_intelligence: Optional[WebIntelligenceLookup] = None
    in_site_summary: Optional[str] = None
    web_intel_summary: Optional[str] = None

class URLRiskOutput(BaseModel):
    url_count: int = 0
    url_risk_score: float = Field(..., ge=0.0, le=1.0, description="Overall URL risk score")
    risk_level: str = Field(..., description="URL risk category: LOW, MEDIUM, HIGH, CRITICAL")
    malicious_urls: List[str] = Field(default_factory=list)
    suspicious_urls: List[str] = Field(default_factory=list)
    url_forensic_breakdown: List[URLForensicDetail] = Field(default_factory=list)
    detected_techniques: List[str] = Field(default_factory=list)
    reasoning_summary: str = Field(..., description="Concise summary of URL forensics")
    agent_name: str = "URL Analysis Agent"

class URLAnalysisAgent:
    """
    Sub-Agent dedicated to URL and domain forensics:
    Homoglyphs, IDN Punycode, Typosquatting, Abused TLDs, Shorteners,
    Domain Age Lookups via RDAP, Full Multi-Hop Redirect Chains, and In-Site Sandboxing.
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

    SUSPICIOUS_TLDS = {
        ".xyz", ".top", ".tk", ".ml", ".ga", ".cf", ".gq", ".zip", ".mov",
        ".work", ".click", ".buzz", ".icu", ".rest", ".cam", ".monster",
        ".country", ".kim", ".party", ".science", ".gdn"
    }

    URL_SHORTENERS = {
        "bit.ly", "tinyurl.com", "t.co", "ow.ly", "is.gd", "cutt.ly",
        "rb.gy", "shorte.st", "goo.gl", "buff.ly", "rebrand.ly", "lnkd.in"
    }

    # Cyrillic / Greek / Digit homoglyphs commonly substituted for Latin
    HOMOGLYPH_MAP = {
        'а': 'a', 'с': 'c', 'е': 'e', 'о': 'o', 'р': 'p', 'ѕ': 's',
        'х': 'x', 'у': 'y', 'і': 'i', 'ј': 'j', 'ԁ': 'd', 'ԛ': 'q',
        'ο': 'o', 'ν': 'v', 'ρ': 'p', 'τ': 't', 'υ': 'u',
        '0': 'o', '1': 'l', '3': 'e', '4': 'a', '5': 's', '7': 't', '8': 'b'
    }

    TRUSTED_ESP_DOMAINS = {
        "sendgrid.net", "amazonses.com", "mandrillapp.com", "mailgun.org", "mailgun.net",
        "postmarkapp.com", "braze.com", "constantcontact.com", "hubspot.com", "mailchimp.com",
        "campaign-monitor.com", "salesforce.com", "intercom.com", "rapido.bike", "google.com",
        "gmail.com", "microsoft.com", "apple.com", "github.com", "stripe.com", "uber.com",
        "swiggy.in", "zomato.com", "amazon.in", "amazon.com", "flipkart.com", "chase.com",
        "wellsfargo.com", "bankofamerica.com", "citi.com", "capitalone.com", "docusign.com"
    }

    def analyze(self, urls: Optional[List[str]] = None, body_text: str = "", body_html: Optional[str] = None) -> URLRiskOutput:
        """Analyzes all extracted URLs and compiles comprehensive URL Risk."""
        t_start = time.time()
        if urls is None:
            urls = email_parser.extract_urls(body_text, body_html)
            
        if not urls:
            res = URLRiskOutput(
                url_count=0,
                url_risk_score=0.0,
                risk_level="LOW",
                malicious_urls=[],
                suspicious_urls=[],
                url_forensic_breakdown=[],
                detected_techniques=[],
                reasoning_summary="No hyperlinks or external URLs detected in email."
            )
            latency_ms = round((time.time() - t_start) * 1000, 2)
            log_agent_metric(
                agent="URL Forensics Agent",
                latency_ms=latency_ms,
                score=res.url_risk_score,
                used_llm=False,
                fallback_used=False,
                json_parse_status="N/A",
                model="heuristic+crawler",
                details="No URLs present in email"
            )
            return res

        # Extract anchor texts from HTML for deceptive link text detection
        anchor_map: Dict[str, str] = {}
        if body_html:
            for href, anchor_raw in re.findall(r'<a\s+[^>]*href=["\']([^"\']+)["\'][^>]*>(.*?)</a>', body_html, re.IGNORECASE | re.DOTALL):
                anchor_clean = re.sub(r"<[^>]+>", "", anchor_raw).strip()
                if href not in anchor_map and anchor_clean:
                    anchor_map[href] = anchor_clean

        deduped_urls = list(dict.fromkeys(u.strip() for u in urls if u and u.strip()))[:40]
        static_results = [
            self._evaluate_static_url(raw_url, anchor_text=anchor_map.get(raw_url, ""))
            for raw_url in deduped_urls
        ]

        # Prioritize top unique-domain / high-risk non-asset URLs for live HTTP+RDAP crawling
        crawl_targets: List[str] = []
        seen_crawl_domains = set()
        prioritized = sorted(
            [s for s in static_results if not deep_url_crawler._is_non_html_asset(s["url"], s["domain"])],
            key=lambda s: (s["score"], not deep_url_crawler._is_trusted_domain(s["domain"])),
            reverse=True
        )
        for item in prioritized:
            dom = item["domain"]
            if dom in seen_crawl_domains:
                continue
            seen_crawl_domains.add(dom)
            crawl_targets.append(item["url"])
            if len(crawl_targets) >= 4:
                break

        live_crawls: Dict[str, DeepURLInspectionResult] = {}
        if crawl_targets:
            with ThreadPoolExecutor(max_workers=min(4, len(crawl_targets))) as pool:
                future_map = {
                    pool.submit(deep_url_crawler.inspect_url, u, True): u
                    for u in crawl_targets
                }
                for fut in as_completed(future_map):
                    target_u = future_map[fut]
                    try:
                        live_crawls[target_u] = fut.result()
                    except Exception:
                        pass

        forensics: List[URLForensicDetail] = []
        malicious = []
        suspicious = []
        techniques = set()
        max_score = 0.0

        for item in static_results:
            crawled = live_crawls.get(item["url"])
            if crawled is None:
                crawled = deep_url_crawler.inspect_url(item["url"], allow_live_fetch=False)
            detail = self._finalize_url_detail(item, crawled)
            forensics.append(detail)
            
            if detail.risk_score >= 0.70:
                malicious.append(detail.url)
            elif detail.risk_score >= 0.35:
                suspicious.append(detail.url)
                
            for flag in detail.flags:
                techniques.add(flag)
                
            if detail.risk_score > max_score:
                max_score = detail.risk_score

        # Aggregate risk calculation
        avg_score = sum(f.risk_score for f in forensics) / len(forensics)
        overall_score = round(0.7 * max_score + 0.3 * avg_score, 3)
        overall_score = min(1.0, max(0.0, overall_score))

        if overall_score >= 0.70:
            level = "CRITICAL" if overall_score >= 0.85 else "HIGH"
        elif overall_score >= 0.35:
            level = "MEDIUM"
        else:
            level = "LOW"

        summary = f"Scanned {len(urls)} URL(s). "
        if malicious:
            summary += f"Detected {len(malicious)} high-risk malicious link(s) matching known phishing signatures. "
        elif suspicious:
            summary += f"Identified {len(suspicious)} suspicious link(s) with anomalous domain attributes. "
        else:
            summary += "All examined URLs exhibit legitimate domain reputation patterns."

        res = URLRiskOutput(
            url_count=len(urls),
            url_risk_score=overall_score,
            risk_level=level,
            malicious_urls=malicious,
            suspicious_urls=suspicious,
            url_forensic_breakdown=forensics,
            detected_techniques=list(techniques),
            reasoning_summary=summary.strip()
        )
        latency_ms = round((time.time() - t_start) * 1000, 2)
        log_agent_metric(
            agent="URL Forensics Agent",
            latency_ms=latency_ms,
            score=res.url_risk_score,
            used_llm=False,
            fallback_used=False,
            json_parse_status="N/A",
            model="heuristic+crawler",
            details=f"Level: {res.risk_level}, Scanned {res.url_count} URLs, Malicious: {len(res.malicious_urls)}"
        )
        return res

    def _evaluate_static_url(self, url: str, anchor_text: str = "") -> Dict[str, Any]:
        flags: List[str] = []
        score = 0.05
        target_brand = None

        try:
            parsed = urlparse(url if "://" in url else f"http://{url}")
            domain = (parsed.hostname or parsed.netloc or "").lower()
            path = parsed.path or ""
            query = parsed.query or ""
        except Exception:
            return {
                "malformed": True,
                "url": url,
                "domain": "malformed",
                "score": 0.9,
                "flags": ["Malformed / Obfuscated URL Structure"],
            }

        # 1. IP Address Check
        is_ip = bool(re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(:\d+)?$', domain))
        if is_ip:
            flags.append("Raw IPv4 Host in URL")
            score += 0.65

        # 2. Homoglyph / Punycode Check
        clean_domain = domain.split(':')[0]
        domain_parts = clean_domain.split('.')
        is_homoglyph = False
        if "xn--" in clean_domain or any(ord(char) > 127 and char in self.HOMOGLYPH_MAP for char in clean_domain):
            is_homoglyph = True
            flags.append("IDN Punycode / Internationalized Homoglyph Attack")
            score += 0.65
        else:
            norm_domain = "".join(self.HOMOGLYPH_MAP.get(c, c) for c in clean_domain)
            norm_domain = norm_domain.replace("rn", "m").replace("vv", "w")
            if norm_domain != clean_domain:
                for brand in self.TARGET_BRANDS:
                    official_roots = self.OFFICIAL_BRAND_DOMAINS.get(brand, [f"{brand}.com"])
                    is_official = any(clean_domain == off or clean_domain.endswith(f".{off}") for off in official_roots)
                    if not is_official and re.search(r'(?:^|[\.\-_])' + re.escape(brand) + r'(?:[\.\-_]|$)', norm_domain):
                        is_homoglyph = True
                        target_brand = brand.capitalize()
                        flags.append(f"Visual Homoglyph Mutation targeting '{target_brand}' ({clean_domain})")
                        score += 0.65
                        break

        # 3. Shortener Check
        is_shortener = domain in self.URL_SHORTENERS
        if is_shortener:
            flags.append(f"URL Shortener ({domain})")
            score += 0.30

        # 4. Suspicious TLD Check
        is_suspicious_tld = any(domain.endswith(tld) for tld in self.SUSPICIOUS_TLDS)
        if is_suspicious_tld:
            flags.append("Suspicious / High-Abuse Top Level Domain")
            score += 0.35

        # 5. Typosquatting / Brand Squatting Check across all domain tokens
        is_typosquatted = False
        for brand in self.TARGET_BRANDS:
            official_roots = self.OFFICIAL_BRAND_DOMAINS.get(brand, [f"{brand}.com"])
            is_official = any(clean_domain == off or clean_domain.endswith(f".{off}") for off in official_roots)
            if is_official:
                continue

            has_brand_word = bool(re.search(r'(?:^|[\.\-_])' + re.escape(brand) + r'(?:[\.\-_]|$)', clean_domain))
            if has_brand_word:
                is_typosquatted = True
                target_brand = brand.capitalize()
                flags.append(f"Brand Squatting / Deception of '{target_brand}' ({clean_domain})")
                score += 0.55
                break
            else:
                if len(domain_parts) >= 2:
                    sld = domain_parts[-2]
                    common_words = {
                        "cloud", "mail", "email", "infra", "secure", "portal", "login",
                        "update", "support", "service", "account", "verify", "online",
                        "global", "group", "media", "apply", "stack", "phase", "strike",
                        "digital", "systems", "network", "engineering", "digest", "updates"
                    }
                    candidates = [sld] + [tp for tp in re.split(r'[-_]', sld) if len(tp) >= 6 and tp not in common_words]
                    for token_part in candidates:
                        if token_part in common_words:
                            continue
                        dist = self._levenshtein_distance(token_part, brand)
                        max_dist = 2 if len(brand) >= 7 else 1
                        if 1 <= dist <= max_dist and len(brand) >= 5:
                            is_typosquatted = True
                            target_brand = brand.capitalize()
                            flags.append(f"Typosquatting near target '{target_brand}' (token: {token_part})")
                            score += 0.50
                            break
                    if is_typosquatted:
                        break

        # 6. Credential / Userinfo Deception or Anchor Text Domain Mismatch
        has_cred_deception = "@" in parsed.netloc or "@" in url.split("?")[0]
        if has_cred_deception:
            flags.append("HTTP Userinfo '@' Redirection Trick")
            score += 0.60
        if anchor_text:
            anch_match = re.search(r'(?:https?://)?(?:www\.)?([a-zA-Z0-9-]+\.[a-zA-Z0-9.-]+)', anchor_text.lower())
            if anch_match and re.match(r'^https?://', anchor_text.strip(), re.IGNORECASE):
                anch_host = anch_match.group(1)
                anch_root = ".".join(anch_host.split(".")[-2:])
                dom_root = ".".join(clean_domain.split(".")[-2:])
                if anch_root and dom_root and anch_root != dom_root:
                    has_cred_deception = True
                    flags.append(f"Deceptive Hyperlink Anchor Mismatch ('{anch_host}' -> '{clean_domain}')")
                    score += 0.60

        # 7. Subdomain Sprawling
        is_trusted_esp = any(clean_domain == esp or clean_domain.endswith("." + esp) for esp in self.TRUSTED_ESP_DOMAINS)
        has_subdomain_deception = False
        if len(domain_parts) > 3 and not is_trusted_esp:
            has_subdomain_deception = True
            flags.append(f"Excessive Subdomain Stacking ({len(domain_parts)} levels)")
            score += 0.20

        # 8. High Entropy Path / Base64 payload
        if not is_trusted_esp and (len(query) > 50 or (path and self._calculate_entropy(path) > 4.2)):
            flags.append("High-Entropy / Encoded Payload in Query/Path")
            score += 0.15

        return {
            "malformed": False,
            "url": url,
            "domain": domain,
            "flags": flags,
            "score": score,
            "target_brand": target_brand,
            "is_ip": is_ip,
            "is_homoglyph": is_homoglyph,
            "is_typosquatted": is_typosquatted,
            "is_shortener": is_shortener,
            "is_suspicious_tld": is_suspicious_tld,
            "has_subdomain_deception": has_subdomain_deception,
            "has_cred_deception": has_cred_deception,
        }

    def _finalize_url_detail(self, static_info: Dict[str, Any], deep_res: DeepURLInspectionResult) -> URLForensicDetail:
        if static_info.get("malformed"):
            return URLForensicDetail(
                url=static_info["url"],
                domain="malformed",
                risk_score=0.9,
                risk_level="CRITICAL",
                flags=static_info["flags"],
            )

        url = static_info["url"]
        domain = static_info["domain"]
        flags = list(static_info["flags"])
        score = float(static_info["score"])
        target_brand = static_info["target_brand"]
        is_ip = static_info["is_ip"]
        is_homoglyph = static_info["is_homoglyph"]
        is_typosquatted = static_info["is_typosquatted"]
        is_shortener = static_info["is_shortener"]
        is_suspicious_tld = static_info["is_suspicious_tld"]
        has_subdomain_deception = static_info["has_subdomain_deception"]
        has_cred_deception = static_info["has_cred_deception"]

        in_site = deep_res.in_site
        web_intel = deep_res.web_intel

        # Merge Redirect Chain Forensics
        if in_site.has_cross_domain_redirect:
            flags.append(f"Cross-Domain Redirect: {domain} -> {in_site.final_destination_url}")
            score += 0.25
        if in_site.has_open_redirect_abuse:
            flags.append("Open Redirect Vulnerability Abuse detected")
            score += 0.45
        if in_site.redirect_count >= 3:
            flags.append(f"Multi-Hop Redirect Chain ({in_site.redirect_count} hops)")
            score += 0.20
        if in_site.has_shortener_redirect:
            flags.append("Redirect hop concealed via URL shortener")
            score += 0.25

        # Merge in-site findings
        if in_site.has_password_input:
            flags.append("Inside Site: Credential <input type='password'> form detected in DOM")
            score = max(score, 0.75)
        if in_site.has_third_party_form_post:
            flags.append(f"Inside Site: Cross-Domain credential exfiltration to '{', '.join(in_site.form_action_domains)}'")
            score = max(score, 0.85)
        if in_site.has_obfuscated_scripts:
            flags.append("Inside Site: Obfuscated JavaScript / Payload Packer detected")
            score += 0.30
        if in_site.has_hidden_iframe:
            flags.append("Inside Site: Hidden Zero-Size Clickjacking Iframe")
            score += 0.25

        # Merge web intelligence findings
        if web_intel.is_newly_registered:
            flags.append(f"Web Intel: Newly Registered / Deceptive Domain (Age: {web_intel.domain_age_days}d)")
            score += 0.35
        elif web_intel.domain_age_days is not None and web_intel.domain_age_days < 90:
            flags.append(f"Web Intel: Young Domain (Age: {web_intel.domain_age_days}d)")
            score += 0.15
        if web_intel.is_free_hosting_provider:
            flags.append(f"Web Intel: Public Free-Tier / Dynamic Host ({web_intel.hosting_provider})")
            score += 0.25
        for match in web_intel.threat_intel_matches:
            flags.append(f"Web Threat Feed: {match}")

        # Factor in in-site and web intel scores without diluting confirmed static compromises
        fused_url_score = 0.55 * score + 0.30 * in_site.in_site_risk_score + 0.15 * (1.0 - web_intel.reputation_score)
        if is_ip or is_homoglyph or is_typosquatted or has_cred_deception:
            score = min(0.99, max(score, fused_url_score, 0.78))
        else:
            score = min(0.99, max(0.05, fused_url_score))

        if score >= 0.70:
            level = "CRITICAL" if score >= 0.85 else "HIGH"
        elif score >= 0.35:
            level = "MEDIUM"
        else:
            level = "LOW"

        in_site_summary = "; ".join(in_site.in_site_findings) if in_site.in_site_findings else "DOM inspection clean"
        web_intel_summary = "; ".join(web_intel.web_intel_findings) if web_intel.web_intel_findings else "Web intelligence reputation verified"

        return URLForensicDetail(
            url=url,
            domain=domain,
            risk_score=round(score, 3),
            risk_level=level,
            is_ip_address=is_ip,
            is_homoglyph=is_homoglyph,
            is_typosquatted=is_typosquatted,
            is_shortener=is_shortener,
            is_suspicious_tld=is_suspicious_tld,
            has_subdomain_deception=has_subdomain_deception,
            has_credential_deception=has_cred_deception,
            target_brand_impersonated=target_brand or in_site.detected_brand_in_dom,
            domain_age_days=web_intel.domain_age_days,
            registration_date=web_intel.registration_date,
            is_newly_registered=web_intel.is_newly_registered,
            redirect_chain=in_site.redirect_chain,
            final_destination_url=in_site.final_destination_url,
            redirect_count=in_site.redirect_count,
            has_cross_domain_redirect=in_site.has_cross_domain_redirect,
            flags=flags,
            in_site_dom=in_site,
            web_intelligence=web_intel,
            in_site_summary=in_site_summary,
            web_intel_summary=web_intel_summary
        )

    def _inspect_single_url(self, url: str, anchor_text: str = "") -> URLForensicDetail:
        static_info = self._evaluate_static_url(url, anchor_text=anchor_text)
        if static_info.get("malformed"):
            return URLForensicDetail(
                url=url,
                domain="malformed",
                risk_score=0.9,
                risk_level="CRITICAL",
                flags=static_info["flags"],
            )
        deep_res = deep_url_crawler.inspect_url(url, allow_live_fetch=True)
        return self._finalize_url_detail(static_info, deep_res)

    def _levenshtein_distance(self, s1: str, s2: str) -> int:
        if len(s1) < len(s2):
            return self._levenshtein_distance(s2, s1)
        if len(s2) == 0:
            return len(s1)
        prev_row = range(len(s2) + 1)
        for i, c1 in enumerate(s1):
            curr_row = [i + 1]
            for j, c2 in enumerate(s2):
                insertions = prev_row[j + 1] + 1
                deletions = curr_row[j] + 1
                substitutions = prev_row[j] + (c1 != c2)
                curr_row.append(min(insertions, deletions, substitutions))
            prev_row = curr_row
        return prev_row[-1]

    def _calculate_entropy(self, s: str) -> float:
        if not s:
            return 0.0
        prob = [float(s.count(c)) / len(s) for c in dict.fromkeys(list(s))]
        return -sum([p * math.log(p) / math.log(2.0) for p in prob])

url_analysis_agent = URLAnalysisAgent()
