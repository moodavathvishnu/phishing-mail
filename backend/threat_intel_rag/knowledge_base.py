# Curated Cyber Threat Intelligence Knowledge Base for Phishing RAG

THREAT_INTEL_RECORDS = [
    {
        "id": "TTP-M365-001",
        "title": "Microsoft 365 / Entra ID Reverse-Proxy MFA Bypass (EvilProxy)",
        "mitre_id": "T1566.002",
        "tactic": "Initial Access / Credential Access",
        "severity": "CRITICAL",
        "description": "Adversaries deploy AitM (Adversary-in-the-Middle) reverse proxies disguised as Office 365 / Outlook login portals. The email creates false urgency claiming 'Password Expiration' or 'MFA Re-verification Required'. Once victim logs in, session cookies and OAuth tokens are harvested.",
        "keywords": ["microsoft", "office365", "outlook", "password", "mfa", "session", "expired", "re-authenticate", "login.microsoft", "verify"],
        "typical_url_patterns": ["*.xyz", "*.top", "login.microsoftonline.com.*", "*-auth-verify.com"],
        "typical_header_indicators": ["DMARC Fail / SoftFail", "Misaligned Return-Path", "Display Name: Microsoft Security Support"],
        "recommended_playbook": "Revoke active Entra ID / O365 user session tokens immediately, trigger password reset, and enforce FIDO2 / Passkey phishing-resistant MFA."
    },
    {
        "id": "TTP-DOCUSIGN-002",
        "title": "DocuSign e-Signature Brand Impersonation & Malicious Redirect",
        "mitre_id": "T1566.002",
        "tactic": "Initial Access / Credential Harvesting",
        "severity": "HIGH",
        "description": "Phishing campaign impersonating DocuSign notification emails ('Completed: Please Review Document', 'Financial Agreement Signed'). Links route through URL shorteners or dynamic redirection services to harvest corporate identity credentials or deliver macro-laden attachments.",
        "keywords": ["docusign", "signature", "sign document", "review document", "completed document", "agreement", "pdf", "invoice"],
        "typical_url_patterns": ["*docusign*evil*", "bit.ly/*", "cutt.ly/*", "tinyurl.com/*"],
        "typical_header_indicators": ["Sender domain is not docusign.net or docusign.com", "SPF Pass for unrelated domain", "Reply-To mismatch"],
        "recommended_playbook": "Validate signature envelope directly via docusign.com without clicking email links. Block destination domain at web proxy."
    },
    {
        "id": "TTP-BEC-CEO-003",
        "title": "Business Email Compromise (BEC) - Executive Impersonation & Wire Fraud",
        "mitre_id": "T1566.001",
        "tactic": "Initial Access / Defense Evasion / Financial Fraud",
        "severity": "CRITICAL",
        "description": "Spear-phishing emails targeting finance/accounting personnel claiming to be from the CEO or CFO. Pretext involves 'Confidential Acquisition', 'Urgent Vendor Wire Transfer', or 'Gift Card Purchase for Team Recognition'. Emails usually contain zero links or attachments, relying purely on text persuasion and display-name spoofing.",
        "keywords": ["wire transfer", "confidential", "urgent wire", "ceo", "cfo", "vendor payment", "acquisition", "bank details", "gift card", "payroll direct deposit"],
        "typical_url_patterns": [],
        "typical_header_indicators": ["Display Name: CEO Name", "Sender is external freemail (e.g., gmail.com)", "Reply-To directs to personal address"],
        "recommended_playbook": "Establish out-of-band secondary phone/voice verification with the executive. Check internal ERP wire transfer policies."
    },
    {
        "id": "TTP-PAYPAL-004",
        "title": "PayPal / Banking Unauthorized Transaction & Refund Pretext",
        "mitre_id": "T1566.002",
        "tactic": "Initial Access / Social Engineering",
        "severity": "HIGH",
        "description": "Fake transaction alert stating a large unauthorized purchase (e.g. '$849.00 USD for iPhone 15') has been charged to PayPal or Chase/BoA account. Employs urgency stating 'If you did not make this purchase, click here or call immediately to dispute and claim refund'.",
        "keywords": ["paypal", "unauthorized transaction", "refund", "dispute charge", "bank of america", "chase", "invoice paid", "fraud department"],
        "typical_url_patterns": ["*paypal-support*", "paypa1.com", "*-dispute-center.com"],
        "typical_header_indicators": ["DKIM missing or invalid", "SPF SoftFail", "From address from unrelated generic server"],
        "recommended_playbook": "Advise user to check PayPal account via official mobile app. Submit fraudulent domain to Google Safe Browsing and Netcraft."
    },
    {
        "id": "TTP-QR-QUISH-005",
        "title": "Quishing - QR Code Phishing & Security Bypass",
        "mitre_id": "T1566.003",
        "tactic": "Initial Access / Security Tool Bypass",
        "severity": "HIGH",
        "description": "Adversary embeds a QR code within an email image (e.g., '2FA Authenticator Upgrade' or 'HR Survey'). Email text contains minimal text to evade NLP scanners. When scanned with a smartphone, the QR code redirects outside perimeter inspection.",
        "keywords": ["qr code", "scan qr", "2fa upgrade", "authenticator app", "scan with phone", "hr benefits qr"],
        "typical_url_patterns": ["Mobile deep links", "Punycode domain targets"],
        "typical_header_indicators": ["Image-heavy body", "Minimal plain text body"],
        "recommended_playbook": "Enable mobile endpoint threat defense (MDM). Never scan QR codes from untrusted emails for authentication."
    },
    {
        "id": "TTP-SHIPPING-006",
        "title": "Logistics & Delivery Problem Malware Lure (DHL / FedEx / USPS)",
        "mitre_id": "T1566.001",
        "tactic": "Initial Access / Malware Delivery",
        "severity": "MEDIUM",
        "description": "Notifications pretending to be DHL, FedEx, or USPS claiming package delivery failed due to incomplete address. Urges user to download tracking label / receipt (often ISO, ZIP, or EXE disguised as PDF) or pay customs fee.",
        "keywords": ["dhl", "fedex", "usps", "delivery failed", "package pending", "customs fee", "tracking label", "parcel update"],
        "typical_url_patterns": ["*dhl-tracking-portal*", "*usps-redelivery*"],
        "typical_header_indicators": ["From header spoofing logistics brand with third-party mail server"],
        "recommended_playbook": "Verify tracking number on carrier's official website. Block archive file attachments (.iso, .zip, .vbs) at gateway."
    },
    {
        "id": "TTP-HR-PAYROLL-007",
        "title": "HR / Benefits & Direct Deposit Modification Phish",
        "mitre_id": "T1566.002",
        "tactic": "Credential Access / Financial Redirection",
        "severity": "HIGH",
        "description": "Lure targeting employee work portals around pay cycle dates ('New 2026 Health Plan Enrollment', 'W-2 Tax Form Ready', 'Mandatory Direct Deposit Confirmation'). Phishing page harvests SSO credentials to divert employee bank routing numbers.",
        "keywords": ["hr portal", "w2", "tax form", "payroll", "direct deposit", "benefits enrollment", "salary adjustment", "employee portal"],
        "typical_url_patterns": ["*hr-employee-portal*", "*adp-payroll-update*"],
        "typical_header_indicators": ["Display name spoofing HR Director", "SPF Fail"],
        "recommended_playbook": "Contact internal Human Resources directly through internal chat. Verify bank account modifications with physical dual-approval."
    },
    {
        "id": "TTP-LEGIT-TRANSACTIONAL-008",
        "title": "Legitimate Enterprise Communication Baseline",
        "mitre_id": "None",
        "tactic": "Authorized Business Communication",
        "severity": "SAFE",
        "description": "Standard transactional receipts, authorized newsletters, internal company announcements, or confirmed automated alerts featuring valid SPF/DKIM/DMARC alignment, established domain reputation, and clear unsubscribe/opt-out mechanisms.",
        "keywords": ["newsletter", "weekly digest", "order confirmation", "receipt", "unsubscribe", "view in browser", "privacy policy"],
        "typical_url_patterns": ["Legitimate HTTPS domains with matching enterprise FQDN"],
        "typical_header_indicators": ["SPF: PASS", "DKIM: PASS", "DMARC: PASS", "Alignment: ALIGNED"],
        "recommended_playbook": "No incident response necessary. Mark as safe and deliver to inbox."
    }
]
