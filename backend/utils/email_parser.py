import email
from email import policy
import re
from typing import Dict, Any, List, Optional
from bs4 import BeautifulSoup

class EmailParser:
    """
    Parses raw RFC 5322 EML strings or structured email dictionaries
    into a standardized representation for agentic analysis.
    """
    
    @staticmethod
    def parse_raw_eml(eml_content: str) -> Dict[str, Any]:
        """Parses raw EML string into headers, body, links, and metadata."""
        msg = email.message_from_string(eml_content, policy=policy.default)
        
        # Extract headers
        headers_dict: Dict[str, Any] = {}
        for k, v in msg.items():
            if k in headers_dict:
                if isinstance(headers_dict[k], list):
                    headers_dict[k].append(str(v))
                else:
                    headers_dict[k] = [headers_dict[k], str(v)]
            else:
                headers_dict[k] = str(v)
                
        subject = msg.get("Subject", "(No Subject)")
        sender = msg.get("From", "")
        to = msg.get("To", "")
        reply_to = msg.get("Reply-To", "")
        date = msg.get("Date", "")
        return_path = msg.get("Return-Path", "")
        
        # Body extraction
        body_plain = ""
        body_html = ""
        
        if msg.is_multipart():
            for part in msg.walk():
                content_type = part.get_content_type()
                content_disposition = str(part.get("Content-Disposition"))
                
                if "attachment" not in content_disposition:
                    if content_type == "text/plain":
                        body_plain += part.get_content() or ""
                    elif content_type == "text/html":
                        body_html += part.get_content() or ""
        else:
            content_type = msg.get_content_type()
            if content_type == "text/plain":
                body_plain = msg.get_content() or ""
            elif content_type == "text/html":
                body_html = msg.get_content() or ""
                
        if not body_plain and body_html:
            # Fallback extract text from HTML
            soup = BeautifulSoup(body_html, "html.parser")
            body_plain = soup.get_text(separator=" ", strip=True)
            
        return {
            "subject": subject,
            "sender": sender,
            "to": to,
            "reply_to": reply_to,
            "date": date,
            "return_path": return_path,
            "headers": headers_dict,
            "body_plain": body_plain,
            "body_html": body_html
        }

    @staticmethod
    def extract_urls(text: str, html: Optional[str] = None) -> List[str]:
        """Extracts and normalizes unique URLs from plain text and HTML anchors."""
        urls = set()
        
        # Plain text regex
        url_pattern = re.compile(
            r'https?://(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}(?::\d+)?(?:/[^\s<>"\'\(\)]*)?',
            re.IGNORECASE
        )
        for match in url_pattern.finditer(text or ""):
            urls.add(match.group(0).rstrip('.,;!?"\')'))
            
        # HTML anchors
        if html:
            try:
                soup = BeautifulSoup(html, "html.parser")
                for a in soup.find_all("a", href=True):
                    href = a["href"].strip()
                    if href.startswith("http://") or href.startswith("https://"):
                        urls.add(href)
            except Exception:
                pass
                
        return list(urls)

email_parser = EmailParser()
