import re
import email
import hashlib
from email import policy
from email.message import EmailMessage
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

import tldextract
from bs4 import BeautifulSoup


@dataclass
class AttachmentMeta:
    filename: str
    content_type: str
    size_bytes: int
    sha256: str
    data: bytes


@dataclass
class ParsedEmail:
    message_id: str
    subject: str
    from_addr: str
    reply_to: str | None
    to_addrs: list[str]
    date_str: str | None
    spf: str | None
    dkim: str | None
    dmarc: str | None
    auth_results_raw: str | None
    body_text: str
    body_html: str | None
    urls: list[str]
    attachments: list[AttachmentMeta]
    heuristic_flags: list[str]
    raw_headers: dict[str, str]


_URL_RE = re.compile(
    r'https?://[^\s<>"\')\]]+',
    re.IGNORECASE,
)


def _extract_urls(text: str, html: str | None) -> list[str]:
    urls: set[str] = set(_URL_RE.findall(text))
    if html:
        soup = BeautifulSoup(html, "lxml")
        for tag in soup.find_all(href=True):
            href = tag["href"]
            if href.startswith("http"):
                urls.add(href)
        urls.update(_URL_RE.findall(html))
    return sorted(
        {u.rstrip(".,;") for u in urls},
        key=lambda u: urlparse(u).netloc,
    )


def _parse_auth_results(raw: str | None) -> tuple[str | None, str | None, str | None]:
    if not raw:
        return None, None, None
    raw_lower = raw.lower()

    def _find(label: str) -> str | None:
        m = re.search(rf"{label}=(\w+)", raw_lower)
        return m.group(1) if m else None

    return _find("spf"), _find("dkim"), _find("dmarc")


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_raw(raw: bytes) -> ParsedEmail:
    msg: EmailMessage = email.message_from_bytes(raw, policy=policy.default)

    headers = {k.lower(): v for k, v in msg.items()}
    auth_raw = headers.get("authentication-results")
    spf, dkim, dmarc = _parse_auth_results(auth_raw)

    body_text = ""
    body_html = None
    attachments: list[AttachmentMeta] = []

    for part in msg.walk():
        ct = part.get_content_type()
        disp = str(part.get_content_disposition() or "")
        if ct == "text/plain" and "attachment" not in disp:
            body_text += part.get_content() or ""
        elif ct == "text/html" and "attachment" not in disp:
            body_html = part.get_content()
        elif "attachment" in disp or part.get_filename():
            data = part.get_payload(decode=True) or b""
            attachments.append(AttachmentMeta(
                filename=part.get_filename() or "unnamed",
                content_type=ct,
                size_bytes=len(data),
                sha256=_sha256(data),
                data=data,
            ))

    urls = _extract_urls(body_text, body_html)

    return ParsedEmail(
        message_id=headers.get("message-id", ""),
        subject=str(msg.get("Subject", "")),
        from_addr=str(msg.get("From", "")),
        reply_to=str(msg.get("Reply-To")) if msg.get("Reply-To") else None,
        to_addrs=[str(a) for a in msg.get_all("To", [])],
        date_str=str(msg.get("Date")) if msg.get("Date") else None,
        spf=spf,
        dkim=dkim,
        dmarc=dmarc,
        auth_results_raw=auth_raw,
        body_text=body_text,
        body_html=body_html,
        urls=urls,
        attachments=attachments,
        heuristic_flags=[],
        raw_headers=headers,
    )


def _extract_domain(addr: str) -> str:
    """Pull the domain out of a bare email or a 'Display Name <email>' string."""
    m = re.search(r'<([^>]+)>', addr)
    email_addr = m.group(1) if m else addr.strip()
    domain = email_addr.split("@")[-1] if "@" in email_addr else email_addr
    return tldextract.extract(domain).top_domain_under_public_suffix or ""


def header_heuristics(parsed: ParsedEmail) -> ParsedEmail:
    flags: list[str] = []

    # 1 — Reply-To differs from From domain
    if parsed.reply_to:
        from_domain = _extract_domain(parsed.from_addr)
        rt_domain   = _extract_domain(parsed.reply_to)
        if from_domain and rt_domain and from_domain != rt_domain:
            flags.append("REPLY_TO_DOMAIN_MISMATCH")

    # 2 — Auth failures
    if parsed.spf in ("fail", "softfail"):
        flags.append(f"SPF_{parsed.spf.upper()}")
    if parsed.dkim == "fail":
        flags.append("DKIM_FAIL")
    if parsed.dmarc == "fail":
        flags.append("DMARC_FAIL")

    # 3 — Display-name spoofing: "PayPal <random@otherdomain.com>"
    m = re.match(r'^"?([^"<]+)"?\s*<([^>]+)>', parsed.from_addr)
    if m:
        display_name = m.group(1).strip()
        email_addr   = m.group(2).strip()
        dn_domain    = tldextract.extract(display_name).top_domain_under_public_suffix
        addr_domain  = tldextract.extract(email_addr).top_domain_under_public_suffix
        if dn_domain and addr_domain and dn_domain != addr_domain:
            flags.append("DISPLAY_NAME_SPOOF")

    # 4 — URL domain mismatches (anchor text vs href)
    if parsed.body_html:
        soup = BeautifulSoup(parsed.body_html, "lxml")
        for a in soup.find_all("a", href=True):
            href = a["href"]
            text = a.get_text().strip()
            href_domain = tldextract.extract(href).top_domain_under_public_suffix
            # anchor text may be a full URL like https://legit.com/... or just a domain
            url_match = _URL_RE.search(text)
            text_for_extract = url_match.group(0) if url_match else text
            text_domain = tldextract.extract(text_for_extract).top_domain_under_public_suffix
            if href_domain and text_domain and href_domain != text_domain:
                flags.append("ANCHOR_TEXT_DOMAIN_MISMATCH")
                break

    # 5 — Urgency / credential-harvesting keywords
    urgency_re = re.compile(
        r'\b(verify your account|suspended|unusual sign.?in|'
        r'confirm.{0,20}password|click here immediately|'
        r'action required|update your (billing|payment))\b',
        re.IGNORECASE,
    )
    if urgency_re.search(parsed.body_text) or (
        parsed.body_html and urgency_re.search(parsed.body_html)
    ):
        flags.append("URGENCY_KEYWORDS")

    # 6 — Suspicious TLDs in URLs
    suspicious_tlds = {".xyz", ".top", ".click", ".loan", ".gq", ".cf", ".tk"}
    for url in parsed.urls:
        ext = tldextract.extract(url)
        if f".{ext.suffix}" in suspicious_tlds:
            flags.append("SUSPICIOUS_TLD")
            break

    parsed.heuristic_flags = flags
    return parsed
