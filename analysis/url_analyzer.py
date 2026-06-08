# analysis/url_analyzer.py
import socket, json, datetime, httpx, whois, dns.resolver
from playwright.sync_api import sync_playwright
from pathlib import Path

SCREENSHOT_DIR = Path('screenshots')
SCREENSHOT_DIR.mkdir(exist_ok=True)

def trace_redirects(url: str, timeout=10) -> tuple[list[str], str, bool]:
    """Follow redirect chain, return (chain, final_url, is_live)."""
    chain = []
    try:
        with httpx.Client(follow_redirects=True, timeout=timeout,
                          headers={'User-Agent': 'Mozilla/5.0'}) as client:
            resp = client.get(url)
            chain = [str(r.url) for r in resp.history] + [str(resp.url)]
            return chain, str(resp.url), True
    except Exception:
        return chain, url, False

def resolve_dns(domain: str) -> list[str]:
    """Return A record IPs for domain."""
    try:
        return [str(r) for r in dns.resolver.resolve(domain, 'A')]
    except Exception:
        return []

def get_whois(domain: str) -> dict:
    """Return registrar, creation date, and domain age in days."""
    try:
        w = whois.whois(domain)
        created = w.creation_date
        if isinstance(created, list):
            created = created[0]

        # Fallback: try raw text parsing if the library returned None
        if created is None and w.text:
            import re
            patterns = [
                r'Creation Date:\s*(\d{4}-\d{2}-\d{2})',
                r'Created On:\s*(\d{2}-\w{3}-\d{4})',
                r'created:\s*(\d{4}-\d{2}-\d{2})',
            ]
            for pat in patterns:
                m = re.search(pat, w.text, re.IGNORECASE)
                if m:
                    from dateutil import parser as dateparser
                    created = dateparser.parse(m.group(1))
                    break

        if created is not None:
            # Use timezone-aware UTC datetime
            now = datetime.datetime.now(datetime.timezone.utc)
            if created.tzinfo is None:
                created = created.replace(tzinfo=datetime.timezone.utc)
            age_days = (now - created).days
        else:
            age_days = None

        return {
            'registrar': w.registrar,
            'created': str(created) if created else None,
            'age_days': age_days,
        }
    except Exception:
        return {'registrar': None, 'created': None, 'age_days': None}

def screenshot_url(url: str, filename: str) -> str | None:
    """Capture a screenshot of the URL; return the saved path or None."""
    path = SCREENSHOT_DIR / filename
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch()
            page = browser.new_page()
            page.goto(url, timeout=15000)
            page.screenshot(path=str(path), full_page=False)
            browser.close()
        return str(path)
    except Exception:
        return None

