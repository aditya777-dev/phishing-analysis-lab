# ingestion/url_tasks.py
from __future__ import annotations
import hashlib, json, os
import tldextract, requests
from ingestion.tasks import app
from analysis.url_analyzer import trace_redirects, resolve_dns, get_whois, screenshot_url
from api.models import URLAnalysis, ExtractedURL
from sqlalchemy.orm import Session
from ingestion.queue import engine
import vt
import redis as redis_lib

VT_API_KEY    = os.environ.get('VT_API_KEY', '')
ABUSEIPDB_KEY = os.environ.get('ABUSEIPDB_API_KEY', '')
URLSCAN_KEY   = os.environ.get('URLSCAN_API_KEY', '')
REDIS_URL     = os.environ.get('REDIS_URL', 'redis://localhost:6379/0')
VT_CACHE_TTL  = 86_400   # 24 h

_redis = redis_lib.from_url(REDIS_URL, decode_responses=True)


# ── VT lookup with Redis cache ───────────────────────────────────────────────

def _vt_lookup(url: str) -> tuple[int | None, int | None, dict | None]:
    cache_key = f'vt:url:{hashlib.sha256(url.encode()).hexdigest()}'
    cached = _redis.get(cache_key)
    if cached:
        data = json.loads(cached)
        return data['positives'], data['total'], data['report']

    if not VT_API_KEY:
        return None, None, None

    try:
        client = vt.Client(VT_API_KEY)
        result = client.get_object(f'/urls/{vt.url_id(url)}')
        stats = result.last_analysis_stats
        positives = stats.get('malicious', 0)
        total = sum(stats.values())
        client.close()
        _redis.setex(cache_key, VT_CACHE_TTL, json.dumps(
            {'positives': positives, 'total': total, 'report': stats}
        ))
        return positives, total, stats
    except Exception:
        return None, None, None


# ── AbuseIPDB ────────────────────────────────────────────────────────────────

def _abuseipdb_check(ips: list[str]) -> dict:
    if not ABUSEIPDB_KEY or not ips:
        return {}
    results = {}
    for ip in ips[:3]:   # cap at 3 IPs per URL
        cache_key = f'abuseipdb:{ip}'
        cached = _redis.get(cache_key)
        if cached:
            results[ip] = json.loads(cached)
            continue
        try:
            resp = requests.get(
                'https://api.abuseipdb.com/api/v2/check',
                params={'ipAddress': ip, 'maxAgeInDays': 90},
                headers={'Key': ABUSEIPDB_KEY, 'Accept': 'application/json'},
                timeout=10,
            )
            if resp.ok:
                data = resp.json().get('data', {})
                results[ip] = data
                _redis.setex(cache_key, VT_CACHE_TTL, json.dumps(data))
        except Exception:
            pass
    return results


# ── URLScan.io ───────────────────────────────────────────────────────────────

def _urlscan_lookup(url: str) -> str | None:
    """Search URLScan for existing results. Returns 'malicious'/'suspicious'/'clean'/None."""
    cache_key = f'urlscan:{hashlib.sha256(url.encode()).hexdigest()}'
    cached = _redis.get(cache_key)
    if cached:
        return cached if cached != 'none' else None

    headers = {'API-Key': URLSCAN_KEY} if URLSCAN_KEY else {}
    try:
        resp = requests.get(
            'https://urlscan.io/api/v1/search/',
            params={'q': f'page.url:"{url}"', 'size': 1},
            headers=headers,
            timeout=10,
        )
        if resp.ok:
            hits = resp.json().get('results', [])
            if hits:
                overall = hits[0].get('verdicts', {}).get('overall', {})
                if overall.get('malicious'):
                    verdict = 'malicious'
                elif overall.get('score', 0) > 50:
                    verdict = 'suspicious'
                else:
                    verdict = 'clean'
                _redis.setex(cache_key, VT_CACHE_TTL, verdict)
                return verdict
    except Exception:
        pass
    _redis.setex(cache_key, 3600, 'none')   # negative cache 1 h
    return None


# ── Main task ────────────────────────────────────────────────────────────────

@app.task(bind=True, max_retries=2)
def analyse_url(self, url_id: int, url: str):
    chain, final_url, is_live = trace_redirects(url)
    domain = tldextract.extract(final_url).registered_domain or ''
    ips = resolve_dns(domain)
    whois_data = get_whois(domain)
    shot_path = screenshot_url(final_url, f'url_{url_id}.png') if is_live else None

    vt_positives, vt_total, vt_report = _vt_lookup(url)
    abuseipdb_report = _abuseipdb_check(ips) if ips else {}
    urlscan_verdict  = _urlscan_lookup(final_url)

    flagged = (
        (vt_positives is not None and vt_positives > 0)
        or (whois_data['age_days'] is not None and whois_data['age_days'] < 30)
        or (urlscan_verdict == 'malicious')
        or any(r.get('abuseConfidenceScore', 0) >= 50
               for r in (abuseipdb_report or {}).values())
    )

    with Session(engine) as session:
        record = URLAnalysis(
            url_id=url_id,
            final_url=final_url,
            redirect_chain=chain,
            ip_addresses=ips,
            whois_registrar=whois_data['registrar'],
            whois_created=whois_data['created'],
            whois_age_days=whois_data['age_days'],
            vt_positives=vt_positives,
            vt_total=vt_total,
            vt_report=vt_report,
            abuseipdb_report=abuseipdb_report or None,
            urlscan_verdict=urlscan_verdict,
            screenshot_path=shot_path,
            is_live=is_live,
            flagged=flagged,
        )
        session.add(record)
        url_row = session.get(ExtractedURL, url_id)
        if url_row:
            url_row.flagged = flagged
        session.commit()
