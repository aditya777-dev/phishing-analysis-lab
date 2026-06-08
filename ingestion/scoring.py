# ingestion/scoring.py
from __future__ import annotations
from sqlalchemy.orm import Session
from ingestion.queue import engine
from api.models import Submission, ExtractedURL, SandboxResult

FLAG_WEIGHTS: dict[str, int] = {
    'SPF_FAIL':                    20,
    'SPF_SOFTFAIL':                10,
    'DKIM_FAIL':                   20,
    'DMARC_FAIL':                  15,
    'REPLY_TO_DOMAIN_MISMATCH':    15,
    'DISPLAY_NAME_SPOOF':          15,
    'URGENCY_KEYWORDS':            10,
    'ANCHOR_TEXT_DOMAIN_MISMATCH': 12,
    'SUSPICIOUS_TLD':              10,
}

CLEAN_THRESHOLD      = 25   # score ≥ 25 → suspicious
MALICIOUS_THRESHOLD  = 50   # score ≥ 50 → malicious


def _verdict(score: int) -> str:
    if score >= MALICIOUS_THRESHOLD:
        return 'malicious'
    if score >= CLEAN_THRESHOLD:
        return 'suspicious'
    return 'clean'


def score_from_signals(
    heuristic_flags: list[str],
    url_analyses: list[dict],
    sandbox_results: list[dict],
) -> dict:
    """
    Pure function — no DB access.

    url_analyses items expect keys:
        vt_positives, whois_age_days, redirect_chain,
        abuseipdb_report (dict ip→{abuseConfidenceScore}),
        urlscan_verdict (str|None)

    sandbox_results items expect keys:
        yara_matches (list[str]), cape_report (dict|None)
    """
    breakdown: dict[str, int] = {}
    total = 0

    def _add(key: str, pts: int) -> None:
        nonlocal total
        breakdown[key] = breakdown.get(key, 0) + pts
        total += pts

    # ── header heuristics ─────────────────────────────────────────────────
    for flag in heuristic_flags:
        _add(flag, FLAG_WEIGHTS.get(flag, 5))

    # ── URL intelligence ──────────────────────────────────────────────────
    for a in url_analyses:
        vt_pos = a.get('vt_positives') or 0
        if vt_pos > 0:
            _add('vt_positives', min(25 + (vt_pos // 3) * 5, 50))

        age = a.get('whois_age_days')
        if age is not None and age < 30:
            _add('young_domain', 15)

        chain = a.get('redirect_chain') or []
        if len(chain) > 2:
            _add('long_redirect_chain', 5)

        for ip_data in (a.get('abuseipdb_report') or {}).values():
            abuse = ip_data.get('abuseConfidenceScore', 0)
            if abuse >= 25:
                _add('abuseipdb_flagged_ip', min(abuse // 4, 25))

        urlscan = a.get('urlscan_verdict') or ''
        if urlscan == 'malicious':
            _add('urlscan_malicious', 35)
        elif urlscan == 'suspicious':
            _add('urlscan_suspicious', 15)

    # ── sandbox signals ───────────────────────────────────────────────────
    for sr in sandbox_results:
        for hit in (sr.get('yara_matches') or []):
            _add(f'yara:{hit}', 30)
        cape = sr.get('cape_report') or {}
        sigs = cape.get('signatures', [])
        if sigs:
            _add('cape_signatures', min(len(sigs) * 10, 40))

    return {'score': total, 'verdict': _verdict(total), 'breakdown': breakdown}


def compute_score(submission_id: int) -> dict:
    """DB-backed wrapper: reads signals, scores, persists verdict."""
    with Session(engine) as session:
        sub = session.get(Submission, submission_id)
        if not sub:
            raise ValueError(f'Submission {submission_id} not found')

        url_rows = session.query(ExtractedURL).filter_by(submission_id=submission_id).all()
        url_signals = []
        for row in url_rows:
            for a in (row.analysis or []):
                url_signals.append({
                    'vt_positives':    a.vt_positives,
                    'whois_age_days':  a.whois_age_days,
                    'redirect_chain':  a.redirect_chain,
                    'abuseipdb_report': a.abuseipdb_report,
                    'urlscan_verdict':  a.urlscan_verdict,
                })

        sandbox_rows = session.query(SandboxResult).filter_by(submission_id=submission_id).all()
        sandbox_signals = [
            {'yara_matches': sr.yara_matches, 'cape_report': sr.cape_report}
            for sr in sandbox_rows
        ]

        result = score_from_signals(
            heuristic_flags=sub.heuristic_flags or [],
            url_analyses=url_signals,
            sandbox_results=sandbox_signals,
        )

        sub.score = result['score']
        sub.verdict = result['verdict']
        session.commit()

        return {'submission_id': submission_id, **result}
