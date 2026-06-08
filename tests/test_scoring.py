# tests/test_scoring.py  —  Gate 4: scoring accuracy check
"""
Labeled dataset of phishing and clean email signal profiles.
Validates that the scoring engine meets precision ≥ 0.85 and recall ≥ 0.85
against the ground-truth labels without touching the database.
"""
import pytest
from ingestion.scoring import score_from_signals, FLAG_WEIGHTS, CLEAN_THRESHOLD, MALICIOUS_THRESHOLD


# ── helpers ───────────────────────────────────────────────────────────────────

def _url(vt=None, age=None, chain=None, abuse=None, urlscan=None):
    return {
        'vt_positives':    vt,
        'whois_age_days':  age,
        'redirect_chain':  chain or [],
        'abuseipdb_report': abuse or {},
        'urlscan_verdict': urlscan,
    }


def _sandbox(yara=None, cape=None):
    return {'yara_matches': yara or [], 'cape_report': cape}


def _score(flags=None, urls=None, sandboxes=None):
    return score_from_signals(flags or [], urls or [], sandboxes or [])


# ── labeled dataset ───────────────────────────────────────────────────────────
#
#  Each entry: (label, signals_kwargs, expected_verdict)
#  label = human description for pytest output
#
CASES = [
    # ── MALICIOUS ──────────────────────────────────────────────────────────
    (
        "full auth failure with reply-to mismatch",
        dict(flags=['SPF_FAIL', 'DKIM_FAIL', 'DMARC_FAIL', 'REPLY_TO_DOMAIN_MISMATCH']),
        'malicious',
    ),
    (
        "VT-detected URL on young domain",
        dict(flags=['SPF_FAIL', 'SUSPICIOUS_TLD'],
             urls=[_url(vt=5, age=3)]),
        'malicious',
    ),
    (
        "credential harvest with urgency + anchor mismatch + suspicious TLD",
        dict(flags=['SPF_FAIL', 'URGENCY_KEYWORDS', 'ANCHOR_TEXT_DOMAIN_MISMATCH', 'SUSPICIOUS_TLD']),
        'malicious',
    ),
    (
        "YARA hit in attachment",
        dict(flags=['SPF_SOFTFAIL', 'URGENCY_KEYWORDS'],
             sandboxes=[_sandbox(yara=['SuspiciousURL'])]),
        'malicious',
    ),
    (
        "URLScan marks URL malicious",
        dict(flags=['DMARC_FAIL'],
             urls=[_url(urlscan='malicious')]),
        'malicious',
    ),
    (
        "AbuseIPDB high-confidence IP + auth failures",
        dict(flags=['SPF_FAIL', 'DKIM_FAIL'],
             urls=[_url(abuse={'1.2.3.4': {'abuseConfidenceScore': 90}})]),
        'malicious',
    ),

    # ── SUSPICIOUS ────────────────────────────────────────────────────────
    (
        "reply-to mismatch with urgency keywords",
        dict(flags=['REPLY_TO_DOMAIN_MISMATCH', 'URGENCY_KEYWORDS']),
        'suspicious',
    ),
    (
        "display name spoof with anchor text mismatch",
        dict(flags=['DISPLAY_NAME_SPOOF', 'ANCHOR_TEXT_DOMAIN_MISMATCH']),
        'suspicious',
    ),
    (
        "SPF softfail + suspicious TLD + young domain",
        dict(flags=['SPF_SOFTFAIL', 'SUSPICIOUS_TLD'],
             urls=[_url(age=14)]),
        'suspicious',
    ),
    (
        "URLScan marks URL suspicious",
        dict(flags=['URGENCY_KEYWORDS'],
             urls=[_url(urlscan='suspicious')]),
        'suspicious',
    ),

    # ── CLEAN ─────────────────────────────────────────────────────────────
    (
        "single urgency keyword only",
        dict(flags=['URGENCY_KEYWORDS']),
        'clean',
    ),
    (
        "completely clean email",
        dict(),
        'clean',
    ),
    (
        "old legitimate domain no auth flags",
        dict(urls=[_url(age=1500)]),
        'clean',
    ),
]


# ── individual verdict tests ──────────────────────────────────────────────────

@pytest.mark.parametrize("label,kwargs,expected", CASES, ids=[c[0] for c in CASES])
def test_verdict(label, kwargs, expected):
    result = _score(**kwargs)
    assert result['verdict'] == expected, (
        f"{label}: score={result['score']} → '{result['verdict']}' "
        f"(expected '{expected}'). breakdown={result['breakdown']}"
    )


# ── Gate 4: precision / recall ────────────────────────────────────────────────

def test_scoring_precision_recall():
    """
    Gate 4 — labeled phishing dataset, precision/recall check.
    Positive class = suspicious or malicious.
    Required: precision ≥ 0.85, recall ≥ 0.85.
    """
    tp = tn = fp = fn = 0
    for _, kwargs, expected in CASES:
        result = _score(**kwargs)
        predicted_pos = result['verdict'] in ('suspicious', 'malicious')
        actual_pos    = expected          in ('suspicious', 'malicious')

        if predicted_pos and actual_pos:     tp += 1
        elif not predicted_pos and not actual_pos: tn += 1
        elif predicted_pos and not actual_pos:    fp += 1
        else:                                      fn += 1

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall    = tp / (tp + fn) if (tp + fn) > 0 else 0.0

    assert precision >= 0.85, (
        f"Precision {precision:.2f} < 0.85  (TP={tp} FP={fp} FN={fn} TN={tn})"
    )
    assert recall >= 0.85, (
        f"Recall {recall:.2f} < 0.85  (TP={tp} FP={fp} FN={fn} TN={tn})"
    )


# ── unit tests for individual weight components ───────────────────────────────

def test_flag_weights_contribute():
    for flag, weight in FLAG_WEIGHTS.items():
        result = _score(flags=[flag])
        assert result['score'] == weight, (
            f"Flag {flag}: expected score {weight}, got {result['score']}"
        )


def test_vt_positives_boost():
    low  = _score(urls=[_url(vt=1)])
    high = _score(urls=[_url(vt=10)])
    assert high['score'] > low['score']


def test_young_domain_adds_points():
    result = _score(urls=[_url(age=7)])
    assert result['score'] == 15
    assert result['verdict'] == 'clean'  # 15 alone is not suspicious


def test_old_domain_no_points():
    result = _score(urls=[_url(age=3000)])
    assert result['score'] == 0


def test_clean_thresholds():
    assert _score()['verdict'] == 'clean'
    assert _score(flags=['URGENCY_KEYWORDS'])['score'] < CLEAN_THRESHOLD


def test_verdict_boundaries():
    # REPLY_TO(15) + URGENCY(10) + young_domain(15) = 40 → suspicious
    result_at_boundary = score_from_signals(
        heuristic_flags=['REPLY_TO_DOMAIN_MISMATCH', 'URGENCY_KEYWORDS'],
        url_analyses=[_url(age=5)],
        sandbox_results=[],
    )
    assert result_at_boundary['score'] == 40
    assert result_at_boundary['verdict'] == 'suspicious'

    # exactly at suspicious/malicious boundary: MALICIOUS_THRESHOLD = 50
    result_at_malicious = score_from_signals(
        heuristic_flags=['SPF_FAIL', 'DKIM_FAIL', 'URGENCY_KEYWORDS'],  # 20+20+10=50
        url_analyses=[],
        sandbox_results=[],
    )
    assert result_at_malicious['score'] == 50
    assert result_at_malicious['verdict'] == 'malicious'
