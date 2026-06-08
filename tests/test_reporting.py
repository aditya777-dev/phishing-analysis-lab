# tests/test_reporting.py

import json, pytest
from pathlib import Path
from analysis.ioc_collector import collect_iocs
from analysis.stix_exporter import build_stix_bundle
from analysis.report_builder import build_html_report, build_pdf_report

# Minimal stub IOC dict for unit testing (no DB required)
STUB_IOCS = {
    'submission_id':   99,
    'from_addr':       '"PayPal Security" <security@attacker.xyz>',
    'subject':         'Action Required: Verify Your Account',
    'message_id':      '<test-001@attacker.xyz>',
    'heuristic_flags': ['SPF_FAIL', 'DKIM_FAIL', 'URGENCY_KEYWORDS'],
    'domains':         ['attacker.xyz'],
    'ip_addresses':    ['1.2.3.4'],
    'urls':            ['http://attacker.xyz/login?redirect=paypal.com'],
    'file_hashes':     ['aabbcc' * 10 + 'aabb'],
    'yara_hits':       ['SuspiciousURL'],
}


def test_stix_bundle_is_valid_json():
    bundle, path = build_stix_bundle(STUB_IOCS)
    data = json.loads(Path(path).read_text())
    assert data['type'] == 'bundle'
    assert len(data['objects']) >= 5   # 4 indicators + 1 report


def test_stix_bundle_contains_domain_indicator():
    bundle, path = build_stix_bundle(STUB_IOCS)
    data = json.loads(Path(path).read_text())
    patterns = [o.get('pattern', '') for o in data['objects']]
    assert any('attacker.xyz' in p for p in patterns)


def test_html_report_generated():
    path = build_html_report(STUB_IOCS)
    html = Path(path).read_text()
    assert 'SPF_FAIL' in html
    assert 'attacker.xyz' in html
    assert '1.2.3.4' in html


def test_pdf_report_generated():
    path = build_pdf_report(STUB_IOCS)
    assert Path(path).exists()
    assert Path(path).stat().st_size > 1024   # non-empty PDF

