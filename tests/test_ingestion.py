import pytest
from ingestion.parser import parse_raw, header_heuristics

FIXTURE_EML = b"""\
From: "PayPal Security" <security@attacker.xyz>
To: victim@example.com
Subject: Action Required: Verify Your Account
Date: Mon, 02 Jun 2026 10:00:00 +0000
Message-ID: <test-001@attacker.xyz>
MIME-Version: 1.0
Authentication-Results: mx.example.com;
  spf=fail smtp.mailfrom=attacker.xyz;
  dkim=fail header.d=attacker.xyz;
  dmarc=fail
Reply-To: harvester@otherdomain.com
Content-Type: text/plain; charset=utf-8

Please verify your account immediately by clicking:
http://attacker.xyz/login?redirect=paypal.com
"""


def test_parse_headers():
    p = parse_raw(FIXTURE_EML)
    assert "PayPal Security" in p.from_addr
    assert p.spf == "fail"
    assert p.dkim == "fail"
    assert p.dmarc == "fail"
    assert p.reply_to is not None


def test_url_extraction():
    p = parse_raw(FIXTURE_EML)
    assert any("attacker.xyz" in u for u in p.urls)


def test_heuristic_flags():
    p = header_heuristics(parse_raw(FIXTURE_EML))
    assert "SPF_FAIL" in p.heuristic_flags
    assert "DKIM_FAIL" in p.heuristic_flags
    assert "DMARC_FAIL" in p.heuristic_flags
    assert "URGENCY_KEYWORDS" in p.heuristic_flags
    assert "REPLY_TO_DOMAIN_MISMATCH" in p.heuristic_flags


def test_no_false_positive_on_clean_email():
    clean = b"""\
From: alice@example.com
To: bob@example.com
Subject: Meeting tomorrow
Date: Mon, 02 Jun 2026 09:00:00 +0000
Message-ID: <clean-001@example.com>
Content-Type: text/plain; charset=utf-8

Hi Bob, see you at 10 am.
"""
    p = header_heuristics(parse_raw(clean))
    assert p.heuristic_flags == []
