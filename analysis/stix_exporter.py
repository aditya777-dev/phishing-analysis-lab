# analysis/stix_exporter.py

import json
from datetime import datetime, timezone
from pathlib import Path
import stix2

STIX_DIR = Path('reports/stix')
STIX_DIR.mkdir(parents=True, exist_ok=True)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def build_stix_bundle(iocs: dict) -> tuple[stix2.Bundle, str]:
    """Build a STIX 2.1 bundle from an IOC dict. Returns (bundle, output_path)."""
    indicators = []

    for domain in iocs['domains']:
        ind = stix2.Indicator(
            name=f'Malicious domain: {domain}',
            description='Domain extracted from phishing email',
            pattern=f"[domain-name:value = '{domain}']",
            pattern_type='stix',
            valid_from=_now(),
            labels=['malicious-activity'],
        )
        indicators.append(ind)

    for ip in iocs['ip_addresses']:
        ind = stix2.Indicator(
            name=f'Malicious IP: {ip}',
            description='IP resolved from phishing URL',
            pattern=f"[ipv4-addr:value = '{ip}']",
            pattern_type='stix',
            valid_from=_now(),
            labels=['malicious-activity'],
        )
        indicators.append(ind)

    for url in iocs['urls']:
        safe_url = url.replace("'", "\\'")
        ind = stix2.Indicator(
            name=f'Phishing URL',
            description='URL extracted from phishing email body',
            pattern=f"[url:value = '{safe_url}']",
            pattern_type='stix',
            valid_from=_now(),
            labels=['malicious-activity'],
        )
        indicators.append(ind)

# analysis/stix_exporter.py  — fix the file hash indicator pattern

    for sha256 in iocs['file_hashes']:
        ind = stix2.Indicator(
            name=f'Malicious file hash: {sha256[:16]}…',
            description='SHA-256 of suspicious attachment',
            pattern=f"[file:hashes.'SHA-256' = '{sha256}']",   # <-- quoted key
            pattern_type='stix',
            valid_from=_now(),
            labels=['malicious-activity'],
        )
        indicators.append(ind)

    report_obj = stix2.Report(
        name=f"Phishing Analysis — Submission {iocs['submission_id']}",
        description=(
            f"Subject: {iocs['subject']}\n"
            f"From: {iocs['from_addr']}\n"
            f"Heuristic flags: {', '.join(iocs['heuristic_flags']) or 'None'}\n"
            f"YARA hits: {', '.join(iocs['yara_hits']) or 'None'}"
        ),
        published=_now(),
        object_refs=[ind.id for ind in indicators] if indicators else ['indicator--00000000-0000-0000-0000-000000000000'],
    )

    bundle = stix2.Bundle(objects=indicators + [report_obj])
    out_path = STIX_DIR / f'submission_{iocs["submission_id"]}.json'
    out_path.write_text(bundle.serialize(pretty=True))
    return bundle, str(out_path)

