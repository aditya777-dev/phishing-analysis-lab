# analysis/ioc_collector.py

from sqlalchemy.orm import Session
from ingestion.queue import engine
from api.models import Submission, ExtractedURL, URLAnalysis, Attachment, SandboxResult


def collect_iocs(submission_id: int) -> dict:
    """
    Aggregate all IOCs for a submission into a single dictionary.
    Returns domains, IPs, URLs, file hashes, YARA hits, and heuristic flags.
    """
    with Session(engine) as session:
        sub = session.get(Submission, submission_id)
        if not sub:
            raise ValueError(f'Submission {submission_id} not found')

        domains, ips, urls, file_hashes, yara_hits = set(), set(), set(), set(), set()

        # URL-derived IOCs
        url_rows = session.query(ExtractedURL).filter_by(submission_id=submission_id).all()
        for row in url_rows:
            urls.add(row.url)
            if row.domain:
                domains.add(row.domain)
            analyses = session.query(URLAnalysis).filter_by(url_id=row.id).all()
            for a in analyses:
                if a.final_url and a.final_url != row.url:
                    urls.add(a.final_url)
                for ip in (a.ip_addresses or []):
                    ips.add(ip)

        # Attachment-derived IOCs
        att_rows = session.query(Attachment).filter_by(submission_id=submission_id).all()
        for att in att_rows:
            if att.sha256:
                file_hashes.add(att.sha256)

        # Sandbox YARA hits
        sandbox_rows = session.query(SandboxResult).filter_by(submission_id=submission_id).all()
        for sr in sandbox_rows:
            for hit in (sr.yara_matches or []):
                yara_hits.add(hit)
            if sr.sha256:
                file_hashes.add(sr.sha256)

        return {
            'submission_id':    submission_id,
            'from_addr':        sub.from_addr,
            'subject':          sub.subject,
            'message_id':       sub.message_id,
            'heuristic_flags':  sub.heuristic_flags or [],
            'domains':          sorted(domains),
            'ip_addresses':     sorted(ips),
            'urls':             sorted(urls),
            'file_hashes':      sorted(file_hashes),
            'yara_hits':        sorted(yara_hits),
        }
