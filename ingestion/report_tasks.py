# ingestion/report_tasks.py

from ingestion.tasks import app
from ingestion.scoring import compute_score
from analysis.ioc_collector import collect_iocs
from analysis.stix_exporter import build_stix_bundle
from analysis.report_builder import build_html_report, build_pdf_report
from api.models import Report
from sqlalchemy.orm import Session
from ingestion.queue import engine


@app.task(bind=True, max_retries=2)
def generate_report(self, submission_id: int):
    iocs = collect_iocs(submission_id)
    scoring = compute_score(submission_id)
    iocs['score']   = scoring['score']
    iocs['verdict'] = scoring['verdict']
    iocs['breakdown'] = scoring['breakdown']

    _, stix_path = build_stix_bundle(iocs)
    html_path = build_html_report(iocs)
    pdf_path  = build_pdf_report(iocs)
    ioc_count = (
        len(iocs['domains']) + len(iocs['ip_addresses']) +
        len(iocs['urls'])    + len(iocs['file_hashes'])
    )
    with Session(engine) as session:
        record = Report(
            submission_id=submission_id,
            stix_path=stix_path,
            html_path=html_path,
            pdf_path=pdf_path,
            ioc_count=ioc_count,
        )
        session.add(record)
        session.commit()
    return {
        'submission_id': submission_id,
        'ioc_count':     ioc_count,
        'score':         scoring['score'],
        'verdict':       scoring['verdict'],
        'stix':          stix_path,
        'html':          html_path,
        'pdf':           pdf_path,
    }
