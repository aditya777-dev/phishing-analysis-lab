
# api/main.py  (add/extend)
import base64
from fastapi import FastAPI, UploadFile, File
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from sqlalchemy.orm import Session
from ingestion.parser import parse_raw, header_heuristics
from ingestion.queue import save_parsed_email, engine
from ingestion.tasks import analyse_attachment
from ingestion.url_tasks import analyse_url
from ingestion.report_tasks import generate_report
from api.models import Report as ReportModel, ExtractedURL, Submission

app = FastAPI()

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000"],
    allow_methods=["*"],
    allow_headers=["*"],
)

app.mount("/reports",     StaticFiles(directory="reports"),     name="reports")
app.mount("/screenshots", StaticFiles(directory="screenshots"), name="screenshots")

@app.post('/upload')
async def upload_email(file: UploadFile = File(...)):
    raw    = await file.read()
    parsed = header_heuristics(parse_raw(raw))
    sub_id = save_parsed_email(file.filename, parsed)

    att_task_ids = [analyse_attachment.delay(sub_id, a.sha256, a.filename,
                    base64.b64encode(a.data).decode()).id for a in parsed.attachments]

    # NEW — dispatch URL analysis tasks
    url_task_ids = []
    with Session(engine) as session:
        url_rows = session.query(ExtractedURL).filter_by(submission_id=sub_id).all()
        for row in url_rows:
            task = analyse_url.delay(row.id, row.url)
            url_task_ids.append(task.id)

    return {
        'submission_id': sub_id,
        'heuristic_flags': parsed.heuristic_flags,
        'attachments_queued': len(att_task_ids),
        'urls_queued': len(url_task_ids),
        'celery_task_ids': att_task_ids + url_task_ids,
    }


@app.get('/submissions')
def list_submissions():
    with Session(engine) as session:
        subs = session.query(Submission).order_by(Submission.id).all()
        return [
            {
                'submission_id': s.id,
                'filename':      s.filename,
                'flags':         s.heuristic_flags,
                'score':         s.score,
                'verdict':       s.verdict,
                'urls': [
                    {'url': u.url, 'flagged': u.flagged}
                    for u in s.urls
                ],
            }
            for s in subs
        ]


@app.get('/submission/{submission_id}')
def get_submission(submission_id: int):
    with Session(engine) as session:
        sub = session.get(Submission, submission_id)
        urls = session.query(ExtractedURL).filter_by(submission_id=submission_id).all()
        results = []
        for u in urls:
            analysis = u.analysis[0] if u.analysis else None
            results.append({
                'url':             u.url,
                'flagged':         u.flagged,
                'final_url':       analysis.final_url      if analysis else None,
                'ip_addresses':    analysis.ip_addresses   if analysis else [],
                'vt_positives':    analysis.vt_positives   if analysis else None,
                'whois_age_days':  analysis.whois_age_days if analysis else None,
                'redirect_chain':  analysis.redirect_chain if analysis else [],
                'screenshot':      analysis.screenshot_path if analysis else None,
                'abuseipdb':       analysis.abuseipdb_report if analysis else None,
                'urlscan_verdict': analysis.urlscan_verdict  if analysis else None,
            })
        return {
            'submission_id': submission_id,
            'flags':         sub.heuristic_flags,
            'score':         sub.score,
            'verdict':       sub.verdict,
            'urls':          results,
        }

@app.post('/report/{submission_id}')
def trigger_report(submission_id: int):
    task = generate_report.delay(submission_id)
    return {'submission_id': submission_id, 'celery_task_id': task.id}

@app.get('/report/{submission_id}')
def get_report(submission_id: int):
    with Session(engine) as session:
        rec = session.query(ReportModel).filter_by(submission_id=submission_id).first()
        if not rec:
            return {'status': 'pending', 'submission_id': submission_id}
        return {
            'submission_id': submission_id,
            'ioc_count':     rec.ioc_count,
            'stix_path':     rec.stix_path,
            'html_path':     rec.html_path,
            'pdf_path':      rec.pdf_path,
            'created_at':    str(rec.created_at),
        }
