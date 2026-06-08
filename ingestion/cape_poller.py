# ingestion/cape_poller.py
import requests, os
from ingestion.tasks import app
from sqlalchemy.orm import Session
from ingestion.queue import engine
from api.models import SandboxResult

CAPE_URL = 'http://localhost:8000'

@app.task
def poll_cape_reports():
    with Session(engine) as session:
        pending = session.query(SandboxResult).filter(
            SandboxResult.cape_task_id.isnot(None),
            SandboxResult.cape_report.is_(None),
        ).all()
        for row in pending:
            try:
                resp = requests.get(
                    f'{CAPE_URL}/apiv2/tasks/get/report/{row.cape_task_id}/',
                    timeout=10,
                )
                if resp.ok:
                    row.cape_report = resp.json()
            except Exception:
                pass
        session.commit()
