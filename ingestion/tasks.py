# ingestion/tasks.py
import json, subprocess, tempfile, os, requests
from celery import Celery
from dotenv import load_dotenv

load_dotenv()
app = Celery('pa', broker=os.environ['REDIS_URL'])

CAPE_URL = 'http://localhost:8000'   # CAPE web interface

@app.task(bind=True, max_retries=3)
def analyse_attachment(self, submission_id: int, sha256: str,
                        filename: str, file_data_b64: str):
    """
    1. Docker sandbox  — static triage via sandbox-worker container
    2. CAPE submission — full behavioural detonation
    Returns combined result dict.
    """
    import base64
    raw = base64.b64decode(file_data_b64)

    # ── 1. Docker static triage ──────────────────────────────
    with tempfile.NamedTemporaryFile(delete=False, suffix=filename) as f:
        f.write(raw)
        tmppath = f.name

    try:
        result = subprocess.run(
            ['docker', 'run', '--rm',
             '--network', 'sandbox-network',
             '--cap-drop', 'ALL',
             '--security-opt', 'no-new-privileges',
             '--read-only',
             '--tmpfs', '/tmp:size=100m',
             '-v', f'{tmppath}:/sandbox/sample:ro',
             'sandbox-worker',
             'python', 'detonator.py', '/sandbox/sample'],
            capture_output=True, text=True, timeout=60,
        )
        static_result = json.loads(result.stdout)
    except Exception as exc:
        raise self.retry(exc=exc, countdown=10)
    finally:
        os.unlink(tmppath)

    # ── 2. CAPE submission ────────────────────────────────────
    cape_task_id = None
    try:
        resp = requests.post(
            f'{CAPE_URL}/apiv2/tasks/create/file/',
            files={'file': (filename, raw)},
            data={'machine': 'win10', 'timeout': 120},
            timeout=30,
        )
        if resp.ok:
            data = resp.json()
            if not data.get('error'):
                ids = data.get('data', {}).get('task_ids', [])
                cape_task_id = ids[0] if ids else None
    except Exception:
        pass   # CAPE failure is non-fatal; static result is still saved

    return {
        'submission_id': submission_id,
        'sha256': sha256,
        'static': static_result,
        'cape_task_id': cape_task_id,
    }
