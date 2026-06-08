# tests/test_sandbox.py
import subprocess, json, tempfile, os
from pathlib import Path

EICAR = (
    b'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR'
    b'-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
)

def test_static_triage_runs():
    with tempfile.NamedTemporaryFile(delete=False, suffix='.txt') as f:
        f.write(b'Hello world')
        tmppath = f.name
    try:
        result = subprocess.run(
            ['docker', 'run', '--rm',
             '--network', 'sandbox-network',
             '--cap-drop', 'ALL',
             '--security-opt', 'no-new-privileges',
             '--read-only', '--tmpfs', '/tmp:size=100m',
             '-v', f'{tmppath}:/sandbox/sample:ro',
             'sandbox-worker',
             'python', 'detonator.py', '/sandbox/sample'],
            capture_output=True, text=True, timeout=60,
        )
        data = json.loads(result.stdout)
        assert 'sha256' in data
        assert 'mime' in data
    finally:
        os.unlink(tmppath)

def test_yara_suspicious_url_match():
    with tempfile.NamedTemporaryFile(delete=False, suffix='.html') as f:
        f.write(b'<a href="http://malware.xyz/payload">click</a>')
        tmppath = f.name
    try:
        result = subprocess.run(
            ['docker', 'run', '--rm',
             '--network', 'sandbox-network',
             '--cap-drop', 'ALL',
             '--security-opt', 'no-new-privileges',
             '--read-only', '--tmpfs', '/tmp:size=100m',
             '-v', f'{tmppath}:/sandbox/sample:ro',
             'sandbox-worker',
             'python', 'detonator.py', '/sandbox/sample'],
            capture_output=True, text=True, timeout=60,
        )
        data = json.loads(result.stdout)
        assert 'SuspiciousURL' in data['yara_matches']
    finally:
        os.unlink(tmppath)

def test_cape_api_reachable():
    import requests
    resp = requests.get('http://localhost:8000', timeout=5)
    assert resp.status_code == 200
