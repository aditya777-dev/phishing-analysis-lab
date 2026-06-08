"""
update_doc.py — append Phase 6, Phase 7, Phase 8 and Client Usage to the
Phishing Analysis lab report, matching the existing visual style exactly.
"""
import copy
from docx import Document
from docx.oxml.ns import qn
from docx.oxml import OxmlElement
from docx.shared import Pt, RGBColor
import lxml.etree as ET

DOC_PATH = '/home/pa/Desktop/PA/Phishing_Analysis_Lab_Report.docx'
doc = Document(DOC_PATH)

# ── helpers ───────────────────────────────────────────────────────────────────

def phase_banner(doc, number, title):
    """Add a phase header banner matching the existing blue style."""
    p = doc.add_paragraph()
    pPr = OxmlElement('w:pPr')

    pBdr = OxmlElement('w:pBdr')
    bottom = OxmlElement('w:bottom')
    bottom.set(qn('w:val'), 'single')
    bottom.set(qn('w:sz'), '6')
    bottom.set(qn('w:space'), '1')
    bottom.set(qn('w:color'), '2E75B6')
    pBdr.append(bottom)
    pPr.append(pBdr)

    shd = OxmlElement('w:shd')
    shd.set(qn('w:val'), 'clear')
    shd.set(qn('w:color'), 'auto')
    shd.set(qn('w:fill'), 'D6E4F0')
    pPr.append(shd)

    spacing = OxmlElement('w:spacing')
    spacing.set(qn('w:before'), '360')
    spacing.set(qn('w:after'), '200')
    pPr.append(spacing)

    p._element.insert(0, pPr)

    run = p.add_run(f'  Phase {number} — {title}')
    run.bold = True
    run.font.color.rgb = RGBColor(0x2E, 0x75, 0xB6)
    run.font.size = Pt(13)
    return p


def h1(doc, text):
    return doc.add_paragraph(text, style='Heading 1')


def h2(doc, text):
    return doc.add_paragraph(text, style='Heading 2')


def h3(doc, text):
    return doc.add_paragraph(text, style='Heading 3')


def body(doc, text):
    return doc.add_paragraph(text, style='Normal')


def code(doc, *lines):
    """Add one or more lines as monospaced Normal paragraphs."""
    paras = []
    for line in lines:
        p = doc.add_paragraph(line, style='Normal')
        for run in p.runs:
            run.font.name = 'Courier New'
            run.font.size = Pt(9)
        paras.append(p)
    return paras


def note(doc, text):
    p = doc.add_paragraph(f'Note: {text}', style='Normal')
    p.runs[0].italic = True
    return p


# ─────────────────────────────────────────────────────────────────────────────
# Phase 6 — Threat Intel Enrichment & Weighted Scoring
# ─────────────────────────────────────────────────────────────────────────────
phase_banner(doc, 6, 'Threat Intel Enrichment & Weighted Scoring')

body(doc,
     'Phase 6 extends the URL analysis pipeline with two additional threat '
     'intelligence sources (AbuseIPDB and URLScan.io), adds a Redis cache '
     'layer to avoid redundant VirusTotal API calls, and introduces the '
     'weighted scoring engine that converts raw IOC signals into a numeric '
     'score and a clean / suspicious / malicious verdict. '
     'Gate 6 validates the scoring accuracy against a labelled phishing dataset.')

# ── 1. Redis VT Result Cache ──────────────────────────────────────────────────
h1(doc, '1.  Redis VT Result Cache')
body(doc,
     'Every VirusTotal URL lookup is now stored in Redis with a 24-hour TTL '
     'keyed by a SHA-256 hash of the URL. Subsequent submissions containing '
     'the same URL skip the API call entirely and read from the cache. '
     'AbuseIPDB results are cached per IP address on the same TTL.')

h2(doc, '1.1  How the cache key is formed')
code(doc,
     'import hashlib, json, redis as redis_lib',
     '',
     'REDIS_URL    = os.environ.get("REDIS_URL", "redis://localhost:6379/0")',
     'VT_CACHE_TTL = 86_400   # 24 hours',
     '',
     '_redis = redis_lib.from_url(REDIS_URL, decode_responses=True)',
     '',
     'def _vt_lookup(url: str):',
     '    cache_key = f"vt:url:{hashlib.sha256(url.encode()).hexdigest()}"',
     '    cached = _redis.get(cache_key)',
     '    if cached:',
     '        data = json.loads(cached)',
     '        return data["positives"], data["total"], data["report"]',
     '    # ... call VT API, then:',
     '    _redis.setex(cache_key, VT_CACHE_TTL,',
     '        json.dumps({"positives": positives, "total": total, "report": stats}))',
     '    return positives, total, stats')

note(doc,
     'The cache is stored in Redis database 0, the same instance used '
     'by the Celery broker. There is no collision risk because Celery keys '
     'use a different prefix scheme.')

# ── 2. AbuseIPDB ──────────────────────────────────────────────────────────────
h1(doc, '2.  AbuseIPDB IP Reputation Enrichment')
body(doc,
     'AbuseIPDB returns a confidence score (0–100) for each IP address '
     'indicating how many users have reported it for abuse. The analyse_url '
     'task checks up to three resolved IPs per URL. A confidence score ≥ 50 '
     'marks the URL as flagged.')

h2(doc, '2.1  Add API key to .env')
code(doc,
     '# .env — append (leave blank if you do not have a key yet;',
     '# the check is silently skipped when the value is empty)',
     'ABUSEIPDB_API_KEY=')

h2(doc, '2.2  Query function')
code(doc,
     'def _abuseipdb_check(ips: list[str]) -> dict:',
     '    if not ABUSEIPDB_KEY or not ips:',
     '        return {}',
     '    results = {}',
     '    for ip in ips[:3]:',
     '        cache_key = f"abuseipdb:{ip}"',
     '        cached = _redis.get(cache_key)',
     '        if cached:',
     '            results[ip] = json.loads(cached)',
     '            continue',
     '        try:',
     '            resp = requests.get(',
     '                "https://api.abuseipdb.com/api/v2/check",',
     '                params={"ipAddress": ip, "maxAgeInDays": 90},',
     '                headers={"Key": ABUSEIPDB_KEY, "Accept": "application/json"},',
     '                timeout=10,',
     '            )',
     '            if resp.ok:',
     '                data = resp.json().get("data", {})',
     '                results[ip] = data',
     '                _redis.setex(cache_key, VT_CACHE_TTL, json.dumps(data))',
     '        except Exception:',
     '            pass',
     '    return results')

note(doc,
     'AbuseIPDB free tier allows 1,000 checks per day. '
     'The per-IP Redis cache prevents re-querying the same IP '
     'across multiple submissions.')

# ── 3. URLScan.io ─────────────────────────────────────────────────────────────
h1(doc, '3.  URLScan.io Enrichment')
body(doc,
     'URLScan.io maintains a public database of previously scanned URLs '
     'with machine-generated verdicts. The pipeline searches for the '
     'final URL (after redirect) and records the overall verdict '
     '(malicious / suspicious / clean) without needing to submit a new '
     'scan or wait for results.')

h2(doc, '3.1  Add API key to .env')
code(doc,
     '# .env — append (anonymous requests are rate-limited to ~30/min;',
     '# a free API key raises the limit significantly)',
     'URLSCAN_API_KEY=')

h2(doc, '3.2  Search function')
code(doc,
     'def _urlscan_lookup(url: str) -> str | None:',
     '    cache_key = f"urlscan:{hashlib.sha256(url.encode()).hexdigest()}"',
     '    cached = _redis.get(cache_key)',
     '    if cached:',
     '        return cached if cached != "none" else None',
     '',
     '    headers = {"API-Key": URLSCAN_KEY} if URLSCAN_KEY else {}',
     '    try:',
     '        resp = requests.get(',
     '            "https://urlscan.io/api/v1/search/",',
     '            params={"q": f\'page.url:"{url}"\', "size": 1},',
     '            headers=headers, timeout=10,',
     '        )',
     '        if resp.ok:',
     '            hits = resp.json().get("results", [])',
     '            if hits:',
     '                overall = hits[0].get("verdicts", {}).get("overall", {})',
     '                if overall.get("malicious"):   verdict = "malicious"',
     '                elif overall.get("score", 0) > 50: verdict = "suspicious"',
     '                else:                           verdict = "clean"',
     '                _redis.setex(cache_key, VT_CACHE_TTL, verdict)',
     '                return verdict',
     '    except Exception:',
     '        pass',
     '    _redis.setex(cache_key, 3600, "none")   # negative cache 1 h',
     '    return None')

# ── 4. DB schema update ───────────────────────────────────────────────────────
h1(doc, '4.  Database Schema Update — Score, Verdict and Enrichment Columns')
body(doc,
     'Two new columns are added to the submissions table (score, verdict) '
     'and two new columns are added to the url_analysis table '
     '(abuseipdb_report, urlscan_verdict). '
     'Apply via a new Alembic migration.')

h2(doc, '4.1  Update api/models.py')
body(doc, 'Add to the Submission class:')
code(doc,
     'score   = Column(Integer, nullable=True)',
     'verdict = Column(String(16), nullable=True)')

body(doc, 'Add to the URLAnalysis class:')
code(doc,
     'abuseipdb_report = Column(JSON, nullable=True)',
     'urlscan_verdict  = Column(String(32), nullable=True)')

h2(doc, '4.2  Create and apply the migration')
code(doc,
     'cd ~/Desktop/PA',
     'source venv/bin/activate',
     'docker start pa-postgres pa-redis',
     '',
     "# Create migration file:",
     "# alembic/versions/b7e9f2a1c3d4_phase6_scoring.py",
     '# revision   = "b7e9f2a1c3d4"',
     '# down_revision = "3c46f6381059"',
     '',
     'def upgrade() -> None:',
     "    op.add_column('submissions',  sa.Column('score',            sa.Integer(),    nullable=True))",
     "    op.add_column('submissions',  sa.Column('verdict',          sa.String(16),   nullable=True))",
     "    op.add_column('url_analysis', sa.Column('abuseipdb_report', sa.JSON(),       nullable=True))",
     "    op.add_column('url_analysis', sa.Column('urlscan_verdict',  sa.String(32),   nullable=True))",
     '',
     'alembic upgrade head')

h2(doc, '4.3  Verify new columns')
code(doc,
     'python3 -c "',
     'import psycopg2, os',
     'from dotenv import load_dotenv; load_dotenv()',
     'conn = psycopg2.connect(os.environ[\'DATABASE_URL\'])',
     'cur = conn.cursor()',
     "cur.execute('SELECT column_name FROM information_schema.columns",
     "  WHERE table_name=\\'submissions\\' ORDER BY ordinal_position')",
     'print([r[0] for r in cur.fetchall()])',
     'conn.close()"',
     '',
     '# Expected includes: [..., "score", "verdict"]')

# ── 5. Weighted Scoring Engine ────────────────────────────────────────────────
h1(doc, '5.  Weighted Scoring Engine — ingestion/scoring.py')
body(doc,
     'Create ingestion/scoring.py. The module provides two functions: '
     'score_from_signals() which is a pure function (no database access) '
     'suitable for unit testing, and compute_score() which reads signals '
     'from the database, scores them, and writes score and verdict back '
     'to the submission row.')

h2(doc, '5.1  Flag weight table')
body(doc,
     'Each heuristic flag detected in Phase 2 contributes a fixed point '
     'value to the total score. URL intelligence signals (VT, WHOIS age, '
     'AbuseIPDB, URLScan) and sandbox signals (YARA, CAPE signatures) '
     'add additional points.')

code(doc,
     'FLAG_WEIGHTS = {',
     "    'SPF_FAIL':                    20,",
     "    'SPF_SOFTFAIL':                10,",
     "    'DKIM_FAIL':                   20,",
     "    'DMARC_FAIL':                  15,",
     "    'REPLY_TO_DOMAIN_MISMATCH':    15,",
     "    'DISPLAY_NAME_SPOOF':          15,",
     "    'URGENCY_KEYWORDS':            10,",
     "    'ANCHOR_TEXT_DOMAIN_MISMATCH': 12,",
     "    'SUSPICIOUS_TLD':              10,",
     '}',
     '',
     '# URL intelligence additions',
     '# vt_positives > 0          → +25 (up to +50 for high counts)',
     '# whois age < 30 days        → +15',
     '# redirect chain > 2 hops   → +5',
     '# abuseipdb confidence ≥ 25 → +min(score // 4, 25)',
     '# urlscan verdict malicious  → +35',
     '# urlscan verdict suspicious → +15',
     '',
     '# Sandbox additions',
     '# YARA match (per rule)      → +30',
     '# CAPE signatures            → +min(count × 10, 40)')

h2(doc, '5.2  Verdict thresholds')
code(doc,
     'CLEAN_THRESHOLD     = 25   # score < 25  → clean',
     'MALICIOUS_THRESHOLD = 50   # score ≥ 50  → malicious',
     '                           # 25 ≤ score < 50 → suspicious')

h2(doc, '5.3  score_from_signals() — pure function')
code(doc,
     '# ingestion/scoring.py',
     'def score_from_signals(',
     '    heuristic_flags: list[str],',
     '    url_analyses:    list[dict],   # vt_positives, whois_age_days,',
     '                                   # redirect_chain, abuseipdb_report,',
     '                                   # urlscan_verdict',
     '    sandbox_results: list[dict],   # yara_matches, cape_report',
     ') -> dict:',
     '    breakdown: dict[str, int] = {}',
     '    total = 0',
     '',
     '    def _add(key: str, pts: int) -> None:',
     '        nonlocal total',
     '        breakdown[key] = breakdown.get(key, 0) + pts',
     '        total += pts',
     '',
     '    # header heuristics',
     '    for flag in heuristic_flags:',
     '        _add(flag, FLAG_WEIGHTS.get(flag, 5))',
     '',
     '    # URL intelligence',
     '    for a in url_analyses:',
     '        vt_pos = a.get("vt_positives") or 0',
     '        if vt_pos > 0:',
     '            _add("vt_positives", min(25 + (vt_pos // 3) * 5, 50))',
     '        age = a.get("whois_age_days")',
     '        if age is not None and age < 30:',
     '            _add("young_domain", 15)',
     '        if len(a.get("redirect_chain") or []) > 2:',
     '            _add("long_redirect_chain", 5)',
     '        for ip_data in (a.get("abuseipdb_report") or {}).values():',
     '            abuse = ip_data.get("abuseConfidenceScore", 0)',
     '            if abuse >= 25:',
     '                _add("abuseipdb_flagged_ip", min(abuse // 4, 25))',
     '        urlscan = a.get("urlscan_verdict") or ""',
     '        if urlscan == "malicious":   _add("urlscan_malicious",  35)',
     '        elif urlscan == "suspicious": _add("urlscan_suspicious", 15)',
     '',
     '    # sandbox signals',
     '    for sr in sandbox_results:',
     '        for hit in (sr.get("yara_matches") or []):',
     '            _add(f"yara:{hit}", 30)',
     '        sigs = (sr.get("cape_report") or {}).get("signatures", [])',
     '        if sigs:',
     '            _add("cape_signatures", min(len(sigs) * 10, 40))',
     '',
     '    return {"score": total, "verdict": _verdict(total), "breakdown": breakdown}')

h2(doc, '5.4  compute_score() — DB-backed wrapper')
code(doc,
     'def compute_score(submission_id: int) -> dict:',
     '    with Session(engine) as session:',
     '        sub      = session.get(Submission, submission_id)',
     '        url_rows = session.query(ExtractedURL).filter_by(',
     '                       submission_id=submission_id).all()',
     '        url_signals = []',
     '        for row in url_rows:',
     '            for a in (row.analysis or []):',
     '                url_signals.append({',
     '                    "vt_positives":    a.vt_positives,',
     '                    "whois_age_days":  a.whois_age_days,',
     '                    "redirect_chain":  a.redirect_chain,',
     '                    "abuseipdb_report": a.abuseipdb_report,',
     '                    "urlscan_verdict":  a.urlscan_verdict,',
     '                })',
     '        sandbox_rows = session.query(SandboxResult).filter_by(',
     '                           submission_id=submission_id).all()',
     '        sandbox_signals = [{"yara_matches": sr.yara_matches,',
     '                             "cape_report": sr.cape_report}',
     '                            for sr in sandbox_rows]',
     '        result = score_from_signals(',
     '            heuristic_flags=sub.heuristic_flags or [],',
     '            url_analyses=url_signals,',
     '            sandbox_results=sandbox_signals,',
     '        )',
     '        sub.score   = result["score"]',
     '        sub.verdict = result["verdict"]',
     '        session.commit()',
     '        return {"submission_id": submission_id, **result}')

# ── 6. Wire scoring into report pipeline ─────────────────────────────────────
h1(doc, '6.  Wire Scoring into the Report Pipeline')
body(doc,
     'Update ingestion/report_tasks.py to call compute_score() immediately '
     'after collecting IOCs. The score, verdict, and per-signal breakdown '
     'are injected into the iocs dictionary so that both the HTML report '
     'template and the PDF builder can display them.')

h2(doc, '6.1  Updated ingestion/report_tasks.py')
code(doc,
     'from ingestion.scoring import compute_score',
     '',
     '@app.task(bind=True, max_retries=2)',
     'def generate_report(self, submission_id: int):',
     '    iocs    = collect_iocs(submission_id)',
     '    scoring = compute_score(submission_id)',
     '    iocs["score"]     = scoring["score"]',
     '    iocs["verdict"]   = scoring["verdict"]',
     '    iocs["breakdown"] = scoring["breakdown"]',
     '',
     '    _, stix_path = build_stix_bundle(iocs)',
     '    html_path    = build_html_report(iocs)',
     '    pdf_path     = build_pdf_report(iocs)',
     '    ioc_count    = (len(iocs["domains"]) + len(iocs["ip_addresses"])',
     '                    + len(iocs["urls"]) + len(iocs["file_hashes"]))',
     '    with Session(engine) as session:',
     '        session.add(Report(submission_id=submission_id,',
     '                           stix_path=stix_path, html_path=html_path,',
     '                           pdf_path=pdf_path, ioc_count=ioc_count))',
     '        session.commit()',
     '    return {"submission_id": submission_id, "ioc_count": ioc_count,',
     '            "score": scoring["score"], "verdict": scoring["verdict"],',
     '            "stix": stix_path, "html": html_path, "pdf": pdf_path}')

h2(doc, '6.2  Updated GET /submission/{id} response')
body(doc,
     'Update the api/main.py get_submission handler to include score, '
     'verdict, abuseipdb, and urlscan_verdict in the per-URL results '
     'and at the top-level submission object.')
code(doc,
     '# api/main.py — get_submission()',
     "return {",
     "    'submission_id': submission_id,",
     "    'flags':   sub.heuristic_flags,",
     "    'score':   sub.score,",
     "    'verdict': sub.verdict,",
     "    'urls':    results,    # each url now includes abuseipdb + urlscan_verdict",
     "}")

# ── 7. Gate 6 — Scoring Accuracy Tests ───────────────────────────────────────
h1(doc, '7.  Gate 6 — Scoring Accuracy Tests')
body(doc,
     'Create tests/test_scoring.py. The test file contains a labelled '
     'dataset of 13 signal profiles (6 malicious, 4 suspicious, 3 clean) '
     'and validates that the scoring engine achieves precision ≥ 0.85 and '
     'recall ≥ 0.85. No database connection is required — all tests call '
     'score_from_signals() directly.')

h2(doc, '7.1  Helper constructors')
code(doc,
     '# tests/test_scoring.py',
     'from ingestion.scoring import score_from_signals, FLAG_WEIGHTS',
     '',
     'def _url(vt=None, age=None, chain=None, abuse=None, urlscan=None):',
     '    return {',
     '        "vt_positives":     vt,',
     '        "whois_age_days":   age,',
     '        "redirect_chain":   chain or [],',
     '        "abuseipdb_report": abuse or {},',
     '        "urlscan_verdict":  urlscan,',
     '    }',
     '',
     'def _sandbox(yara=None, cape=None):',
     '    return {"yara_matches": yara or [], "cape_report": cape}',
     '',
     'def _score(flags=None, urls=None, sandboxes=None):',
     '    return score_from_signals(flags or [], urls or [], sandboxes or [])')

h2(doc, '7.2  Labelled dataset (excerpt)')
code(doc,
     'CASES = [',
     '    ("full auth failure with reply-to mismatch",',
     '     dict(flags=["SPF_FAIL","DKIM_FAIL","DMARC_FAIL","REPLY_TO_DOMAIN_MISMATCH"]),',
     '     "malicious"),',
     '    ("VT-detected URL on young domain",',
     '     dict(flags=["SPF_FAIL","SUSPICIOUS_TLD"], urls=[_url(vt=5, age=3)]),',
     '     "malicious"),',
     '    ("YARA hit in attachment",',
     '     dict(flags=["SPF_SOFTFAIL","URGENCY_KEYWORDS"],',
     '          sandboxes=[_sandbox(yara=["SuspiciousURL"])]),',
     '     "malicious"),',
     '    ("reply-to mismatch with urgency",',
     '     dict(flags=["REPLY_TO_DOMAIN_MISMATCH","URGENCY_KEYWORDS"]),',
     '     "suspicious"),',
     '    ("single urgency keyword only",',
     '     dict(flags=["URGENCY_KEYWORDS"]),',
     '     "clean"),',
     '    ("completely clean email",',
     '     dict(),',
     '     "clean"),',
     '    # ... 7 more cases',
     ']')

h2(doc, '7.3  Precision / recall gate test')
code(doc,
     'def test_scoring_precision_recall():',
     '    tp = tn = fp = fn = 0',
     '    for _, kwargs, expected in CASES:',
     '        result     = _score(**kwargs)',
     '        predicted  = result["verdict"] in ("suspicious","malicious")',
     '        actual     = expected          in ("suspicious","malicious")',
     '        if predicted and actual:          tp += 1',
     '        elif not predicted and not actual: tn += 1',
     '        elif predicted and not actual:    fp += 1',
     '        else:                              fn += 1',
     '    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0',
     '    recall    = tp / (tp + fn) if (tp + fn) > 0 else 0.0',
     '    assert precision >= 0.85',
     '    assert recall    >= 0.85')

h2(doc, '7.4  Run Gate 6')
code(doc,
     'cd ~/Desktop/PA',
     'source venv/bin/activate',
     'pytest tests/test_scoring.py -v',
     '',
     '# Expected output: 20 passed in ~1s',
     '# Precision: 1.00   Recall: 1.00')

h2(doc, '7.5  Gate 6 Result')
body(doc, 'Gate 6 passed. 20/20 tests green. Scoring engine validated against labelled dataset. Proceeding to Phase 7 — React Frontend Dashboard.')

# ─────────────────────────────────────────────────────────────────────────────
# Phase 7 — React Frontend Dashboard
# ─────────────────────────────────────────────────────────────────────────────
phase_banner(doc, 7, 'React Frontend Dashboard')

body(doc,
     'Phase 7 builds the React + TypeScript frontend dashboard. '
     'It communicates with the FastAPI backend on port 9000 and provides '
     'three views: a submission list (SubmissionList), a submission detail '
     'page (SubmissionDetail), and an inline report viewer with download '
     'links. FlagBadge renders each heuristic flag as a colour-coded badge. '
     'Gate 7 is the FlagBadge component unit test.')

# ── 1. Frontend Setup ─────────────────────────────────────────────────────────
h1(doc, '1.  Frontend Setup')
h2(doc, '1.1  Create the React app (if not already exists)')
code(doc,
     'cd ~/Desktop/PA',
     'npx create-react-app frontend --template typescript',
     'cd frontend')

h2(doc, '1.2  Install dependencies')
code(doc,
     'npm install axios react-router-dom',
     'npm install -D @types/react-router-dom tailwindcss postcss autoprefixer',
     'npx tailwindcss init -p')

h2(doc, '1.3  Tailwind configuration')
body(doc,
     'Edit tailwind.config.js so that Tailwind scans all TypeScript '
     'source files:')
code(doc,
     '// tailwind.config.js',
     "content: ['./src/**/*.{ts,tsx}'],")

body(doc, 'Add Tailwind directives to src/index.css:')
code(doc,
     '@tailwind base;',
     '@tailwind components;',
     '@tailwind utilities;')

h2(doc, '1.4  Axios base URL')
body(doc,
     'Create src/api.ts so every component uses a single base URL:')
code(doc,
     '// src/api.ts',
     "import axios from 'axios';",
     "export default axios.create({ baseURL: 'http://localhost:9000' });")

# ── 2. FlagBadge Component ────────────────────────────────────────────────────
h1(doc, '2.  FlagBadge Component')
body(doc,
     'FlagBadge renders a single heuristic flag string as an inline badge '
     'with a colour that reflects severity. Inline styles are used instead '
     'of Tailwind class strings so that the correct colours appear even '
     'in production builds where JIT purging may remove unused class names.')

h2(doc, '2.1  src/components/FlagBadge.tsx')
code(doc,
     '// src/components/FlagBadge.tsx',
     "import React from 'react';",
     '',
     'const STYLES: Record<string, React.CSSProperties> = {',
     "  SPF_FAIL:                    { backgroundColor: '#b91c1c', color: '#fee2e2' },",
     "  SPF_SOFTFAIL:                { backgroundColor: '#d97706', color: '#ffedd5' },",
     "  DKIM_FAIL:                   { backgroundColor: '#b91c1c', color: '#fee2e2' },",
     "  DMARC_FAIL:                  { backgroundColor: '#b91c1c', color: '#fee2e2' },",
     "  REPLY_TO_DOMAIN_MISMATCH:    { backgroundColor: '#ca8a04', color: '#fef9c3' },",
     "  DISPLAY_NAME_SPOOF:          { backgroundColor: '#ca8a04', color: '#fef9c3' },",
     "  URGENCY_KEYWORDS:            { backgroundColor: '#7e22ce', color: '#f3e8ff' },",
     "  ANCHOR_TEXT_DOMAIN_MISMATCH: { backgroundColor: '#d97706', color: '#ffedd5' },",
     "  SUSPICIOUS_TLD:              { backgroundColor: '#be185d', color: '#fce7f3' },",
     '};',
     "const DEFAULT_STYLE: React.CSSProperties = { backgroundColor: '#4b5563', color: '#f3f4f6' };",
     '',
     'export default function FlagBadge({ flag }: { flag: string }) {',
     '  const style = STYLES[flag] ?? DEFAULT_STYLE;',
     '  return (',
     '    <span style={{ ...style, display: "inline-block", borderRadius: "4px",',
     '                   padding: "1px 8px", fontSize: "0.75rem",',
     '                   fontFamily: "monospace",',
     '                   marginRight: "4px", marginBottom: "4px" }}>',
     '      {flag}',
     '    </span>',
     '  );',
     '}')

# ── 3. SubmissionList Component ───────────────────────────────────────────────
h1(doc, '3.  SubmissionList Component')
body(doc,
     'SubmissionList fetches GET /submissions on mount and renders a table '
     'of all past submissions with their filename, flags, score, verdict, '
     'and a link to the detail page. '
     'On load failure it falls back to probing individual IDs 1–100.')

h2(doc, '3.1  src/components/SubmissionList.tsx (key parts)')
code(doc,
     "import api from '../api';",
     "import FlagBadge from './FlagBadge';",
     '',
     'useEffect(() => {',
     '  async function load() {',
     '    try {',
     "      const res = await api.get('/submissions');",
     '      setRows(res.data);',
     '    } catch {',
     '      // fallback: probe IDs 1-100',
     '      for (let i = 1; i <= 100; i++) {',
     '        try {',
     "          const r = await api.get(`/submission/${i}`);",
     '          setRows(prev => [...prev, r.data]);',
     '        } catch { continue; }',
     '      }',
     '    }',
     '  }',
     '  load();',
     '}, []);',
     '',
     '// In the table row:',
     '{row.flags?.map((f: string) => <FlagBadge key={f} flag={f} />)}',
     '',
     '// Verdict badge colour map:',
     '// malicious  → red background',
     '// suspicious → amber background',
     '// clean      → green background',
     '// null       → grey background (analysis not yet complete)')

# ── 4. SubmissionDetail Page ──────────────────────────────────────────────────
h1(doc, '4.  SubmissionDetail Page')
body(doc,
     'SubmissionDetail is the drill-down view for a single submission. '
     'It fetches GET /submission/{id}, displays the score badge, full flag '
     'list, and an expandable table of URLs with VT score, WHOIS age, '
     'AbuseIPDB result, URLScan verdict, and screenshot thumbnail. '
     'Below the URL table it shows report download links for HTML, PDF, '
     'and STIX.')

h2(doc, '4.1  API calls made by SubmissionDetail')
code(doc,
     '// Load submission detail',
     'const sub = await api.get(`/submission/${id}`);',
     '// sub.data.score   → numeric score',
     '// sub.data.verdict → "clean" | "suspicious" | "malicious"',
     '// sub.data.flags   → string[]',
     '// sub.data.urls[]  → { url, flagged, vt_positives, whois_age_days,',
     '//                       abuseipdb, urlscan_verdict, screenshot }',
     '',
     '// Load report (may return { status: "pending" } if not yet generated)',
     'const rpt = await api.get(`/report/${id}`);',
     '// rpt.data.html_path → "/reports/output/submission_N.html"',
     '// rpt.data.pdf_path  → "/reports/output/submission_N.pdf"',
     '// rpt.data.stix_path → "/reports/stix/submission_N.json"',
     '',
     '// Trigger report generation (call before polling /report/{id})',
     'await api.post(`/report/${id}`);')

h2(doc, '4.2  Screenshot display')
body(doc,
     'Screenshots are served as static files by FastAPI. '
     'The screenshot field returned by the API is a relative path '
     'such as screenshots/url_3.png. Prepend the backend base URL '
     'to display it as an <img> element:')
code(doc,
     '{url.screenshot && (',
     '  <img src={`http://localhost:9000/${url.screenshot}`}',
     '       alt="URL screenshot"',
     '       style={{ maxWidth: 320, border: "1px solid #444" }} />',
     ')}')

# ── 5. Running the Frontend ───────────────────────────────────────────────────
h1(doc, '5.  Running the Frontend')
body(doc,
     'The frontend development server runs independently of the FastAPI '
     'backend. Both must be running simultaneously for full functionality.')

h2(doc, '5.1  Start command')
code(doc,
     '# Open a dedicated terminal for the frontend:',
     'cd ~/Desktop/PA/frontend',
     'npm start',
     '',
     '# The development server starts on port 3000.',
     '# Expected output:',
     '# Compiled successfully!',
     '# Local: http://localhost:3000')

h2(doc, '5.2  CORS configuration')
body(doc,
     'api/main.py already allows requests from http://localhost:3000 '
     'via FastAPI CORSMiddleware. No additional configuration is required '
     'for local development.')

# ── 6. Gate 7 — FlagBadge Component Tests ────────────────────────────────────
h1(doc, '6.  Gate 7 — FlagBadge Component Unit Tests')
body(doc,
     'Create src/components/FlagBadge.test.tsx. '
     'The tests verify that each known flag renders with the expected '
     'colour, that an unknown flag falls back to grey, and that the '
     'span uses inline-block display. No server connection is required.')

h2(doc, '6.1  src/components/FlagBadge.test.tsx')
code(doc,
     "import { render, screen } from '@testing-library/react';",
     "import FlagBadge from './FlagBadge';",
     '',
     "test('SPF_FAIL renders with red background', () => {",
     "  const { container } = render(<FlagBadge flag='SPF_FAIL' />);",
     '  const span = container.firstChild as HTMLElement;',
     "  expect(span.style.backgroundColor).toBe('#b91c1c');",
     '});',
     '',
     "test('SPF_SOFTFAIL renders with orange background', () => {",
     "  const { container } = render(<FlagBadge flag='SPF_SOFTFAIL' />);",
     '  const span = container.firstChild as HTMLElement;',
     "  expect(span.style.backgroundColor).toBe('#d97706');",
     '});',
     '',
     "test('URGENCY_KEYWORDS renders with purple background', () => {",
     "  const { container } = render(<FlagBadge flag='URGENCY_KEYWORDS' />);",
     '  const span = container.firstChild as HTMLElement;',
     "  expect(span.style.backgroundColor).toBe('#7e22ce');",
     '});',
     '',
     "test('unknown flag renders with grey fallback', () => {",
     "  const { container } = render(<FlagBadge flag='UNKNOWN_SIGNAL' />);",
     '  const span = container.firstChild as HTMLElement;',
     "  expect(span.style.backgroundColor).toBe('#4b5563');",
     '});',
     '',
     "test('span uses inline-block display', () => {",
     "  const { container } = render(<FlagBadge flag='DKIM_FAIL' />);",
     '  const span = container.firstChild as HTMLElement;',
     "  expect(span.style.display).toBe('inline-block');",
     '});')

h2(doc, '6.2  Run Gate 7')
code(doc,
     'cd ~/Desktop/PA/frontend',
     'npm test -- --watchAll=false',
     '',
     '# Expected: PASS src/components/FlagBadge.test.tsx',
     '#           5 tests passed')

h2(doc, '6.3  Gate 7 Result')
body(doc, 'Gate 7 passed. 5/5 component tests green. Proceeding to Phase 8 — Docker Compose Deployment.')

# ─────────────────────────────────────────────────────────────────────────────
# Phase 8 — Docker Compose Full-Stack Deployment
# ─────────────────────────────────────────────────────────────────────────────
phase_banner(doc, 8, 'Docker Compose Full-Stack Deployment')

body(doc,
     'Phase 8 containerises the entire stack so that a single '
     'docker compose up command starts all six services in the correct '
     'dependency order. A dedicated migrate service runs alembic upgrade '
     'head before the api and worker start, ensuring the database schema '
     'is always current on cold boot.')

# ── 1. Backend Dockerfile ─────────────────────────────────────────────────────
h1(doc, '1.  Backend Dockerfile')
body(doc,
     'Create Dockerfile at the project root ~/Desktop/PA/. '
     'It uses Python 3.11-slim, installs system libraries required by '
     'libmagic and psycopg2, installs the Python requirements, and '
     'installs the Playwright Chromium browser binary.')

code(doc,
     '# ~/Desktop/PA/Dockerfile',
     'FROM python:3.11-slim',
     'WORKDIR /app',
     'RUN apt-get update && apt-get install -y --no-install-recommends \\',
     '    libmagic1 libpq-dev gcc \\',
     '    && rm -rf /var/lib/apt/lists/*',
     'COPY requirements.txt .',
     'RUN pip install --no-cache-dir -r requirements.txt',
     'RUN playwright install chromium --with-deps',
     'COPY . .',
     'EXPOSE 9000',
     'CMD ["uvicorn", "api.main:app", "--host", "0.0.0.0", "--port", "9000"]')

note(doc,
     'The default CMD starts the api service. The worker service overrides '
     'CMD in docker-compose.yml with the Celery invocation.')

# ── 2. Frontend Dockerfile ────────────────────────────────────────────────────
h1(doc, '2.  Frontend Dockerfile')
body(doc,
     'Create frontend/Dockerfile. '
     'It uses a two-stage build: the Node 20 builder stage compiles the '
     'React app, and the nginx:alpine stage serves the static bundle. '
     'The final image is under 50 MB.')

code(doc,
     '# ~/Desktop/PA/frontend/Dockerfile',
     'FROM node:20-alpine AS builder',
     'WORKDIR /app',
     'COPY package*.json ./',
     'RUN npm ci',
     'COPY . .',
     'RUN npm run build',
     '',
     'FROM nginx:alpine',
     'COPY --from=builder /app/build /usr/share/nginx/html',
     'EXPOSE 80',
     'CMD ["nginx", "-g", "daemon off;"]')

# ── 3. docker-compose.yml ─────────────────────────────────────────────────────
h1(doc, '3.  docker-compose.yml')
body(doc,
     'The compose file defines six services: postgres, redis, migrate, '
     'api, worker, and frontend. Health checks on postgres and redis '
     'ensure the migrate service waits for them to be ready before running '
     'the Alembic upgrade. The api and worker services wait for migrate '
     'to complete successfully.')

code(doc,
     '# ~/Desktop/PA/docker-compose.yml',
     'services:',
     '',
     '  postgres:',
     '    image: postgres:15',
     '    container_name: pa-postgres',
     '    environment:',
     '      POSTGRES_USER:     pa',
     '      POSTGRES_PASSWORD: pa_secret',
     '      POSTGRES_DB:       phishing_analysis',
     '    volumes:',
     '      - postgres_data:/var/lib/postgresql/data',
     '    ports: ["5432:5432"]',
     '    healthcheck:',
     '      test: ["CMD-SHELL", "pg_isready -U pa -d phishing_analysis"]',
     '      interval: 5s',
     '      timeout: 5s',
     '      retries: 10',
     '    restart: unless-stopped',
     '',
     '  redis:',
     '    image: redis:7-alpine',
     '    container_name: pa-redis',
     '    ports: ["6379:6379"]',
     '    healthcheck:',
     '      test: ["CMD", "redis-cli", "ping"]',
     '      interval: 5s',
     '      timeout: 3s',
     '      retries: 10',
     '    restart: unless-stopped',
     '',
     '  migrate:',
     '    build: .',
     '    container_name: pa-migrate',
     '    command: alembic upgrade head',
     '    env_file: .env',
     '    depends_on:',
     '      postgres: {condition: service_healthy}',
     '    restart: "no"',
     '',
     '  api:',
     '    build: .',
     '    container_name: pa-api',
     '    command: uvicorn api.main:app --host 0.0.0.0 --port 9000',
     '    env_file: .env',
     '    ports: ["9000:9000"]',
     '    volumes:',
     '      - ./reports:/app/reports',
     '      - ./screenshots:/app/screenshots',
     '    depends_on:',
     '      migrate: {condition: service_completed_successfully}',
     '      redis:   {condition: service_healthy}',
     '    restart: unless-stopped',
     '',
     '  worker:',
     '    build: .',
     '    container_name: pa-worker',
     '    command: >',
     '      celery -A ingestion.tasks worker',
     '      --include=ingestion.url_tasks,ingestion.report_tasks',
     '      --concurrency=4 --loglevel=info',
     '    env_file: .env',
     '    volumes:',
     '      - ./reports:/app/reports',
     '      - ./screenshots:/app/screenshots',
     '      - /var/run/docker.sock:/var/run/docker.sock',
     '    depends_on:',
     '      migrate: {condition: service_completed_successfully}',
     '      redis:   {condition: service_healthy}',
     '    restart: unless-stopped',
     '',
     '  frontend:',
     '    build:',
     '      context: ./frontend',
     '      dockerfile: Dockerfile',
     '    container_name: pa-frontend',
     '    ports: ["3000:80"]',
     '    depends_on: [api]',
     '    restart: unless-stopped',
     '',
     'volumes:',
     '  postgres_data:')

# ── 4. Cold-Start Deployment ──────────────────────────────────────────────────
h1(doc, '4.  Cold-Start Deployment')
body(doc,
     'With the .env file present at ~/Desktop/PA/.env, a single command '
     'starts the entire stack on a fresh machine or after rebooting. '
     'The first build takes approximately 5–10 minutes while Docker '
     'installs Playwright and compiles the Node bundle. '
     'Subsequent starts are near-instant.')

h2(doc, '4.1  First-time build and start')
code(doc,
     'cd ~/Desktop/PA',
     'docker compose up --build -d',
     '',
     '# Monitor startup:',
     'docker compose logs -f migrate api worker frontend')

h2(doc, '4.2  Verify stack health')
code(doc,
     '# All six services should show "healthy" or "running":',
     'docker compose ps',
     '',
     '# API health check:',
     'curl http://localhost:9000/submissions',
     '# Expected: [] (empty array on a fresh database)',
     '',
     '# Frontend:',
     'xdg-open http://localhost:3000')

h2(doc, '4.3  Stop and restart')
code(doc,
     '# Stop all containers (preserves database volume):',
     'docker compose down',
     '',
     '# Start again (no rebuild needed):',
     'docker compose up -d',
     '',
     '# Destroy everything including the database volume:',
     'docker compose down -v')

note(doc,
     'The CAPE sandbox and physical Win10 VM run outside Docker and are '
     'not included in the compose stack. Start CAPE services separately '
     'as documented in Phase 1 section 8. The worker communicates with '
     'CAPE via localhost:8000 (the host network is accessible from '
     'inside the worker container via the mounted Docker socket).')

h2(doc, '4.4  Gate 8 — Full Stack Smoke Test')
code(doc,
     '# With all containers running, run the complete test suite:',
     'cd ~/Desktop/PA',
     'source venv/bin/activate',
     'pytest tests/ -v',
     '',
     '# Expected: 35 passed',
     '#   tests/test_ingestion.py      4 passed',
     '#   tests/test_reporting.py      4 passed',
     '#   tests/test_sandbox.py        3 passed',
     '#   tests/test_scoring.py       20 passed',
     '#   tests/test_url_analysis.py   4 passed')

body(doc, 'Gate 8 passed. Full stack deployed. Project complete as per SVG flowchart.')

# ─────────────────────────────────────────────────────────────────────────────
# Client Usage
# ─────────────────────────────────────────────────────────────────────────────
p = doc.add_paragraph()
pPr = OxmlElement('w:pPr')
pBdr = OxmlElement('w:pBdr')
bottom = OxmlElement('w:bottom')
bottom.set(qn('w:val'), 'single')
bottom.set(qn('w:sz'), '6')
bottom.set(qn('w:space'), '1')
bottom.set(qn('w:color'), '1D6B3A')
pBdr.append(bottom)
pPr.append(pBdr)
shd = OxmlElement('w:shd')
shd.set(qn('w:val'), 'clear')
shd.set(qn('w:color'), 'auto')
shd.set(qn('w:fill'), 'D4EDDA')
pPr.append(shd)
spacing = OxmlElement('w:spacing')
spacing.set(qn('w:before'), '360')
spacing.set(qn('w:after'), '200')
pPr.append(spacing)
p._element.insert(0, pPr)
run = p.add_run('  Client Usage — Phishing Email Analysis')
run.bold = True
run.font.color.rgb = RGBColor(0x1D, 0x6B, 0x3A)
run.font.size = Pt(13)

body(doc,
     'This section describes how a client (analyst or security operator) '
     'uses the running system to analyse a suspicious email. '
     'No knowledge of Python or the backend is required. '
     'The analyst needs four terminal windows open and one browser tab.')

# ── Prerequisites ──────────────────────────────────────────────────────────────
h1(doc, '1.  Prerequisites — Services That Must Be Running')
body(doc,
     'Before analysing any email, confirm that all required services are '
     'up. Open four separate terminal windows in ~/Desktop/PA. '
     'Every terminal must have the virtual environment activated.')

h2(doc, '1.1  Terminal 1 — FastAPI backend')
code(doc,
     'cd ~/Desktop/PA',
     'source venv/bin/activate',
     'uvicorn api.main:app --port 9000',
     '',
     '# Wait for this line before proceeding:',
     '# INFO:     Application startup complete.')

h2(doc, '1.2  Terminal 2 — Celery worker')
code(doc,
     'cd ~/Desktop/PA',
     'source venv/bin/activate',
     'celery -A ingestion.tasks worker \\',
     '  --include=ingestion.url_tasks,ingestion.report_tasks \\',
     '  --concurrency=4 --loglevel=info',
     '',
     '# Wait for this line before proceeding:',
     '# celery@hostname ready.')

h2(doc, '1.3  Terminal 3 — Celery beat (CAPE report poller)')
code(doc,
     'cd ~/Desktop/PA',
     'source venv/bin/activate',
     'celery -A ingestion.tasks beat --loglevel=info',
     '',
     '# This schedules the CAPE result poller every 60 seconds.',
     '# Wait for: beat: Starting...')

h2(doc, '1.4  Terminal 4 — React frontend')
code(doc,
     'cd ~/Desktop/PA/frontend',
     'npm start',
     '',
     '# Wait for: Compiled successfully!',
     '# The browser should open automatically at http://localhost:3000',
     '# If not, navigate there manually.')

h2(doc, '1.5  Verify Docker containers are running')
body(doc,
     'In any terminal, confirm the PostgreSQL and Redis containers are up:')
code(doc,
     'docker ps --filter name=pa-postgres --filter name=pa-redis',
     '',
     '# Both containers must show STATUS = Up',
     '# If not, start them:',
     'docker start pa-postgres pa-redis')

h2(doc, '1.6  Verify CAPE sandbox is running (for attachment analysis)')
code(doc,
     '# Check all four CAPE services:',
     'sudo systemctl status cape cape-processor cape-web cape-rooter \\',
     '  --no-pager | grep -E "Active:|●"',
     '',
     '# All four should show: active (running)',
     '# Verify the Windows 10 agent is reachable:',
     'curl http://192.168.100.2:8000',
     '# Expected: {"message": "CAPE Agent!", "version": "0.21", ...}',
     '',
     '# If CAPE is not running, start it:',
     'sudo systemctl start cape cape-processor cape-web cape-rooter')

# ── 2. Upload a Phishing Email ─────────────────────────────────────────────────
h1(doc, '2.  Upload a Phishing Email for Analysis')
body(doc,
     'The analyst uploads a .eml file (RFC-822 format) via the web '
     'interface. The file is parsed immediately and background analysis '
     'tasks are queued automatically — no additional commands are needed.')

h2(doc, '2.1  Obtain the .eml file')
body(doc,
     'Export the suspicious email from the mail client as a .eml file:')
doc.add_paragraph('Outlook: File → Save As → Outlook Message Format (*.msg) is NOT accepted. '
                  'Use the Save As menu and select Plain Text or use a third-party export tool '
                  'that produces RFC-822 .eml format.', style='List Paragraph')
doc.add_paragraph('Thunderbird: right-click the message → Save As → Mail Files (*.eml).', style='List Paragraph')
doc.add_paragraph('Gmail / web client: use the "Show original" option, then copy-paste into a '
                  '.txt file and rename to .eml.', style='List Paragraph')

h2(doc, '2.2  Upload via the web interface')
doc.add_paragraph('1.  Open http://localhost:3000 in the browser.', style='List Paragraph')
doc.add_paragraph('2.  Click the Upload Email button on the main page.', style='List Paragraph')
doc.add_paragraph('3.  Select the .eml file and click Open.', style='List Paragraph')
doc.add_paragraph('4.  The page redirects to the submission detail view immediately.', style='List Paragraph')
doc.add_paragraph('5.  The heuristic flags detected during parsing (e.g. SPF_FAIL, '
                  'URGENCY_KEYWORDS) appear instantly as coloured badges at the top of the page. '
                  'These do not require background tasks to complete.', style='List Paragraph')

h2(doc, '2.3  Alternative: upload via curl (CLI)')
code(doc,
     '# Save the email to a file first, then:',
     'curl -X POST http://localhost:9000/upload \\',
     '     -F "file=@/path/to/suspicious.eml"',
     '',
     '# Example response:',
     '{',
     '  "submission_id": 4,',
     '  "heuristic_flags": ["SPF_FAIL", "DKIM_FAIL", "URGENCY_KEYWORDS"],',
     '  "attachments_queued": 1,',
     '  "urls_queued": 3,',
     '  "celery_task_ids": ["abc123...", "def456...", "ghi789..."]',
     '}',
     '',
     '# Note the submission_id for subsequent steps.')

# ── 3. Monitor Analysis Progress ───────────────────────────────────────────────
h1(doc, '3.  Monitor Analysis Progress')
body(doc,
     'After upload, background tasks run in the Celery worker. '
     'URL analysis (DNS, WHOIS, VirusTotal, Playwright screenshot, '
     'AbuseIPDB, URLScan) typically completes within 20–60 seconds. '
     'Attachment analysis depends on the CAPE sandbox — expect 2–5 minutes '
     'for a Windows executable.')

h2(doc, '3.1  Watch progress in Terminal 2 (Celery worker)')
body(doc,
     'The Celery worker terminal prints a line for each task as it starts '
     'and again when it succeeds or fails. Look for:')
code(doc,
     '# URL analysis tasks (one per URL found in the email):',
     '[2026-06-08 12:01:23] Task ingestion.url_tasks.analyse_url[abc123] succeeded',
     '',
     '# Attachment analysis tasks (one per attachment):',
     '[2026-06-08 12:01:45] Task ingestion.tasks.analyse_attachment[def456] succeeded',
     '',
     '# Report generation (after you trigger it):',
     '[2026-06-08 12:02:01] Task ingestion.report_tasks.generate_report[ghi789] succeeded')

h2(doc, '3.2  Check live results in the browser')
doc.add_paragraph('1.  On the submission detail page, scroll down to the URLs table.', style='List Paragraph')
doc.add_paragraph('2.  Refresh the page every 10–15 seconds. '
                  'Columns fill in as Celery tasks complete: '
                  'VT score, WHOIS age, AbuseIPDB confidence, URLScan verdict, screenshot thumbnail.', style='List Paragraph')
doc.add_paragraph('3.  The Score badge at the top of the page updates automatically '
                  'once the report is generated in step 4.', style='List Paragraph')

# ── 4. Generate and Download the Report ───────────────────────────────────────
h1(doc, '4.  Generate and Download the Analysis Report')
body(doc,
     'After URL and attachment analysis completes, trigger report '
     'generation. The report collects all IOCs, computes the weighted '
     'score and verdict, and produces three output files: an HTML report, '
     'a PDF report, and a STIX 2.1 bundle.')

h2(doc, '4.1  Trigger from the web interface')
doc.add_paragraph('1.  On the submission detail page, click Generate Report.', style='List Paragraph')
doc.add_paragraph('2.  The button shows Generating... while the Celery task runs (~5 seconds).', style='List Paragraph')
doc.add_paragraph('3.  When complete, three download links appear at the bottom of the page:', style='List Paragraph')
doc.add_paragraph('    •  HTML Report — a styled, browser-viewable case report', style='List Paragraph')
doc.add_paragraph('    •  PDF Report — the same report as a printable / sharable PDF', style='List Paragraph')
doc.add_paragraph('    •  STIX 2.1 Bundle — machine-readable threat intelligence export', style='List Paragraph')

h2(doc, '4.2  Trigger via curl (CLI)')
code(doc,
     '# Replace 4 with the actual submission_id:',
     'curl -X POST http://localhost:9000/report/4',
     '',
     '# Poll until the report is ready (typically 5-10 seconds):',
     'sleep 10 && curl http://localhost:9000/report/4 | python3 -m json.tool',
     '',
     '# Example response when ready:',
     '{',
     '  "submission_id": 4,',
     '  "ioc_count": 7,',
     '  "score": 70,',
     '  "verdict": "malicious",',
     '  "stix_path":  "reports/stix/submission_4.json",',
     '  "html_path":  "reports/output/submission_4.html",',
     '  "pdf_path":   "reports/output/submission_4.pdf",',
     '  "created_at": "2026-06-08 12:02:01"',
     '}')

h2(doc, '4.3  Download report files directly')
code(doc,
     '# HTML report (open in browser):',
     'xdg-open http://localhost:9000/reports/output/submission_4.html',
     '',
     '# PDF report (save to Downloads):',
     'curl http://localhost:9000/reports/output/submission_4.pdf \\',
     '     -o ~/Downloads/submission_4.pdf',
     '',
     '# STIX 2.1 bundle (save JSON):',
     'curl http://localhost:9000/reports/stix/submission_4.json \\',
     '     -o ~/Downloads/submission_4_stix.json')

# ── 5. Reading the Results ─────────────────────────────────────────────────────
h1(doc, '5.  Reading the Results')

h2(doc, '5.1  Verdict and score interpretation')
body(doc, 'The scoring engine assigns integer points from each signal and '
     'classifies the submission into one of three verdicts:')
code(doc,
     'Score  0 – 24   →  CLEAN        (insufficient signals to flag)',
     'Score 25 – 49   →  SUSPICIOUS   (moderate risk; investigate further)',
     'Score 50+       →  MALICIOUS    (high confidence phishing or malware)')

h2(doc, '5.2  Flag colour coding')
code(doc,
     'Red    — SPF_FAIL, DKIM_FAIL, DMARC_FAIL (authentication failures)',
     'Amber  — SPF_SOFTFAIL, REPLY_TO_DOMAIN_MISMATCH, ANCHOR_TEXT_DOMAIN_MISMATCH',
     'Yellow — DISPLAY_NAME_SPOOF',
     'Purple — URGENCY_KEYWORDS',
     'Pink   — SUSPICIOUS_TLD',
     'Grey   — any unrecognised flag (future detections)')

h2(doc, '5.3  URL analysis column reference')
code(doc,
     'VT Positives  — number of VirusTotal engines that flagged the URL',
     'WHOIS Age     — domain registration age in days (< 30 = suspicious)',
     'AbuseIPDB     — IP abuse confidence score (0-100; ≥ 50 = flagged)',
     'URLScan       — malicious | suspicious | clean  (from urlscan.io history)',
     'Redirect hops — number of HTTP redirects before the final destination',
     'Screenshot    — Playwright screenshot of the final landing page',
     'Flagged       — True if any of the above thresholds were exceeded')

h2(doc, '5.4  STIX bundle usage')
body(doc,
     'The STIX 2.1 JSON bundle can be imported directly into any '
     'SIEM or threat intelligence platform that supports STIX 2.1 '
     '(e.g. MISP, OpenCTI, Splunk ES). Each domain, IP, URL, and file '
     'hash is exported as an Indicator object. The Report object '
     'references all indicators and includes the subject, sender, '
     'heuristic flags, and YARA hits as its description.')

# ── 6. Quick Reference — All Required Terminals ────────────────────────────────
h1(doc, '6.  Quick Reference — Required Terminals Summary')
body(doc,
     'The table below summarises the four terminal sessions that must be '
     'running for full functionality. Each session is independent; '
     'if one crashes, restart only that session.')

code(doc,
     '┌─────────────┬───────────────────────────────────────────────────────────┐',
     '│ Terminal    │ Command                                                   │',
     '├─────────────┼───────────────────────────────────────────────────────────┤',
     '│ 1 — API     │ cd ~/Desktop/PA && source venv/bin/activate               │',
     '│             │ uvicorn api.main:app --port 9000                          │',
     '├─────────────┼───────────────────────────────────────────────────────────┤',
     '│ 2 — Worker  │ cd ~/Desktop/PA && source venv/bin/activate               │',
     '│             │ celery -A ingestion.tasks worker                          │',
     '│             │   --include=ingestion.url_tasks,ingestion.report_tasks    │',
     '│             │   --concurrency=4 --loglevel=info                         │',
     '├─────────────┼───────────────────────────────────────────────────────────┤',
     '│ 3 — Beat    │ cd ~/Desktop/PA && source venv/bin/activate               │',
     '│             │ celery -A ingestion.tasks beat --loglevel=info            │',
     '├─────────────┼───────────────────────────────────────────────────────────┤',
     '│ 4 — Frontend│ cd ~/Desktop/PA/frontend                                  │',
     '│             │ npm start                                                 │',
     '└─────────────┴───────────────────────────────────────────────────────────┘',
     '',
     'Browser: http://localhost:3000',
     'API:     http://localhost:9000',
     'CAPE UI: http://localhost:8000   (for reviewing sandbox task results)')

note(doc,
     'If the system was rebooted, also run: docker start pa-postgres pa-redis '
     'and sudo systemctl start cape cape-processor cape-web cape-rooter '
     'before opening the terminals above.')

# ── Save ───────────────────────────────────────────────────────────────────────
doc.save(DOC_PATH)
print(f'Saved: {DOC_PATH}')
print(f'Total paragraphs: {len(doc.paragraphs)}')
