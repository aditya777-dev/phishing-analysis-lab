# analysis/report_builder.py

from datetime import datetime, timezone
from pathlib import Path
from jinja2 import Environment, FileSystemLoader
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib import colors

REPORT_DIR = Path('reports/output')
REPORT_DIR.mkdir(parents=True, exist_ok=True)
TEMPLATE_DIR = Path('reports/templates')


def _timestamp() -> str:
    return datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')


def build_html_report(iocs: dict) -> str:
    env = Environment(loader=FileSystemLoader(str(TEMPLATE_DIR)))
    template = env.get_template('case_report.html')
    html = template.render(iocs=iocs, timestamp=_timestamp())
    out_path = REPORT_DIR / f'submission_{iocs["submission_id"]}.html'
    out_path.write_text(html, encoding='utf-8')
    return str(out_path)


def build_pdf_report(iocs: dict) -> str:
    out_path = REPORT_DIR / f'submission_{iocs["submission_id"]}.pdf'
    doc = SimpleDocTemplate(str(out_path), pagesize=A4,
                            leftMargin=20*mm, rightMargin=20*mm,
                            topMargin=20*mm, bottomMargin=20*mm)
    styles = getSampleStyleSheet()
    mono = ParagraphStyle('mono', fontName='Courier', fontSize=8,
                           leading=11, parent=styles['Normal'])
    story = []

    def heading(text):
        story.append(Paragraph(f'<b>{text}</b>', styles['Heading2']))
        story.append(Spacer(1, 4*mm))

    def small_table(rows, col_widths=None):
        t = Table(rows, colWidths=col_widths or [160*mm])
        t.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#1e1e1e')),
            ('TEXTCOLOR',  (0, 0), (-1, 0), colors.HexColor('#8c8a7e')),
            ('FONTNAME',   (0, 0), (-1, -1), 'Courier'),
            ('FONTSIZE',   (0, 0), (-1, -1), 8),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#f5f5f0')]),
            ('GRID',       (0, 0), (-1, -1), 0.25, colors.HexColor('#cccccc')),
            ('LEFTPADDING',  (0, 0), (-1, -1), 6),
            ('RIGHTPADDING', (0, 0), (-1, -1), 6),
        ]))
        story.append(t)
        story.append(Spacer(1, 6*mm))

    story.append(Paragraph('Phishing Case Report', styles['Title']))
    story.append(Paragraph(_timestamp(), styles['Normal']))
    story.append(Spacer(1, 8*mm))

    heading('Email Metadata')
    small_table([
        ['Field', 'Value'],
        ['Submission ID', str(iocs['submission_id'])],
        ['Message-ID',    iocs['message_id'] or '—'],
        ['From',          iocs['from_addr']  or '—'],
        ['Subject',       iocs['subject']    or '—'],
    ], col_widths=[50*mm, 120*mm])

    heading('Heuristic Flags')
    flags_text = ', '.join(iocs['heuristic_flags']) if iocs['heuristic_flags'] else 'None'
    story.append(Paragraph(flags_text, mono))
    story.append(Spacer(1, 6*mm))

    for label, items in [
        ('Domains',      iocs['domains']),
        ('IP Addresses', iocs['ip_addresses']),
        ('URLs',         iocs['urls']),
        ('File Hashes',  iocs['file_hashes']),
        ('YARA Hits',    iocs['yara_hits']),
    ]:
        heading(f'{label} ({len(items)})')
        if items:
            small_table([[label]] + [[i] for i in items])
        else:
            story.append(Paragraph('None', mono))
            story.append(Spacer(1, 6*mm))

    doc.build(story)
    return str(out_path)
