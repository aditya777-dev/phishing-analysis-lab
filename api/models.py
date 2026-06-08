from sqlalchemy import (
    Column, Integer, String, Text, Boolean,
    DateTime, ForeignKey, JSON, func,
)
from sqlalchemy.orm import DeclarativeBase, relationship


class Base(DeclarativeBase):
    pass


class Submission(Base):
    __tablename__ = "submissions"

    id               = Column(Integer, primary_key=True)
    filename         = Column(String(512))
    message_id       = Column(String(512), index=True)
    subject          = Column(Text)
    from_addr        = Column(Text)
    reply_to         = Column(Text, nullable=True)
    date_str         = Column(String(128), nullable=True)
    spf              = Column(String(16), nullable=True)
    dkim             = Column(String(16), nullable=True)
    dmarc            = Column(String(16), nullable=True)
    heuristic_flags  = Column(JSON, default=list)
    body_text        = Column(Text)
    raw_headers      = Column(JSON)
    score            = Column(Integer, nullable=True)
    verdict          = Column(String(16), nullable=True)
    created_at       = Column(DateTime, server_default=func.now())

    urls         = relationship("ExtractedURL", back_populates="submission",
                                cascade="all, delete-orphan")
    attachments  = relationship("Attachment",   back_populates="submission",
                                cascade="all, delete-orphan")


class ExtractedURL(Base):
    __tablename__ = "extracted_urls"

    id            = Column(Integer, primary_key=True)
    submission_id = Column(Integer, ForeignKey("submissions.id"), index=True)
    url           = Column(Text, nullable=False)
    domain        = Column(String(256))
    flagged       = Column(Boolean, default=False)
    created_at    = Column(DateTime, server_default=func.now())

    submission    = relationship("Submission", back_populates="urls")


class Attachment(Base):
    __tablename__ = "attachments"

    id            = Column(Integer, primary_key=True)
    submission_id = Column(Integer, ForeignKey("submissions.id"), index=True)
    filename      = Column(String(512))
    content_type  = Column(String(128))
    size_bytes    = Column(Integer)
    sha256        = Column(String(64), index=True)
    created_at    = Column(DateTime, server_default=func.now())

    submission    = relationship("Submission", back_populates="attachments")

class SandboxResult(Base):
    __tablename__ = 'sandbox_results'
    id            = Column(Integer, primary_key=True)
    submission_id = Column(Integer, ForeignKey('submissions.id'), index=True)
    sha256        = Column(String(64), index=True)
    mime_type     = Column(String(128))
    magic_str     = Column(Text)
    pe_imports    = Column(JSON, nullable=True)
    yara_matches  = Column(JSON, default=list)
    cape_task_id  = Column(Integer, nullable=True)
    cape_report   = Column(JSON, nullable=True)   # filled later by poller
    created_at    = Column(DateTime, server_default=func.now())
    submission    = relationship('Submission', backref='sandbox_results')

class URLAnalysis(Base):
    __tablename__ = 'url_analysis'
    id              = Column(Integer, primary_key=True)
    url_id          = Column(Integer, ForeignKey('extracted_urls.id'), index=True)
    final_url       = Column(Text, nullable=True)         # after redirect chain
    redirect_chain  = Column(JSON, default=list)
    ip_addresses    = Column(JSON, default=list)
    whois_registrar = Column(Text, nullable=True)
    whois_created   = Column(Text, nullable=True)
    whois_age_days  = Column(Integer, nullable=True)
    vt_positives    = Column(Integer, nullable=True)
    vt_total        = Column(Integer, nullable=True)
    vt_report       = Column(JSON, nullable=True)
    abuseipdb_report = Column(JSON, nullable=True)
    urlscan_verdict  = Column(String(32), nullable=True)
    screenshot_path = Column(Text, nullable=True)
    is_live         = Column(Boolean, default=False)
    flagged         = Column(Boolean, default=False)
    created_at      = Column(DateTime, server_default=func.now())
    extracted_url   = relationship('ExtractedURL', backref='analysis')

# api/models.py — append after URLAnalysis

class Report(Base):
    __tablename__ = 'reports'
    id              = Column(Integer, primary_key=True)
    submission_id   = Column(Integer, ForeignKey('submissions.id'), index=True)
    stix_path       = Column(Text, nullable=True)
    html_path       = Column(Text, nullable=True)
    pdf_path        = Column(Text, nullable=True)
    ioc_count       = Column(Integer, default=0)
    created_at      = Column(DateTime, server_default=func.now())
    submission      = relationship('Submission', backref='reports')

