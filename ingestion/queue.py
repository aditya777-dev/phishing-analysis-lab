import os
import tldextract
from dotenv import load_dotenv
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from api.models import Base, Submission, ExtractedURL, Attachment
from ingestion.parser import ParsedEmail

load_dotenv()
engine = create_engine(os.environ["DATABASE_URL"])


def save_parsed_email(filename: str, parsed: ParsedEmail) -> int:
    with Session(engine) as session:
        sub = Submission(
            filename=filename,
            message_id=parsed.message_id,
            subject=parsed.subject,
            from_addr=parsed.from_addr,
            reply_to=parsed.reply_to,
            date_str=parsed.date_str,
            spf=parsed.spf,
            dkim=parsed.dkim,
            dmarc=parsed.dmarc,
            heuristic_flags=parsed.heuristic_flags,
            body_text=parsed.body_text,
            raw_headers=parsed.raw_headers,
        )
        for url in parsed.urls:
            domain = tldextract.extract(url).registered_domain or ""
            sub.urls.append(ExtractedURL(url=url, domain=domain))
        for att in parsed.attachments:
            sub.attachments.append(Attachment(
                filename=att.filename,
                content_type=att.content_type,
                size_bytes=att.size_bytes,
                sha256=att.sha256,
            ))
        session.add(sub)
        session.commit()
        return sub.id
