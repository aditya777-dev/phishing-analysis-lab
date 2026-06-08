import email
import imaplib
from pathlib import Path
from typing import Iterator


def load_eml_file(path: str | Path) -> bytes:
    return Path(path).read_bytes()


def load_eml_directory(directory: str | Path) -> Iterator[tuple[str, bytes]]:
    for p in sorted(Path(directory).glob("*.eml")):
        yield p.name, p.read_bytes()


def load_imap(
    host: str,
    user: str,
    password: str,
    mailbox: str = "INBOX",
    unseen_only: bool = True,
) -> Iterator[tuple[str, bytes]]:
    with imaplib.IMAP4_SSL(host) as conn:
        conn.login(user, password)
        conn.select(mailbox, readonly=True)
        criterion = "(UNSEEN)" if unseen_only else "ALL"
        _, data = conn.uid("search", None, criterion)
        uids = data[0].split()
        for uid in uids:
            _, msg_data = conn.uid("fetch", uid, "(RFC822)")
            raw = msg_data[0][1]
            yield uid.decode(), raw
