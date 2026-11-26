"""Account email policy. Domain data: github.com/disposable-email-domains/disposable-email-domains."""
from pathlib import Path

import idna
from fastapi import HTTPException

_BLOCKLIST = Path(__file__).resolve().parents[1] / "data" / "disposable_email_blocklist.conf"
_DISPOSABLE_DOMAINS = frozenset(_BLOCKLIST.read_text(encoding="utf-8").splitlines())


def require_permanent_email(email: str) -> None:
    domain = email.rsplit("@", 1)[-1].rstrip(".")
    try:
        labels = idna.encode(domain, uts46=True).decode("ascii").lower().split(".")
    except idna.IDNAError:
        raise HTTPException(422, "Enter a valid email address.") from None
    if any(".".join(labels[index:]) in _DISPOSABLE_DOMAINS for index in range(len(labels))):
        raise HTTPException(422, "Temporary email addresses are not accepted. Use a permanent email address.")
