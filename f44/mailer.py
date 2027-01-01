"""
Sends plain-text email over SMTP with TLS. Used only for password resets.

Settings (any SMTP provider works):
  F44_SMTP_HOST, F44_SMTP_PORT (default 465), F44_SMTP_USER, F44_SMTP_PASSWORD, F44_MAIL_FROM
Ports 465 and 2465 use TLS from the start. Any other port must accept STARTTLS, or nothing is sent.
"""

from __future__ import annotations

from dataclasses import dataclass
from email.message import EmailMessage
from email.utils import formatdate, make_msgid, parseaddr
import os
import smtplib
import ssl
from typing import Optional


@dataclass(frozen=True)
class Mailer:
    host: str
    port: int
    user: str
    password: str
    sender: str

    @classmethod
    def from_env(cls) -> Optional["Mailer"]:
        """Returns None until every setting needed to send is present."""
        env = {k: os.environ.get(f"F44_{k}", "").strip() for k in ("SMTP_HOST", "SMTP_USER", "SMTP_PASSWORD", "MAIL_FROM")}
        if not env["SMTP_HOST"] or not env["MAIL_FROM"] or (env["SMTP_USER"] and not env["SMTP_PASSWORD"]):
            return None
        port = int(os.environ.get("F44_SMTP_PORT", "").strip() or "465")
        return cls(env["SMTP_HOST"], port, env["SMTP_USER"], env["SMTP_PASSWORD"], env["MAIL_FROM"])

    def send(self, to: str, subject: str, text: str) -> None:
        """Blocking. Raises if the mail server does not accept the message."""
        msg = EmailMessage()
        msg["From"] = self.sender
        msg["To"] = to
        msg["Subject"] = subject
        msg["Date"] = formatdate()
        msg["Message-ID"] = make_msgid(domain=parseaddr(self.sender)[1].rpartition("@")[2] or None)
        msg["Auto-Submitted"] = "auto-generated"
        msg.set_content(text)
        tls = ssl.create_default_context()
        if self.port in (465, 2465):
            conn: smtplib.SMTP = smtplib.SMTP_SSL(self.host, self.port, timeout=20, context=tls)
        else:
            conn = smtplib.SMTP(self.host, self.port, timeout=20)
        with conn:
            if not isinstance(conn, smtplib.SMTP_SSL):
                conn.starttls(context=tls)
            if self.user:
                conn.login(self.user, self.password)
            conn.send_message(msg)
