import smtplib
from email.message import EmailMessage

SMTP_HOST = "smtp.internal.example.com"


def build(to: str, subject: str, body: str) -> EmailMessage:
    msg = EmailMessage()
    msg["To"] = to
    msg["Subject"] = subject
    msg.set_content(body)
    return msg


def send(msg: EmailMessage) -> None:
    with smtplib.SMTP(SMTP_HOST, timeout=10) as smtp:
        smtp.send_message(msg)
