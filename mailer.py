"""שליחת מייל. יש גיבוי שמדפיס לקונסול - שהדמו לא ייפול בגלל ה-WiFi של המכללה."""
import logging
import smtplib
from email.message import EmailMessage

import config

log = logging.getLogger(__name__)


def _print_to_console(to, subject, body):
    print("\n" + "=" * 60)
    print(f"[MAIL] אל: {to}")
    print(f"[MAIL] נושא: {subject}")
    print(body)
    print("=" * 60 + "\n", flush=True)


def send_mail(to, subject, body):
    if config.MAIL_MODE != "smtp":
        _print_to_console(to, subject, body)
        return True

    msg = EmailMessage()
    msg["From"] = config.MAIL_FROM
    msg["To"] = to
    msg["Subject"] = subject
    msg.set_content(body)
    try:
        with smtplib.SMTP(config.MAIL_SERVER, config.MAIL_PORT, timeout=10) as smtp:
            smtp.starttls()
            smtp.login(config.MAIL_USERNAME, config.MAIL_PASSWORD)
            smtp.send_message(msg)
        return True
    except (smtplib.SMTPException, OSError) as e:
        log.error("שליחת מייל נכשלה: %s", e)
        if config.MAIL_FALLBACK_CONSOLE:
            _print_to_console(to, subject, body)
            return True
        return False
