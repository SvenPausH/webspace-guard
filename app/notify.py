"""Benachrichtigung per E-Mail (SMTP) und Telegram-Bot."""
import json
import logging
import smtplib
import ssl
import urllib.parse
import urllib.request
from email.message import EmailMessage

log = logging.getLogger("notify")


def send_mail(s: dict, subject: str, body: str):
    if not (s.get("smtp_host") and s.get("mail_to")):
        return False
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = s.get("mail_from") or s.get("smtp_user") or "webspace-guard@localhost"
    msg["To"] = s["mail_to"]
    msg.set_content(body)
    port = int(s.get("smtp_port") or 587)
    sec = s.get("smtp_security", "starttls")
    ctx = ssl.create_default_context()
    if sec == "ssl":
        server = smtplib.SMTP_SSL(s["smtp_host"], port, context=ctx, timeout=30)
    else:
        server = smtplib.SMTP(s["smtp_host"], port, timeout=30)
        if sec == "starttls":
            server.starttls(context=ctx)
    with server:
        if s.get("smtp_user"):
            server.login(s["smtp_user"], s.get("smtp_password", ""))
        server.send_message(msg)
    return True


def send_telegram(s: dict, text: str):
    token, chat = s.get("telegram_token"), s.get("telegram_chat_id")
    if not (token and chat):
        return False
    data = urllib.parse.urlencode({"chat_id": chat, "text": text[:4000],
                                   "disable_web_page_preview": "true"}).encode()
    req = urllib.request.Request(f"https://api.telegram.org/bot{token}/sendMessage", data=data)
    with urllib.request.urlopen(req, timeout=30) as r:
        res = json.loads(r.read())
        if not res.get("ok"):
            raise RuntimeError(res.get("description", "Telegram-Fehler"))
    return True


def notify(settings: dict, subject: str, body: str) -> list[str]:
    """Sendet über alle eingerichteten Kanäle. Liefert Fehlermeldungen zurück."""
    errors = []
    for name, fn in (("E-Mail", lambda: send_mail(settings, subject, body)),
                     ("Telegram", lambda: send_telegram(settings, f"{subject}\n\n{body}"))):
        try:
            fn()
        except Exception as e:  # noqa: BLE001
            log.warning("%s fehlgeschlagen: %s", name, e)
            errors.append(f"{name}: {e}")
    return errors
