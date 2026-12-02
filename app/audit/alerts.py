
from __future__ import annotations

import smtplib
import threading
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from pathlib import Path
from typing import Any

from flask import current_app

from app.audit import store
from app.audit.service import log_dir, log_event
from app.audit.store import RESULT_FAILURE, RESULT_SUCCESS

# R1: 5 nieudanych logowań na konto w 5 min, R2: konto-pułapka (wariant 8), R3: webhook Canarytokens
BRUTE_FORCE_THRESHOLD = 5
BRUTE_FORCE_WINDOW = timedelta(minutes=5)
FAILED_LOGIN_ACTIONS = {"login_failure", "totp_failure"}

RULE_BRUTE_FORCE = "R1_BRUTE_FORCE_ACCOUNT"
RULE_HONEYTOKEN = "R2_HONEYTOKEN_LOGIN"
RULE_CANARY_WEBHOOK = "R3_CANARYTOKEN_WEBHOOK"


def _parse_ts(value: str) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(value)
    except (TypeError, ValueError):
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def evaluate(entry: dict[str, Any]) -> None:
    action = entry.get("action")
    if action in FAILED_LOGIN_ACTIONS:
        _rule_brute_force(entry)
    elif action == "honeytoken_login":
        raise_alert(
            RULE_HONEYTOKEN,
            user=entry["user"],
            ip=entry["ip"],
            description=(
                f"Próba logowania na konto-pułapkę '{entry['user']}' z adresu {entry['ip']}. "
                "Możliwe skanowanie lub użycie wykradzionych poświadczeń."
            ),
        )
    elif action == "canarytoken_webhook":
        raise_alert(
            RULE_CANARY_WEBHOOK,
            user=entry["user"],
            ip=entry["ip"],
            description=f"Zewnętrzny alert Canarytokens: {entry['description']}",
        )


def _rule_brute_force(entry: dict[str, Any]) -> None:
    user = entry["user"]
    now = _parse_ts(entry["timestamp"]) or datetime.now(timezone.utc)
    since = now - BRUTE_FORCE_WINDOW

    failures = 0
    already_alerted = False
    for item in store.recent_entries(log_dir()):
        ts = _parse_ts(item.get("timestamp", ""))
        if ts is None:
            continue
        if ts < since:
            break
        if item.get("user") != user:
            continue
        if item.get("action") in FAILED_LOGIN_ACTIONS:
            failures += 1
        elif item.get("action") == "alert" and str(item.get("description", "")).startswith(
            f"[{RULE_BRUTE_FORCE}]"
        ):
            already_alerted = True

    if failures >= BRUTE_FORCE_THRESHOLD and not already_alerted:
        raise_alert(
            RULE_BRUTE_FORCE,
            user=user,
            ip=entry["ip"],
            description=(
                f"{failures} nieudanych logowań na konto '{user}' w ciągu "
                f"{int(BRUTE_FORCE_WINDOW.total_seconds() // 60)} minut "
                f"(ostatnia próba z {entry['ip']})."
            ),
        )


def raise_alert(rule: str, *, user: str, ip: str, description: str) -> dict[str, Any] | None:
    text = f"[{rule}] {description}"
    alert_entry = log_event(
        "alert", RESULT_SUCCESS, text, user=user, ip=ip, evaluate_rules=False
    )
    seq = alert_entry["seq"] if alert_entry else "?"
    timestamp = alert_entry["timestamp"] if alert_entry else store.utc_timestamp()
    subject = f"[{current_app.config.get('APP_DISPLAY_NAME', 'AuthLab')}] ALERT {rule}"
    body = (
        f"Alert bezpieczeństwa\n"
        f"Reguła:  {rule}\n"
        f"Czas:    {timestamp} (UTC)\n"
        f"Konto:   {user}\n"
        f"Adres IP: {ip}\n"
        f"Opis:    {description}\n"
        f"Wpis w dzienniku: seq={seq}\n"
    )
    deliver_email(subject, body, alert_seq=seq)
    return alert_entry


def _build_message(subject: str, body: str) -> EmailMessage:
    cfg = current_app.config
    msg = EmailMessage()
    msg["Subject"] = subject.replace("\r", " ").replace("\n", " ")
    msg["From"] = cfg.get("ALERT_EMAIL_FROM") or "authlab@localhost"
    msg["To"] = cfg.get("ALERT_EMAIL_TO") or "admin@localhost"
    msg.set_content(body)
    return msg


def _smtp_send(cfg: dict[str, Any], msg: EmailMessage) -> None:
    host = cfg["SMTP_HOST"]
    port = int(cfg.get("SMTP_PORT") or 587)
    if cfg.get("SMTP_SSL"):
        client: smtplib.SMTP = smtplib.SMTP_SSL(host, port, timeout=10)
    else:
        client = smtplib.SMTP(host, port, timeout=10)
    with client:
        if cfg.get("SMTP_STARTTLS") and not cfg.get("SMTP_SSL"):
            client.starttls()
        if cfg.get("SMTP_USER"):
            client.login(cfg["SMTP_USER"], cfg.get("SMTP_PASSWORD", ""))
        client.send_message(msg)


def _write_outbox(msg: EmailMessage, seq: Any) -> Path:
    outbox = Path(current_app.config.get("ALERT_OUTBOX_DIR") or Path(current_app.instance_path) / "outbox")
    outbox.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    path = outbox / f"alert_{stamp}_seq{seq}.eml"
    path.write_bytes(bytes(msg))
    return path


def deliver_email(subject: str, body: str, *, alert_seq: Any = "?") -> None:
    cfg = current_app.config
    msg = _build_message(subject, body)
    recipient = msg["To"]

    # bez SMTP zapisuję maila do pliku .eml w instance/outbox
    if not cfg.get("SMTP_HOST"):
        try:
            path = _write_outbox(msg, alert_seq)
        except OSError:
            current_app.logger.exception("Nie udało się zapisać alertu w outbox")
            log_event(
                "alert_delivery", RESULT_FAILURE,
                f"alert seq={alert_seq}: błąd zapisu wiadomości do outbox",
                user="system", ip="-", evaluate_rules=False,
            )
            return
        log_event(
            "alert_delivery", RESULT_SUCCESS,
            f"alert seq={alert_seq}: SMTP nieskonfigurowany — zapisano e-mail do {recipient} "
            f"w pliku outbox/{path.name}",
            user="system", ip="-", evaluate_rules=False,
        )
        return

    app = current_app._get_current_object()  # type: ignore[attr-defined]
    smtp_cfg = {k: cfg.get(k) for k in (
        "SMTP_HOST", "SMTP_PORT", "SMTP_USER", "SMTP_PASSWORD", "SMTP_STARTTLS", "SMTP_SSL"
    )}

    def _worker() -> None:
        with app.app_context():
            try:
                _smtp_send(smtp_cfg, msg)
            except Exception as exc:  # noqa: BLE001
                log_event(
                    "alert_delivery", RESULT_FAILURE,
                    f"alert seq={alert_seq}: wysyłka e-mail do {recipient} nieudana ({type(exc).__name__})",
                    user="system", ip="-", evaluate_rules=False,
                )
            else:
                log_event(
                    "alert_delivery", RESULT_SUCCESS,
                    f"alert seq={alert_seq}: e-mail wysłany do {recipient}",
                    user="system", ip="-", evaluate_rules=False,
                )

    if app.config.get("TESTING"):
        _worker()
    else:
        threading.Thread(target=_worker, name="alert-mailer", daemon=True).start()
