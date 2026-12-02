
from __future__ import annotations

from pathlib import Path
from typing import Any

from flask import current_app, has_request_context, request, session

from app.audit import store
from app.audit.store import RESULT_FAILURE, RESULT_SUCCESS

# typy zdarzeń, używam ich w filtrze przeglądarki
EVENT_TYPES: dict[str, str] = {
    "login_success": "Udane logowanie",
    "login_failure": "Nieudane logowanie",
    "login_blocked": "Próba logowania na zablokowane konto/IP",
    "captcha_failure": "Nieudana CAPTCHA przy logowaniu",
    "logout": "Wylogowanie",
    "session_timeout": "Wygaśnięcie sesji (bezczynność)",
    "account_locked": "Blokada konta (limit prób)",
    "ip_locked": "Blokada adresu IP",
    "account_unlocked": "Odblokowanie konta po blokadzie prób",
    "ip_unlocked": "Odblokowanie adresu IP",
    "password_change": "Zmiana hasła",
    "password_reset_issued": "Reset hasła (wydanie OTP)",
    "totp_enable": "Włączenie TOTP",
    "totp_disable": "Wyłączenie TOTP",
    "totp_failure": "Błędny kod TOTP przy logowaniu",
    "user_create": "Utworzenie użytkownika",
    "user_update": "Edycja użytkownika",
    "user_block": "Zablokowanie użytkownika",
    "user_unblock": "Odblokowanie użytkownika",
    "user_delete": "Usunięcie użytkownika",
    "role_change": "Zmiana roli",
    "settings_change": "Zmiana ustawień",
    "access_denied": "Odmowa dostępu",
    "honeytoken_login": "Logowanie na konto-pułapkę",
    "honeytoken_download": "Pobranie pliku-pułapki",
    "honeypot_filled": "Wypełnione pole-pułapka",
    "canarytoken_webhook": "Alert Canarytokens (webhook)",
    "log_export": "Eksport dziennika",
    "log_verify": "Weryfikacja integralności dziennika",
    "alert": "Alert bezpieczeństwa",
    "alert_delivery": "Dostarczenie alertu (e-mail)",
}


def log_dir() -> Path:
    configured = current_app.config.get("AUDIT_LOG_DIR")
    if configured:
        return Path(configured)
    return Path(current_app.instance_path) / "logs"


def _context_ip() -> str:
    if has_request_context():
        return request.remote_addr or "unknown"
    return "-"


def _context_user() -> str:
    if has_request_context():
        login = session.get("login")
        if login:
            return str(login)
        return "anonymous"
    return "system"


def log_event(
    action: str,
    result: str,
    description: str = "",
    *,
    user: str | None = None,
    ip: str | None = None,
    evaluate_rules: bool = True,
) -> dict[str, Any] | None:
    if result not in (RESULT_SUCCESS, RESULT_FAILURE):
        raise ValueError(f"result musi być '{RESULT_SUCCESS}' lub '{RESULT_FAILURE}'")

    try:
        entry = store.append_entry(
            log_dir(),
            user=user if user is not None else _context_user(),
            ip=ip if ip is not None else _context_ip(),
            action=action,
            description=description,
            result=result,
        )
    except Exception:  # noqa: BLE001 - błąd zapisu zgłaszam, ale nie przerywam żądania
        current_app.logger.exception("BŁĄD KRYTYCZNY: nie udało się zapisać zdarzenia %s", action)
        return None

    if evaluate_rules:
        try:
            from app.audit.alerts import evaluate

            evaluate(entry)
        except Exception:  # noqa: BLE001
            current_app.logger.exception("Błąd silnika reguł detekcji")
    return entry
