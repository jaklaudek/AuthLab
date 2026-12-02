from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from app.audit import RESULT_FAILURE, RESULT_SUCCESS, log_event
from app.auth.constants import DUMMY_PASSWORD_HASH
from app.extensions import db
from app.models import User
from app.passwords.hashing import verify_password
from app.security.honeytokens import trigger_canary
from app.security.lockout import (
    check_and_clear_account_lock,
    register_account_failure,
    reset_account_failures,
)


@dataclass(frozen=True)
class AuthResult:
    ok: bool
    user: User | None = None
    locked: bool = False
    lock_seconds_remaining: int | None = None


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def apply_password_expiry(user: User) -> None:
    from app.passwords.settings import password_max_age_days

    max_age_days = password_max_age_days()
    if max_age_days <= 0:
        return
    changed_at = _as_utc(user.password_changed_at)
    if utcnow() - changed_at >= timedelta(days=max_age_days):
        user.must_change_password = True


def authenticate(login: str, password: str) -> AuthResult:
    normalized = (login or "").strip()
    user = User.query.filter_by(login=normalized).one_or_none()

    if user is not None and user.is_honeytoken:
        verify_password(DUMMY_PASSWORD_HASH, password or "")
        trigger_canary(
            "honeytoken_account",
            token_name=user.login,
            details=f"Próba logowania na konto-pułapkę: {normalized}",
        )
        return AuthResult(ok=False)

    if user is None:
        verify_password(DUMMY_PASSWORD_HASH, password or "")
        log_event("login_failure", RESULT_FAILURE, "Nieudane logowanie: nieznany login", user=normalized)
        return AuthResult(ok=False)

    if not user.is_active:
        verify_password(DUMMY_PASSWORD_HASH, password or "")
        log_event(
            "login_failure", RESULT_FAILURE,
            "Nieudane logowanie: konto zablokowane przez administratora", user=normalized,
        )
        return AuthResult(ok=False)

    lock_remaining = check_and_clear_account_lock(user)
    if lock_remaining is not None:
        db.session.commit()
        verify_password(DUMMY_PASSWORD_HASH, password or "")
        log_event(
            "login_blocked", RESULT_FAILURE,
            f"Próba logowania na konto zablokowane po nieudanych próbach (jeszcze {lock_remaining} s)",
            user=normalized,
        )
        return AuthResult(ok=False, locked=True, lock_seconds_remaining=lock_remaining)

    if not verify_password(user.password_hash, password or ""):
        register_account_failure(user)
        db.session.commit()
        log_event(
            "login_failure", RESULT_FAILURE,
            f"Nieudane logowanie: błędne hasło (próba {user.failed_login_count})",
            user=normalized,
        )
        remaining = check_and_clear_account_lock(user)
        if remaining is not None:
            log_event(
                "account_locked", RESULT_SUCCESS,
                f"Konto zablokowane na {remaining // 60 + (1 if remaining % 60 else 0)} min "
                f"po {user.failed_login_count} nieudanych próbach",
                user=normalized,
            )
            return AuthResult(ok=False, locked=True, lock_seconds_remaining=remaining)
        return AuthResult(ok=False)

    reset_account_failures(user)
    apply_password_expiry(user)
    db.session.commit()
    return AuthResult(ok=True, user=user)


def mark_successful_login(user: User) -> None:
    user.last_login_at = utcnow()
    db.session.commit()
