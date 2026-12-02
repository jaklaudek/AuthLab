from __future__ import annotations

from datetime import datetime, timezone

from flask import Blueprint, abort, flash, redirect, render_template, url_for

from app.audit import RESULT_FAILURE, RESULT_SUCCESS, log_event
from app.auth.session_utils import get_current_user
from app.extensions import db
from app.forms.admin import SettingsForm, UserCreateForm, UserEditForm
from app.models import CanaryEvent, IpLoginAttempt, Role, User
from app.passwords.settings import (
    entropy_min_bits,
    entropy_policy_enabled,
    min_password_length,
    password_history_size,
    password_max_age_days,
    session_idle_timeout_minutes,
    update_policy_settings,
)
from app.rbac.decorators import permission_required
from app.security.settings import (
    account_lockout_minutes,
    captcha_enabled,
    ip_attempt_limit,
    ip_lockout_minutes,
    login_attempt_limit,
    update_bot_defense_settings,
)
from app.services.users import (
    count_admins,
    create_user,
    delete_user,
    reset_user_password,
    set_user_active,
    update_user,
)


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)

bp = Blueprint("admin", __name__, url_prefix="/admin")


def _role_choices() -> list[tuple[str, str]]:
    return [(role.name, role.name) for role in Role.query.order_by(Role.name).all()]


@bp.get("/")
@permission_required("admin.panel")
def index():
    return redirect(url_for("admin.users"))


@bp.get("/users")
@permission_required("users.list")
def users():
    items = User.query.order_by(User.login).all()
    return render_template("admin/users.html", users=items)


@bp.route("/users/new", methods=["GET", "POST"])
@permission_required("users.create")
def user_create():
    form = UserCreateForm()
    form.role.choices = _role_choices()
    issued_code = None
    expires_at = None

    if form.validate_on_submit():
        try:
            created = create_user(
                login=form.login.data,
                display_name=form.display_name.data or form.login.data,
                role_name=form.role.data,
            )
        except ValueError as exc:
            log_event(
                "user_create", RESULT_FAILURE,
                f"Nie utworzono użytkownika '{form.login.data}': {exc}",
            )
            flash(str(exc), "error")
        else:
            log_event(
                "user_create", RESULT_SUCCESS,
                f"Utworzono użytkownika '{created.user.login}' z rolą {form.role.data}",
            )
            flash(f"Utworzono użytkownika {created.user.login}.", "success")
            issued_code = created.otp_code
            expires_at = created.otp_expires_at

    return render_template(
        "admin/user_form.html",
        form=form,
        title="Nowy użytkownik",
        issued_code=issued_code,
        expires_at=expires_at,
        editing=False,
    )


@bp.route("/users/<int:user_id>/edit", methods=["GET", "POST"])
@permission_required("users.edit")
def user_edit(user_id: int):
    user = db.session.get(User, user_id)
    if user is None:
        abort(404)

    form = UserEditForm(obj=user)
    form.role.choices = _role_choices()
    if not form.is_submitted():
        form.role.data = user.role.name
        form.is_active.data = user.is_active

    if form.validate_on_submit():
        if (
            user.role.name == "Administrator"
            and form.role.data != "Administrator"
            and count_admins() <= 1
        ):
            log_event(
                "role_change", RESULT_FAILURE,
                f"Odrzucono zmianę roli '{user.login}': to jedyny aktywny administrator",
            )
            flash("Nie można odebrać roli jedynemu aktywnemu administratorowi.", "error")
        else:
            old_role = user.role.name
            old_active = bool(user.is_active)
            old_display = user.display_name
            target = user.login
            try:
                update_user(
                    user,
                    display_name=form.display_name.data or user.login,
                    role_name=form.role.data,
                    is_active=form.is_active.data,
                )
            except ValueError as exc:
                log_event("user_update", RESULT_FAILURE, f"Edycja '{target}' nieudana: {exc}")
                flash(str(exc), "error")
            else:
                if old_role != form.role.data:
                    log_event(
                        "role_change", RESULT_SUCCESS,
                        f"Zmieniono rolę użytkownika '{target}': {old_role} -> {form.role.data}",
                    )
                if old_active != bool(form.is_active.data):
                    log_event(
                        "user_unblock" if form.is_active.data else "user_block",
                        RESULT_SUCCESS,
                        ("Odblokowano" if form.is_active.data else "Zablokowano")
                        + f" konto '{target}' (edycja użytkownika)",
                    )
                if old_display != user.display_name:
                    log_event(
                        "user_update", RESULT_SUCCESS,
                        f"Zmieniono nazwę wyświetlaną użytkownika '{target}'",
                    )
                flash("Zapisano zmiany użytkownika.", "success")
                return redirect(url_for("admin.users"))

    return render_template(
        "admin/user_form.html",
        form=form,
        title=f"Edycja: {user.login}",
        issued_code=None,
        expires_at=None,
        editing=True,
        user=user,
    )


@bp.post("/users/<int:user_id>/block")
@permission_required("users.block")
def user_block(user_id: int):
    user = db.session.get(User, user_id)
    if user is None:
        abort(404)
    current = get_current_user()
    if current and current.id == user.id:
        log_event("user_block", RESULT_FAILURE, "Odrzucono próbę zablokowania własnego konta")
        flash("Nie możesz zablokować własnego konta.", "error")
        return redirect(url_for("admin.users"))
    if user.role.name == "Administrator" and count_admins() <= 1:
        log_event(
            "user_block", RESULT_FAILURE,
            f"Odrzucono blokadę '{user.login}': to jedyny aktywny administrator",
        )
        flash("Nie można zablokować jedynego aktywnego administratora.", "error")
        return redirect(url_for("admin.users"))
    set_user_active(user, False)
    log_event("user_block", RESULT_SUCCESS, f"Zablokowano konto '{user.login}'")
    flash(f"Zablokowano konto {user.login}.", "info")
    return redirect(url_for("admin.users"))


@bp.post("/users/<int:user_id>/unblock")
@permission_required("users.block")
def user_unblock(user_id: int):
    user = db.session.get(User, user_id)
    if user is None:
        abort(404)
    set_user_active(user, True)
    log_event("user_unblock", RESULT_SUCCESS, f"Odblokowano konto '{user.login}'")
    flash(f"Odblokowano konto {user.login}.", "success")
    return redirect(url_for("admin.users"))


@bp.post("/users/<int:user_id>/delete")
@permission_required("users.delete")
def user_delete(user_id: int):
    user = db.session.get(User, user_id)
    if user is None:
        abort(404)
    current = get_current_user()
    if current and current.id == user.id:
        log_event("user_delete", RESULT_FAILURE, "Odrzucono próbę usunięcia własnego konta")
        flash("Nie możesz usunąć własnego konta.", "error")
        return redirect(url_for("admin.users"))
    if user.role.name == "Administrator" and count_admins() <= 1:
        log_event(
            "user_delete", RESULT_FAILURE,
            f"Odrzucono usunięcie '{user.login}': to jedyny aktywny administrator",
        )
        flash("Nie można usunąć jedynego aktywnego administratora.", "error")
        return redirect(url_for("admin.users"))
    login = user.login
    role_name = user.role.name
    delete_user(user)
    log_event("user_delete", RESULT_SUCCESS, f"Usunięto użytkownika '{login}' (rola {role_name})")
    flash(f"Usunięto użytkownika {login}.", "info")
    return redirect(url_for("admin.users"))


@bp.post("/users/<int:user_id>/reset")
@permission_required("users.reset_password")
def user_reset(user_id: int):
    user = db.session.get(User, user_id)
    if user is None:
        abort(404)
    result = reset_user_password(user)
    log_event(
        "password_reset_issued", RESULT_SUCCESS,
        f"Wydano jednorazowy kod OTP do resetu hasła użytkownika '{user.login}'",
    )
    return render_template(
        "admin/otp_issued.html",
        user=result.user,
        otp_code=result.otp_code,
        expires_at=result.otp_expires_at,
        purpose="reset",
    )


def _settings_snapshot() -> dict[str, object]:
    return {
        "min_password_length": min_password_length(),
        "entropy_policy_enabled": entropy_policy_enabled(),
        "entropy_min_bits": entropy_min_bits(),
        "password_max_age_days": password_max_age_days(),
        "session_idle_timeout_minutes": session_idle_timeout_minutes(),
        "password_history_size": password_history_size(),
        "login_attempt_limit": login_attempt_limit(),
        "account_lockout_minutes": account_lockout_minutes(),
        "ip_attempt_limit": ip_attempt_limit(),
        "ip_lockout_minutes": ip_lockout_minutes(),
        "captcha_enabled": captcha_enabled(),
    }


@bp.route("/settings", methods=["GET", "POST"])
@permission_required("settings.manage")
def settings():
    form = SettingsForm()
    if not form.is_submitted():
        form.min_password_length.data = min_password_length()
        form.entropy_policy_enabled.data = entropy_policy_enabled()
        form.entropy_min_bits.data = int(entropy_min_bits())
        form.password_max_age_days.data = password_max_age_days()
        form.session_idle_timeout_minutes.data = session_idle_timeout_minutes()
        form.password_history_size.data = password_history_size()
        form.login_attempt_limit.data = login_attempt_limit()
        form.account_lockout_minutes.data = account_lockout_minutes()
        form.ip_attempt_limit.data = ip_attempt_limit()
        form.ip_lockout_minutes.data = ip_lockout_minutes()
        form.captcha_enabled.data = captcha_enabled()

    if form.validate_on_submit():
        before = _settings_snapshot()
        update_policy_settings(
            min_length=form.min_password_length.data,
            entropy_enabled=bool(form.entropy_policy_enabled.data),
            min_bits=float(form.entropy_min_bits.data),
            max_age_days=form.password_max_age_days.data,
            idle_minutes=form.session_idle_timeout_minutes.data,
            history_size=form.password_history_size.data,
        )
        update_bot_defense_settings(
            login_limit=form.login_attempt_limit.data,
            lockout_minutes=form.account_lockout_minutes.data,
            ip_limit=form.ip_attempt_limit.data,
            ip_minutes=form.ip_lockout_minutes.data,
            captcha_on=bool(form.captcha_enabled.data),
        )
        changes = [
            f"{key}: {before[key]} -> {value}"
            for key, value in _settings_snapshot().items()
            if before[key] != value
        ]
        log_event(
            "settings_change", RESULT_SUCCESS,
            "Zmieniono ustawienia: " + "; ".join(changes) if changes
            else "Zapisano ustawienia bez zmian wartości",
        )
        flash("Zapisano ustawienia bezpieczeństwa.", "success")
        return redirect(url_for("admin.settings"))

    return render_template("admin/settings.html", form=form)


@bp.get("/incidents")
@permission_required("security.incidents")
def incidents():
    now = datetime.now(timezone.utc)
    events = CanaryEvent.query.order_by(CanaryEvent.triggered_at.desc()).limit(200).all()
    locked_users = [
        u
        for u in User.query.filter(User.locked_until.isnot(None)).all()
        if _as_utc(u.locked_until) > now
    ]
    locked_ips = [
        r
        for r in IpLoginAttempt.query.filter(IpLoginAttempt.locked_until.isnot(None)).all()
        if _as_utc(r.locked_until) > now
    ]
    return render_template(
        "admin/incidents.html",
        events=events,
        locked_users=locked_users,
        locked_ips=locked_ips,
        now=now,
    )


@bp.post("/users/<int:user_id>/unlock")
@permission_required("users.block")
def user_unlock(user_id: int):
    user = db.session.get(User, user_id)
    if user is None:
        abort(404)
    user.locked_until = None
    user.failed_login_count = 0
    db.session.commit()
    log_event("account_unlocked", RESULT_SUCCESS, f"Zdjęto blokadę prób logowania z konta '{user.login}'")
    flash(f"Odblokowano konto {user.login}.", "success")
    return redirect(url_for("admin.incidents"))


@bp.post("/incidents/ip/<path:ip>/unlock")
@permission_required("security.incidents")
def ip_unlock(ip: str):
    row = IpLoginAttempt.query.filter_by(ip=ip).one_or_none()
    if row is not None:
        row.locked_until = None
        row.failed_count = 0
        db.session.commit()
    log_event("ip_unlocked", RESULT_SUCCESS, f"Zdjęto blokadę adresu IP {ip}")
    flash(f"Odblokowano adres IP {ip}.", "success")
    return redirect(url_for("admin.incidents"))
