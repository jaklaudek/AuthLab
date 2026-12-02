from __future__ import annotations

import csv
import io
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app import create_app  # noqa: E402
from app.audit import store  # noqa: E402
from app.extensions import db  # noqa: E402
from app.models import Role, User  # noqa: E402
from app.passwords.hashing import hash_password  # noqa: E402
from app.passwords.settings import set_setting  # noqa: E402
from app.security.honeytokens import ensure_honeytoken_account  # noqa: E402
from app.services.seed import seed_reference_data  # noqa: E402

PASSWORD = "DemoPass12-test-pw"


def make_config(tmp_path: Path):
    class TestConfig:
        TESTING = True
        SECRET_KEY = "test"
        SQLALCHEMY_TRACK_MODIFICATIONS = False
        SQLALCHEMY_DATABASE_URI = f"sqlite:///{(tmp_path / 'test.db').as_posix()}"
        WTF_CSRF_ENABLED = False
        AUDIT_LOG_DIR = str(tmp_path / "logs")
        ALERT_OUTBOX_DIR = str(tmp_path / "outbox")
        ALERT_EMAIL_TO = "soc@example.test"
        ALERT_EMAIL_FROM = "authlab@example.test"
        SMTP_HOST = ""
        CANARY_INBOUND_SECRET = "s3cret"
        CANARY_WEBHOOK_URL = ""
        DEFAULT_MIN_PASSWORD_LENGTH = 12
        DEFAULT_ENTROPY_POLICY_ENABLED = False
        DEFAULT_ENTROPY_MIN_BITS = 60
        DEFAULT_PASSWORD_MAX_AGE_DAYS = 90
        DEFAULT_SESSION_IDLE_TIMEOUT_MINUTES = 15
        DEFAULT_PASSWORD_HISTORY_SIZE = 5
        DEFAULT_LOGIN_ATTEMPT_LIMIT = 5
        DEFAULT_ACCOUNT_LOCKOUT_MINUTES = 15
        DEFAULT_IP_ATTEMPT_LIMIT = 200
        DEFAULT_IP_LOCKOUT_MINUTES = 15
        DEFAULT_CAPTCHA_ENABLED = False
        TURNSTILE_SITE_KEY = "x"
        TURNSTILE_SECRET_KEY = "x"
        ADMIN_LOGIN = "ADMIN"
        APP_DISPLAY_NAME = "AuthLabTest"
        LOGIN_ERROR_MESSAGE = "Login lub hasło niepoprawne"

    return TestConfig


@pytest.fixture()
def app(tmp_path):
    app = create_app(make_config(tmp_path))
    with app.app_context():
        db.create_all()
        seed_reference_data(app)
        set_setting("captcha_enabled", "false")
        for login, role_name in (
            ("ADMIN", "Administrator"),
            ("pracownik1", "Pracownik"),
            ("gosc1", "Gość"),
        ):
            role = Role.query.filter_by(name=role_name).one()
            db.session.add(
                User(
                    login=login,
                    display_name=login,
                    password_hash=hash_password(PASSWORD),
                    role=role,
                    must_change_password=False,
                    is_active=True,
                )
            )
        db.session.commit()
        ensure_honeytoken_account()
    yield app


@pytest.fixture()
def client(app):
    return app.test_client()


@pytest.fixture()
def log_directory(app):
    return Path(app.config["AUDIT_LOG_DIR"])


def do_login(client, login="ADMIN", password=PASSWORD):
    return client.post(
        "/login",
        data={"login": login, "password": password},
        follow_redirects=False,
    )


@pytest.fixture()
def admin_client(client):
    resp = do_login(client)
    assert resp.status_code == 302
    return client




def entries(directory):
    return list(store.iter_entries(directory))


def actions(directory):
    return [e["action"] for e in entries(directory)]


def test_entry_format_and_sha3(client, log_directory):
    do_login(client)
    first = entries(log_directory)[0]
    assert set(first) == {"seq", "timestamp", "user", "ip", "action", "description", "result", "hash"}
    assert first["action"] == "login_success"
    assert first["user"] == "ADMIN"
    assert first["result"] == "success"
    assert first["timestamp"].endswith("+00:00")  # UTC
    assert len(first["hash"]) == 64
    assert store.compute_hash(first) == first["hash"]
    # sprawdzam, że plik to poprawny JSON
    data = json.loads(store.log_path(log_directory).read_text(encoding="utf-8"))
    assert isinstance(data, list) and data[0]["hash"] == first["hash"]


def test_no_passwords_in_log(client, log_directory):
    do_login(client, "ADMIN", "BardzoTajneHaslo-123!")
    raw = store.log_path(log_directory).read_text(encoding="utf-8")
    assert "BardzoTajneHaslo" not in raw


def test_core_events_are_logged(admin_client, log_directory, app):
    app.test_client().post("/login", data={"login": "pracownik1", "password": "zle-haslo-xxxx"})
    admin_client.get("/admin/users")
    admin_client.post("/admin/users/new", data={"login": "nowy1", "display_name": "N", "role": "Gość"})
    from app.models import User

    with app.app_context():
        uid = User.query.filter_by(login="nowy1").one().id
    admin_client.post(f"/admin/users/{uid}/edit", data={"display_name": "N", "role": "Pracownik", "is_active": "y"})
    admin_client.post(f"/admin/users/{uid}/block")
    admin_client.post(f"/admin/users/{uid}/unblock")
    admin_client.post(f"/admin/users/{uid}/delete")
    admin_client.post("/logout")
    got = set(actions(log_directory))
    for expected in (
        "login_success", "login_failure", "user_create", "role_change",
        "user_block", "user_unblock", "user_delete", "logout",
    ):
        assert expected in got, expected


def test_access_denied_logged(client, log_directory):
    do_login(client, "gosc1")
    assert client.get("/admin/users").status_code == 403
    assert client.get("/admin/audit/").status_code == 403
    denied = [e for e in entries(log_directory) if e["action"] == "access_denied"]
    assert len(denied) == 2
    assert denied[0]["user"] == "gosc1" and denied[0]["result"] == "failure"


def test_settings_change_logged(admin_client, log_directory):
    data = {
        "min_password_length": 14, "entropy_min_bits": 60, "password_max_age_days": 90,
        "session_idle_timeout_minutes": 15, "password_history_size": 5,
        "login_attempt_limit": 5, "account_lockout_minutes": 15,
        "ip_attempt_limit": 20, "ip_lockout_minutes": 15,
    }
    resp = admin_client.post("/admin/settings", data=data)
    assert resp.status_code == 302, resp.get_data(as_text=True)[-1500:]
    entry = [e for e in entries(log_directory) if e["action"] == "settings_change"][-1]
    assert "min_password_length: 12 -> 14" in entry["description"]


def test_log_injection_is_neutralised(client, log_directory):
    evil = 'x\n{"seq":999,"action":"login_success","user":"ADMIN"}\r\n'
    client.post("/login", data={"login": evil, "password": "abc"})
    path = store.log_path(log_directory)
    lines = [l for l in path.read_text(encoding="utf-8").splitlines() if l.strip() not in ("[", "]")]
    assert len(lines) == 1  # jeden wpis = jedna linia
    entry = entries(log_directory)[0]
    assert "\n" not in entry["user"] and "\r" not in entry["user"]
    assert "\\n" in entry["user"]
    assert store.verify_log(log_directory).ok


def _populate(client):
    for i in range(6):
        do_login(client, f"u{i}", "zle")


def test_verify_untouched(client, log_directory):
    _populate(client)
    result = store.verify_log(log_directory)
    assert result.ok and result.checked == 6


def test_verify_detects_modification(client, log_directory):
    _populate(client)
    path = store.log_path(log_directory)
    text = path.read_text(encoding="utf-8").replace('"user":"u2"', '"user":"admin"')
    path.write_text(text, encoding="utf-8")
    result = store.verify_log(log_directory)
    assert not result.ok
    issue = result.issues[0]
    assert issue.kind == "hash_mismatch" and issue.seq == 3


def test_verify_detects_middle_deletion(client, log_directory):
    _populate(client)
    path = store.log_path(log_directory)
    lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
    del lines[3]  # [ , e1, e2, e3, ...  -> usuwa seq=3
    path.write_text("".join(lines), encoding="utf-8")
    result = store.verify_log(log_directory)
    assert not result.ok
    assert any(i.kind == "missing_entries" and "seq=3" in i.message for i in result.issues)


def test_verify_detects_tail_deletion(client, log_directory):
    _populate(client)
    path = store.log_path(log_directory)
    lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
    # usuwam ostatni wpis ręcznie
    removed = lines.pop(-2)
    lines[-2] = lines[-2].rstrip().rstrip(",") + "\n"
    path.write_text("".join(lines), encoding="utf-8")
    assert json.loads(removed.rstrip().rstrip(","))["seq"] == 6
    result = store.verify_log(log_directory)
    assert not result.ok
    assert any(i.kind == "tail_truncated" for i in result.issues)


def test_verify_detects_corrupted_line(client, log_directory):
    _populate(client)
    path = store.log_path(log_directory)
    lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
    lines[2] = "to nie jest json\n"
    path.write_text("".join(lines), encoding="utf-8")
    result = store.verify_log(log_directory)
    assert not result.ok
    kinds = {i.kind for i in result.issues}
    assert "corrupted_line" in kinds and "missing_entries" in kinds


def test_verify_detects_whole_file_deletion(client, log_directory):
    _populate(client)
    store.log_path(log_directory).unlink()
    assert not store.verify_log(log_directory).ok


def test_append_after_crlf_edit_keeps_valid_json(client, log_directory):
    _populate(client)
    path = store.log_path(log_directory)
    path.write_bytes(path.read_bytes().replace(b"\n", b"\r\n"))  # np. edycja w Notatniku
    assert store.verify_log(log_directory).ok
    do_login(client, "x", "y")
    json.loads(path.read_text(encoding="utf-8"))
    assert store.verify_log(log_directory).ok


def test_no_routes_to_modify_log(app):
    for rule in app.url_map.iter_rules():
        if rule.rule.startswith("/admin/audit"):
            assert rule.methods <= {"GET", "POST", "HEAD", "OPTIONS"}
            assert "delete" not in rule.rule and "edit" not in rule.rule and "clear" not in rule.rule
    assert not hasattr(store, "delete_entry") and not hasattr(store, "update_entry")


def test_viewer_filters(admin_client, app, log_directory):
    app.test_client().post("/login", data={"login": "pracownik1", "password": "zle"})
    page = admin_client.get("/admin/audit/?user=pracownik1&action=login_failure")
    html = page.get_data(as_text=True)
    assert page.status_code == 200
    assert "login_failure" in html and "pracownik1" in html
    assert "login_success" not in html.split("<tbody>")[1]
    future = admin_client.get("/admin/audit/?date_from=2999-01-01").get_data(as_text=True)
    assert "Brak wpisów" in future


def test_export_csv_and_json_are_logged(admin_client, log_directory):
    resp = admin_client.post("/admin/audit/export", data={"format": "csv"})
    assert resp.status_code == 200
    assert "attachment" in resp.headers["Content-Disposition"]
    rows = list(csv.reader(io.StringIO(resp.get_data(as_text=True).lstrip("﻿"))))
    assert rows[0] == ["seq", "timestamp", "user", "ip", "action", "description", "result", "hash"]
    assert rows[1][4] == "login_success"

    resp = admin_client.post("/admin/audit/export", data={"format": "json", "action": "login_success"})
    data = json.loads(resp.get_data(as_text=True))
    assert data and all(e["action"] == "login_success" for e in data)
    assert [e for e in entries(log_directory) if e["action"] == "log_export"].__len__() == 2


def test_csv_formula_injection_escaped(app, admin_client, log_directory):
    app.test_client().post("/login", data={"login": "=HYPERLINK(\"http://x\")", "password": "a"})
    resp = admin_client.post("/admin/audit/export", data={"format": "csv"})
    assert "'=HYPERLINK" in resp.get_data(as_text=True)


def test_verify_endpoint_before_and_after_tamper(admin_client, log_directory):
    resp = admin_client.post("/admin/audit/verify")
    assert "Dziennik nienaruszony" in resp.get_data(as_text=True)

    path = store.log_path(log_directory)
    path.write_text(path.read_text(encoding="utf-8").replace('"result":"success"', '"result":"failure"', 1), encoding="utf-8")
    resp = admin_client.post("/admin/audit/verify")
    html = resp.get_data(as_text=True)
    assert "Wykryto ingerencję" in html and "hash_mismatch" in html and "seq=1" in html
    verify_entries = [e for e in entries(log_directory) if e["action"] == "log_verify"]
    assert [e["result"] for e in verify_entries] == ["success", "failure"]


def test_only_admin_can_verify_or_view(client):
    do_login(client, "pracownik1")
    assert client.get("/admin/audit/").status_code == 403
    assert client.post("/admin/audit/verify").status_code == 403
    assert client.post("/admin/audit/export", data={"format": "csv"}).status_code == 403


def outbox(app):
    from pathlib import Path

    folder = Path(app.config["ALERT_OUTBOX_DIR"])
    return sorted(folder.glob("*.eml")) if folder.exists() else []


def test_honeytoken_login_raises_email_alert(client, app, log_directory):
    client.post("/login", data={"login": "svc-backup-sync", "password": "cokolwiek"})
    got = entries(log_directory)
    assert [e["action"] for e in got if e["action"] in ("honeytoken_login", "alert", "alert_delivery")] == [
        "honeytoken_login", "alert", "alert_delivery",
    ]
    alert = [e for e in got if e["action"] == "alert"][0]
    assert alert["description"].startswith("[R2_HONEYTOKEN_LOGIN]")
    mails = outbox(app)
    assert len(mails) == 1
    body = mails[0].read_text(encoding="utf-8")
    assert "soc@example.test" in body and "R2_HONEYTOKEN_LOGIN" in body and "svc-backup-sync" in body


def test_every_honeytoken_attempt_alerts(client, app):
    for _ in range(3):
        client.post("/login", data={"login": "svc-backup-sync", "password": "x"})
    assert len(outbox(app)) == 3


def test_brute_force_rule_fires_at_5_and_once(client, app, log_directory):
    for i in range(4):
        client.post("/login", data={"login": "pracownik1", "password": f"zle{i}"})
    assert [e for e in entries(log_directory) if e["action"] == "alert"] == []
    client.post("/login", data={"login": "pracownik1", "password": "zle5"})
    alerts = [e for e in entries(log_directory) if e["action"] == "alert"]
    assert len(alerts) == 1 and alerts[0]["description"].startswith("[R1_BRUTE_FORCE_ACCOUNT]")
    assert "account_locked" in actions(log_directory)
    assert len(outbox(app)) == 1
    # po blokadzie kolejne próby to login_blocked i bez nowego alertu
    client.post("/login", data={"login": "pracownik1", "password": "zle6"})
    assert "login_blocked" in actions(log_directory)
    assert len([e for e in entries(log_directory) if e["action"] == "alert"]) == 1


def test_brute_force_different_accounts_do_not_alert(client, log_directory):
    for i in range(6):
        client.post("/login", data={"login": f"inny{i}", "password": "zle"})
    assert not [e for e in entries(log_directory) if e["action"] == "alert"]


def test_alert_records_are_hash_protected(client, log_directory):
    client.post("/login", data={"login": "svc-backup-sync", "password": "x"})
    assert store.verify_log(log_directory).ok


def test_canarytokens_webhook(client, app, log_directory):
    payload = {
        "memo": "Dokument HR - plan zwolnien",
        "channel": "HTTP",
        "additional_data": {"src_ip": "203.0.113.9", "useragent": "curl/8"},
    }
    assert client.post("/webhook/canarytokens", json=payload).status_code == 403
    assert client.post("/webhook/canarytokens?secret=zle", json=payload).status_code == 403
    resp = client.post("/webhook/canarytokens?secret=s3cret", json=payload)
    assert resp.status_code == 202
    got = entries(log_directory)
    assert "canarytoken_webhook" in [e["action"] for e in got]
    alert = [e for e in got if e["action"] == "alert"][0]
    assert "R3_CANARYTOKEN_WEBHOOK" in alert["description"] and "203.0.113.9" in alert["description"]
    assert len(outbox(app)) == 1


def test_webhook_disabled_without_secret(app, client):
    app.config["CANARY_INBOUND_SECRET"] = ""
    assert client.post("/webhook/canarytokens?secret=", json={}).status_code == 404


def test_ip_lock_and_blocked_attempts_logged(app, log_directory):
    from app.passwords.settings import set_setting

    with app.app_context():
        set_setting("ip_attempt_limit", "3")
    c = app.test_client()
    for i in range(3):
        c.post("/login", data={"login": f"a{i}", "password": "x"})
    c.post("/login", data={"login": "a9", "password": "x"})
    got = actions(log_directory)
    assert "ip_locked" in got and "login_blocked" in got


def test_session_timeout_logged(admin_client, log_directory):
    with admin_client.session_transaction() as sess:
        sess["last_activity"] = "2000-01-01T00:00:00+00:00"
    admin_client.get("/dashboard")
    entry = [e for e in entries(log_directory) if e["action"] == "session_timeout"][0]
    assert entry["user"] == "ADMIN"


def test_csrf_failure_logged(app, log_directory):
    app.config["WTF_CSRF_ENABLED"] = True
    c = app.test_client()
    assert c.post("/login", data={"login": "a", "password": "b"}).status_code == 400
    assert "access_denied" in actions(log_directory)


def test_honeytoken_otp_attempt_alerts(client, app, log_directory):
    client.post("/login/otp", data={"login": "svc-backup-sync", "code": "12345678"})
    assert "honeytoken_login" in actions(log_directory)
    assert any(e["action"] == "alert" for e in entries(log_directory))


def test_password_change_events(admin_client, log_directory):
    bad = {"current_password": "zle", "new_password": "NowE-haslo-12345!", "confirm_password": "NowE-haslo-12345!", "cf-turnstile-response": "t"}
    admin_client.post("/password/change", data=bad)
    good = dict(bad, current_password=PASSWORD)
    admin_client.post("/password/change", data=good)
    res = [e["result"] for e in entries(log_directory) if e["action"] == "password_change"]
    assert res == ["failure", "success"]
    assert "NowE-haslo" not in store.log_path(log_directory).read_text(encoding="utf-8")
