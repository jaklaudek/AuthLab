from __future__ import annotations

import hmac

from flask import Blueprint, Response, abort, current_app, request

from app.audit import RESULT_FAILURE, log_event
from app.extensions import csrf
from app.security.honeytokens import trigger_canary

bp = Blueprint("security", __name__)


@bp.get("/robots.txt")
def robots_txt():
    body = "User-agent: *\nDisallow: /backup/\nDisallow: /admin-legacy/\n"
    return Response(body, mimetype="text/plain")


@bp.get("/backup/db-export-2024.sql")
def honeytoken_document():
    trigger_canary(
        "honeytoken_document",
        token_name="db-export-2024.sql",
        details=f"Pobranie pliku-pułapki z {request.remote_addr}",
    )
    fake_dump = (
        "-- CANARY-TOKEN: db-export-2024\n"
        "INSERT INTO users (login, password_hash) VALUES "
        "('temp_svc_2024', 'REDACTED');\n"
    )
    return Response(fake_dump, mimetype="application/sql")


@csrf.exempt
@bp.post("/webhook/canarytokens")
def canarytokens_webhook():
    # webhook z Canarytokens: /webhook/canarytokens?secret=...; bez sekretu w konfiguracji jest wyłączony
    expected = current_app.config.get("CANARY_INBOUND_SECRET") or ""
    if not expected:
        abort(404)

    supplied = request.args.get("secret", "") or request.headers.get("X-Webhook-Secret", "")
    if not hmac.compare_digest(supplied.encode(), expected.encode()):
        log_event(
            "access_denied", RESULT_FAILURE,
            "Webhook Canarytokens odrzucony: nieprawidłowy sekret",
            user="canarytokens",
        )
        abort(403)

    payload = request.get_json(silent=True) or {}
    if not isinstance(payload, dict):
        payload = {}
    extra = payload.get("additional_data")
    extra = extra if isinstance(extra, dict) else {}

    memo = str(payload.get("memo") or payload.get("token_name") or "canarytoken")[:120]
    src_ip = str(extra.get("src_ip") or payload.get("src_ip") or "unknown")[:64]
    channel = str(payload.get("channel") or "")[:32]
    useragent = str(extra.get("useragent") or "")[:120]
    details = (
        f"Canarytoken '{memo}' wywołany z {src_ip}"
        + (f" (kanał {channel})" if channel else "")
        + (f", UA: {useragent}" if useragent else "")
    )
    trigger_canary("canarytoken", token_name=memo, details=details)
    return {"status": "accepted"}, 202
