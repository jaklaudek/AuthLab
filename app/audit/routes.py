
from __future__ import annotations

import csv
import io
import json
import re
from datetime import datetime, timezone

from flask import Blueprint, Response, render_template, request

from app.audit import EVENT_TYPES, RESULT_FAILURE, RESULT_SUCCESS, log_dir, log_event
from app.audit import store
from app.rbac.decorators import permission_required

bp = Blueprint("audit", __name__, url_prefix="/admin/audit")

PAGE_SIZE = 50
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
CSV_COLUMNS = ["seq", "timestamp", "user", "ip", "action", "description", "result", "hash"]


def _filters_from(source) -> dict[str, str]:
    def clean(name: str, limit: int = 64) -> str:
        return (source.get(name) or "").strip()[:limit]

    filters = {
        "user": clean("user"),
        "action": clean("action"),
        "result": clean("result"),
        "date_from": clean("date_from", 10),
        "date_to": clean("date_to", 10),
    }
    if filters["action"] not in EVENT_TYPES:
        filters["action"] = ""
    if filters["result"] not in (RESULT_SUCCESS, RESULT_FAILURE):
        filters["result"] = ""
    for key in ("date_from", "date_to"):
        if filters[key] and not _DATE_RE.match(filters[key]):
            filters[key] = ""
    return filters


def _select(filters: dict[str, str]) -> list[dict]:
    entries = store.filter_entries(
        store.iter_entries(log_dir()),
        user=filters["user"],
        action=filters["action"],
        result=filters["result"],
        date_from=filters["date_from"],
        date_to=filters["date_to"],
    )
    entries.reverse()  # najnowsze na górze
    return entries


def _describe_filters(filters: dict[str, str]) -> str:
    active = [f"{k}={v}" for k, v in filters.items() if v]
    return ", ".join(active) if active else "brak filtrów"


def _render(verification=None, **extra):
    filters = _filters_from(request.args if request.method == "GET" else request.form)
    entries = _select(filters)
    try:
        page = max(1, int(request.args.get("page", "1")))
    except ValueError:
        page = 1
    pages = max(1, -(-len(entries) // PAGE_SIZE))
    page = min(page, pages)
    window = entries[(page - 1) * PAGE_SIZE : page * PAGE_SIZE]
    query = {k: v for k, v in filters.items() if v}
    return render_template(
        "admin/audit.html",
        entries=window,
        total=len(entries),
        page=page,
        pages=pages,
        filters=filters,
        query=query,
        event_types=EVENT_TYPES,
        verification=verification,
        algorithm=store.HASH_ALGORITHM,
        **extra,
    )


@bp.get("/")
@permission_required("audit.view")
def index():
    return _render()


@bp.post("/export")
@permission_required("audit.view")
def export():
    filters = _filters_from(request.form)
    fmt = "json" if request.form.get("format") == "json" else "csv"
    entries = list(reversed(_select(filters)))  # chronologicznie
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")

    # eksport też zapisuję w dzienniku
    log_event(
        "log_export", RESULT_SUCCESS,
        f"Eksport dziennika do pliku {fmt.upper()}: {len(entries)} wpisów ({_describe_filters(filters)})",
    )

    if fmt == "json":
        body = json.dumps(entries, ensure_ascii=False, indent=2)
        return Response(
            body,
            mimetype="application/json",
            headers={"Content-Disposition": f'attachment; filename="security_log_{stamp}.json"'},
        )

    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\r\n")
    writer.writerow(CSV_COLUMNS)
    for entry in entries:
        row = []
        for column in CSV_COLUMNS:
            value = str(entry.get(column, ""))
            if value.startswith(_FORMULA_PREFIXES):  # apostrof, żeby Excel nie wykonał formuły
                value = "'" + value
            row.append(value)
        writer.writerow(row)
    return Response(
        "﻿" + buffer.getvalue(),
        mimetype="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="security_log_{stamp}.csv"'},
    )


@bp.post("/verify")
@permission_required("audit.verify")
def verify():
    result = store.verify_log(log_dir())
    if result.ok:
        log_event(
            "log_verify", RESULT_SUCCESS,
            f"Weryfikacja integralności ({store.HASH_ALGORITHM}): dziennik nienaruszony, "
            f"sprawdzono {result.checked} wpisów",
        )
    else:
        details = "; ".join(i.message for i in result.issues[:5])
        log_event(
            "log_verify", RESULT_FAILURE,
            f"Weryfikacja integralności ({store.HASH_ALGORITHM}): WYKRYTO INGERENCJĘ "
            f"({len(result.issues)} problemów): {details}",
        )
    return _render(verification=result)
