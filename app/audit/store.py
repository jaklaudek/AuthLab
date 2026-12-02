from __future__ import annotations

import hashlib
import json
import os
import re
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Iterator

HASH_ALGORITHM = "SHA3-256"
LOG_FILENAME = "security_log.json"
HEAD_FILENAME = "security_log.head.json"

RESULT_SUCCESS = "success"
RESULT_FAILURE = "failure"

ENTRY_FIELDS = ("seq", "timestamp", "user", "ip", "action", "description", "result")
REQUIRED_FIELDS = set(ENTRY_FIELDS) | {"hash"}

_TAIL_READ_BYTES = 1024 * 1024
_lock = threading.RLock()

_ESCAPES = {"\r": "\\r", "\n": "\\n", "\t": "\\t"}
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")


def sanitize(value: Any, max_len: int = 500) -> str:
    # znaki sterujące zamieniam na widoczne sekwencje, żeby nie dało się podrobić wpisu
    text = "" if value is None else str(value)

    def _repl(match: re.Match[str]) -> str:
        ch = match.group(0)
        return _ESCAPES.get(ch, f"\\x{ord(ch):02x}" if ord(ch) < 256 else f"\\u{ord(ch):04x}")

    text = _CONTROL_RE.sub(_repl, text)
    if len(text) > max_len:
        text = text[: max_len - 1] + "…"
    return text


def canonical_bytes(entry: dict[str, Any]) -> bytes:
    payload = {k: v for k, v in entry.items() if k != "hash"}
    return json.dumps(
        payload, sort_keys=True, ensure_ascii=False, separators=(",", ":")
    ).encode("utf-8")


def compute_hash(entry: dict[str, Any]) -> str:
    return hashlib.sha3_256(canonical_bytes(entry)).hexdigest()


def log_path(directory: str | os.PathLike[str]) -> Path:
    return Path(directory) / LOG_FILENAME


def head_path(directory: str | os.PathLike[str]) -> Path:
    return Path(directory) / HEAD_FILENAME


def utc_timestamp() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def _parse_line(raw: str) -> dict[str, Any] | None:
    line = raw.strip()
    if line.endswith(","):
        line = line[:-1]
    if not line or line in ("[", "]"):
        return None
    try:
        data = json.loads(line)
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


def iter_entries(directory: str | os.PathLike[str]) -> Iterator[dict[str, Any]]:
    path = log_path(directory)
    if not path.exists():
        return
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for raw in handle:
            entry = _parse_line(raw)
            if entry is not None:
                yield entry


def recent_entries(
    directory: str | os.PathLike[str], max_bytes: int = _TAIL_READ_BYTES
) -> list[dict[str, Any]]:
    path = log_path(directory)
    if not path.exists():
        return []
    with path.open("rb") as handle:
        handle.seek(0, os.SEEK_END)
        size = handle.tell()
        start = max(0, size - max_bytes)
        handle.seek(start)
        chunk = handle.read()
    lines = chunk.decode("utf-8", errors="replace").splitlines()
    if start > 0 and lines:
        lines = lines[1:]
    entries = [e for e in (_parse_line(line) for line in lines) if e is not None]
    entries.reverse()
    return entries


def read_head(directory: str | os.PathLike[str]) -> dict[str, Any] | None:
    path = head_path(directory)
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"corrupted": True}
    return data if isinstance(data, dict) else {"corrupted": True}


def _last_entry(directory: str | os.PathLike[str]) -> dict[str, Any] | None:
    tail = recent_entries(directory, max_bytes=64 * 1024)
    return tail[0] if tail else None


def _write_head(directory: str | os.PathLike[str], seq: int, digest: str) -> None:
    target = head_path(directory)
    tmp = target.with_suffix(".tmp")
    tmp.write_text(
        json.dumps({"seq": seq, "hash": digest, "algorithm": HASH_ALGORITHM}),
        encoding="utf-8",
    )
    os.replace(tmp, target)


def append_entry(
    directory: str | os.PathLike[str],
    *,
    user: str,
    ip: str,
    action: str,
    description: str,
    result: str,
) -> dict[str, Any]:
    # jedyna operacja zapisu: dopisuję na końcu, nic nie edytuję ani nie usuwam
    Path(directory).mkdir(parents=True, exist_ok=True)
    path = log_path(directory)

    with _lock:
        head = read_head(directory)
        if head and isinstance(head.get("seq"), int):
            next_seq = head["seq"] + 1
        else:
            last = _last_entry(directory)
            next_seq = (int(last["seq"]) + 1) if last and isinstance(last.get("seq"), int) else 1

        entry: dict[str, Any] = {
            "seq": next_seq,
            "timestamp": utc_timestamp(),
            "user": sanitize(user, 80),
            "ip": sanitize(ip, 64),
            "action": sanitize(action, 64),
            "description": sanitize(description, 500),
            "result": result,
        }
        entry["hash"] = compute_hash(entry)
        line = json.dumps(entry, ensure_ascii=False, sort_keys=True, separators=(",", ":"))

        mode = "r+b" if path.exists() else "w+b"
        with path.open(mode) as handle:
            handle.seek(0, os.SEEK_END)
            size = handle.tell()
            prefix = b""
            if size == 0:
                handle.write(b"[\n")
            else:
                window = min(size, 64)
                handle.seek(size - window)
                tail = handle.read(window)
                stripped = tail.rstrip()
                if stripped.endswith(b"]"):
                    # cofam się przed zamykający "]" i dopisuję kolejny element tablicy
                    body = stripped[:-1].rstrip()
                    handle.seek(size - window + len(body))
                    handle.truncate()
                    prefix = b"\n" if body.endswith(b"[") else b",\n"
                else:
                    handle.seek(0, os.SEEK_END)
                    prefix = b",\n"
            handle.write(prefix + line.encode("utf-8") + b"\n]\n")
            handle.flush()
            os.fsync(handle.fileno())

        _write_head(directory, next_seq, entry["hash"])
    return entry


@dataclass
class Issue:
    kind: str
    message: str
    seq: int | None = None
    line: int | None = None


@dataclass
class VerificationResult:
    ok: bool
    checked: int
    issues: list[Issue] = field(default_factory=list)
    verified_at: str = ""
    algorithm: str = HASH_ALGORITHM

    @property
    def summary(self) -> str:
        if self.ok:
            return f"Dziennik nienaruszony ({self.checked} wpisów sprawdzonych)."
        return f"Wykryto ingerencję w dziennik ({len(self.issues)} problemów)."


def verify_log(directory: str | os.PathLike[str]) -> VerificationResult:
    issues: list[Issue] = []
    path = log_path(directory)
    checked = 0
    prev_seq: int | None = None
    last_seq: int | None = None
    last_hash: str | None = None

    with _lock:
        head = read_head(directory)
        if not path.exists():
            if head and head.get("seq"):
                issues.append(
                    Issue(
                        "log_missing",
                        f"Brak pliku dziennika, a zapisano {head['seq']} wpisów "
                        "(usunięto cały dziennik).",
                    )
                )
            return VerificationResult(
                ok=not issues, checked=0, issues=issues, verified_at=utc_timestamp()
            )

        with path.open("r", encoding="utf-8", errors="replace") as handle:
            for line_no, raw in enumerate(handle, start=1):
                stripped = raw.strip()
                if not stripped or stripped in ("[", "]"):
                    continue
                body = stripped[:-1] if stripped.endswith(",") else stripped
                try:
                    entry = json.loads(body)
                except ValueError:
                    issues.append(
                        Issue(
                            "corrupted_line",
                            f"Linia {line_no} nie jest poprawnym wpisem JSON.",
                            line=line_no,
                        )
                    )
                    continue
                if not isinstance(entry, dict) or not REQUIRED_FIELDS <= entry.keys():
                    issues.append(
                        Issue(
                            "malformed_entry",
                            f"Linia {line_no}: brak wymaganych pól wpisu.",
                            seq=entry.get("seq") if isinstance(entry, dict) else None,
                            line=line_no,
                        )
                    )
                    continue

                checked += 1
                seq = entry["seq"]
                if not isinstance(seq, int):
                    issues.append(
                        Issue("malformed_entry", f"Linia {line_no}: niepoprawny numer seq.", line=line_no)
                    )
                    continue

                # zmiana treści: skrót nie zgadza się z zapisanym
                if compute_hash(entry) != entry["hash"]:
                    issues.append(
                        Issue(
                            "hash_mismatch",
                            f"Wpis seq={seq} (linia {line_no}) został zmodyfikowany: "
                            "skrót SHA3-256 nie zgadza się z treścią.",
                            seq=seq,
                            line=line_no,
                        )
                    )

                # usunięcie: luka w numeracji seq
                if prev_seq is None:
                    if seq != 1:
                        issues.append(
                            Issue(
                                "missing_entries",
                                f"Brakuje wpisów seq=1..{seq - 1} na początku dziennika.",
                                seq=seq,
                                line=line_no,
                            )
                        )
                elif seq > prev_seq + 1:
                    gap = (
                        f"seq={prev_seq + 1}"
                        if seq == prev_seq + 2
                        else f"seq={prev_seq + 1}..{seq - 1}"
                    )
                    issues.append(
                        Issue(
                            "missing_entries",
                            f"Usunięto wpis(y) {gap} (przed wpisem seq={seq}, linia {line_no}).",
                            seq=prev_seq + 1,
                            line=line_no,
                        )
                    )
                elif seq <= prev_seq:
                    issues.append(
                        Issue(
                            "out_of_order",
                            f"Wpis seq={seq} (linia {line_no}) jest zduplikowany lub w złej kolejności.",
                            seq=seq,
                            line=line_no,
                        )
                    )
                prev_seq = seq
                last_seq = seq
                last_hash = entry["hash"]

    # obcięcie końca dziennika wykrywam porównaniem z plikiem head
    if head and head.get("corrupted"):
        issues.append(Issue("head_corrupted", "Plik kontrolny (head) jest uszkodzony."))
    elif head and isinstance(head.get("seq"), int):
        if last_seq is None or last_seq < head["seq"]:
            first = (last_seq or 0) + 1
            span = f"seq={first}" if first == head["seq"] else f"seq={first}..{head['seq']}"
            issues.append(
                Issue(
                    "tail_truncated",
                    f"Usunięto końcowe wpisy {span} (dziennik jest krótszy niż zapisano w pliku kontrolnym).",
                    seq=first,
                )
            )
        elif last_seq == head["seq"] and last_hash != head.get("hash"):
            issues.append(
                Issue(
                    "last_entry_replaced",
                    f"Ostatni wpis seq={last_seq} różni się od zapisanego w pliku kontrolnym.",
                    seq=last_seq,
                )
            )
        elif last_seq > head["seq"]:
            issues.append(
                Issue(
                    "head_outdated",
                    "Dziennik zawiera wpisy nowsze niż plik kontrolny (head).",
                    seq=last_seq,
                )
            )
    elif head is None and checked > 0:
        issues.append(
            Issue("head_missing", "Brak pliku kontrolnego (head) — nie można wykryć obcięcia dziennika.")
        )

    return VerificationResult(
        ok=not issues, checked=checked, issues=issues, verified_at=utc_timestamp()
    )


def filter_entries(
    entries: Iterable[dict[str, Any]],
    *,
    user: str | None = None,
    action: str | None = None,
    result: str | None = None,
    date_from: str | None = None,
    date_to: str | None = None,
) -> list[dict[str, Any]]:
    user_q = (user or "").strip().casefold()
    out = []
    for e in entries:
        if user_q and user_q not in str(e.get("user", "")).casefold():
            continue
        if action and e.get("action") != action:
            continue
        if result and e.get("result") != result:
            continue
        day = str(e.get("timestamp", ""))[:10]
        if date_from and day < date_from:
            continue
        if date_to and day > date_to:
            continue
        out.append(e)
    return out
