from __future__ import annotations

import argparse
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app import create_app
from app.audit import log_dir, store


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=["show", "modify", "delete", "verify", "backup", "restore"])
    parser.add_argument("seq", nargs="?", type=int)
    args = parser.parse_args()

    app = create_app()
    with app.app_context():
        directory = log_dir()
        path = store.log_path(directory)
        backup = path.with_suffix(".json.bak")
        head = store.head_path(directory)
        head_backup = head.with_suffix(".json.bak")

        if args.command == "show":
            for line in path.read_text(encoding="utf-8").splitlines():
                print(line)
            return 0

        if args.command == "backup":
            shutil.copy2(path, backup)
            shutil.copy2(head, head_backup)
            print(f"Kopia: {backup}")
            return 0

        if args.command == "restore":
            shutil.copy2(backup, path)
            shutil.copy2(head_backup, head)
            print("Przywrócono dziennik z kopii.")
            return 0

        if args.command == "verify":
            result = store.verify_log(directory)
            print(result.summary)
            for issue in result.issues:
                print(f" - [{issue.kind}] {issue.message}")
            return 0 if result.ok else 1

        if args.seq is None:
            parser.error("podaj numer wpisu (seq)")
        needle = f'"seq":{args.seq},'
        lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
        idx = next((i for i, line in enumerate(lines) if needle in line), None)
        if idx is None:
            print(f"Nie znaleziono wpisu seq={args.seq}")
            return 2

        if args.command == "modify":
            import re

            changed = re.sub(r'"user":"[^"]*"', '"user":"nieznany"', lines[idx], count=1)
            lines[idx] = changed
            print(f"Zmieniono pole user wpisu seq={args.seq} (skrót hash pozostał stary).")
        else:  # delete
            removed = lines.pop(idx)
            if removed.rstrip().endswith(",") is False and idx - 1 >= 0 and lines[idx - 1].rstrip().endswith(","):
                lines[idx - 1] = lines[idx - 1].rstrip().rstrip(",") + "\n"
            print(f"Usunięto wpis seq={args.seq} z pliku.")
        path.write_text("".join(lines), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
