from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app import create_app
from app.services.seed import seed_reference_data


def main() -> int:
    app = create_app()
    with app.app_context():
        seed_reference_data(app)
    print("Uprawnienia i role zsynchronizowane.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
