# AuthLab (wariant 8)

Flask + SQLite: logowanie, hasła (Argon2id), OTP, RBAC, sesja, TOTP, ochrona przed botami.

## Uruchomienie

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
copy .env.example .env
flask db upgrade
python scripts/bootstrap_admin.py
python scripts/seed_demo_users.py
flask --app app:create_app run
```

Otwórz http://127.0.0.1:5000/login

Skopiuj `.env.example` → `.env` i ustaw `SECRET_KEY`.

## Ochrona przed botami

Limit logowań, blokada konta/IP, CAPTCHA, Cloudflare Turnstile przy zmianie hasła,
honeypot, honeytokeny. Panel: Administracja → Incydenty.

Test: `python scripts/bot_login_simulation.py` (serwer musi działać).

## Dziennik zdarzeń

Zdarzenia zapisuję do `instance/logs/security_log.json` (SHA3-256 w polu `hash`),
alerty (konto-pułapka, 5 nieudanych logowań) idą e-mailem. Panel: Dziennik.

Test: `python -m pytest scripts/test_audit.py`.
