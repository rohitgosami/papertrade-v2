# PaperTrade 2.0 — Multi-user simulated paper trading

FastAPI + PostgreSQL application with public registration, per-user portfolios/orders, admin balance controls, and a simulated training market. It does **not** place real orders and does **not** display live NSE/BSE prices.

## Features
- Public email/password registration and login
- Scrypt password hashing and expiring HMAC-signed bearer sessions
- PostgreSQL (Render) or SQLite (local development)
- Separate virtual wallet, holdings, orders and wallet ledger for each user
- ₹10,00,000 initial virtual balance by default
- Admin can set any user's virtual cash and enable/disable accounts
- Simulated prices for 15 training symbols
- Responsive Hindi/English web interface

## Run locally
```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
# Set an admin login before first run (PowerShell examples):
$env:ADMIN_EMAIL="admin@example.com"
$env:ADMIN_PASSWORD="Use-A-Strong-Unique-Password"
$env:SECRET_KEY="replace-with-a-long-random-secret"
uvicorn main:app --reload
```
Open http://127.0.0.1:8000. The first registration receives a normal user role. The admin account is seeded only when both `ADMIN_EMAIL` and `ADMIN_PASSWORD` are configured. If you set them after users already exist, the matching email is promoted to admin at startup.

## Deploy to Render
1. Push the **contents** of this folder to the root of a new GitHub repository (so `main.py`, `requirements.txt`, `render.yaml`, and `static/` are at repository root).
2. In Render choose **New + → Blueprint**, connect the repository, and apply `render.yaml`.
3. When prompted, set `ADMIN_EMAIL` and a strong `ADMIN_PASSWORD`. Keep the generated `SECRET_KEY` private.
4. The Blueprint creates a PostgreSQL database and a Python Web Service. This uses a paid Render database/service plan; check current Render pricing before applying. For a no-cost trial, create a Web Service manually and use SQLite temporarily, but its local disk may be ephemeral and data may be lost on redeploy/restart. Do not use SQLite for a production multi-user deployment.
5. Check `https://YOUR-SERVICE.onrender.com/health`.

### Manual Render Web Service settings
- Runtime: Python 3
- Build command: `pip install -r requirements.txt`
- Start command: `uvicorn main:app --host 0.0.0.0 --port $PORT`
- Environment: `DATABASE_URL` (PostgreSQL connection string), `SECRET_KEY` (long random secret), `ADMIN_EMAIL`, `ADMIN_PASSWORD`, `STARTING_BALANCE=1000000`
- No Publish Directory is used for a Python Web Service.

## Admin
Sign in using `ADMIN_EMAIL` and `ADMIN_PASSWORD` set in Render Environment. Admin tab lists users, virtual cash, and lets admin change the cash balance or disable/enable accounts. Changing a user's cash also resets that user's P&L starting benchmark to the new balance. Existing holdings and order history are not deleted by a balance change.

## Important limitations and production checklist
- Simulated prices are randomly adjusted for demonstration; they are not real quotes, not synchronized to an exchange, and can reset when the server restarts.
- This is an educational simulator, not a broker or investment advice product.
- Before public production use, add email verification, password reset, rate limiting, audit logging, CSRF strategy if moving to cookies, backups, monitoring, and review authentication/security. Use HTTPS (Render provides it).
- Admin password and SECRET_KEY must be strong and private. Never commit secrets to GitHub.
- This starter does not support real trading, derivatives, market depth, or live market data redistribution.
