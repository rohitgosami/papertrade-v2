import os, hmac, hashlib, secrets, json, time, random
from datetime import datetime, timedelta, timezone
from decimal import Decimal, ROUND_HALF_UP
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, Depends, HTTPException, Header
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import create_engine, String, Integer, Float, Boolean, DateTime, ForeignKey, Text, select, func
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship, sessionmaker, Session

BASE = Path(__file__).resolve().parent
DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./papertrade.db")
if DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = DATABASE_URL.replace("postgres://", "postgresql+psycopg://", 1)
elif DATABASE_URL.startswith("postgresql://") and "+psycopg" not in DATABASE_URL:
    DATABASE_URL = DATABASE_URL.replace("postgresql://", "postgresql+psycopg://", 1)
connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}
engine = create_engine(DATABASE_URL, connect_args=connect_args, pool_pre_ping=True)
SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
SECRET_KEY = os.getenv("SECRET_KEY", "CHANGE-ME-BEFORE-PRODUCTION-" + secrets.token_urlsafe(32))
TOKEN_HOURS = int(os.getenv("TOKEN_HOURS", "72"))
STARTING_BALANCE = float(os.getenv("STARTING_BALANCE", "1000000"))
ADMIN_EMAIL = os.getenv("ADMIN_EMAIL", "").strip().lower()
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "")

class Base(DeclarativeBase): pass

class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(100))
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(512))
    role: Mapped[str] = mapped_column(String(20), default="user")
    cash: Mapped[float] = mapped_column(Float, default=STARTING_BALANCE)
    starting_balance: Mapped[float] = mapped_column(Float, default=STARTING_BALANCE)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=lambda: datetime.now(timezone.utc))

class Holding(Base):
    __tablename__ = "holdings"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    symbol: Mapped[str] = mapped_column(String(30), index=True)
    quantity: Mapped[int] = mapped_column(Integer, default=0)
    avg_price: Mapped[float] = mapped_column(Float, default=0)

class TradeOrder(Base):
    __tablename__ = "orders"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    symbol: Mapped[str] = mapped_column(String(30))
    side: Mapped[str] = mapped_column(String(4))
    quantity: Mapped[int] = mapped_column(Integer)
    price: Mapped[float] = mapped_column(Float)
    total: Mapped[float] = mapped_column(Float)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=lambda: datetime.now(timezone.utc))

class WalletEntry(Base):
    __tablename__ = "wallet_entries"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    amount: Mapped[float] = mapped_column(Float)
    balance_after: Mapped[float] = mapped_column(Float)
    note: Mapped[str] = mapped_column(String(255))
    created_at: Mapped[datetime] = mapped_column(DateTime, default=lambda: datetime.now(timezone.utc))

Base.metadata.create_all(engine)

# Passwords use scrypt; tokens are HMAC-signed and expire.
def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)
    return salt.hex() + "$" + digest.hex()

def verify_password(password: str, stored: str) -> bool:
    try:
        salt_hex, digest_hex = stored.split("$", 1)
        digest = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt_hex), n=2**14, r=8, p=1)
        return hmac.compare_digest(digest.hex(), digest_hex)
    except Exception:
        return False

def make_token(user_id: int) -> str:
    payload = json.dumps({"sub": user_id, "exp": int(time.time()) + TOKEN_HOURS * 3600}, separators=(",", ":")).encode()
    body = secrets.base64.urlsafe_b64encode(payload).rstrip(b"=") if False else __import__('base64').urlsafe_b64encode(payload).rstrip(b"=")
    sig = hmac.new(SECRET_KEY.encode(), body, hashlib.sha256).digest()
    return body.decode() + "." + __import__('base64').urlsafe_b64encode(sig).rstrip(b"=").decode()

def read_token(token: str) -> int:
    import base64
    try:
        body, sig = token.split(".", 1)
        expected = hmac.new(SECRET_KEY.encode(), body.encode(), hashlib.sha256).digest()
        actual = base64.urlsafe_b64decode(sig + "=" * (-len(sig) % 4))
        if not hmac.compare_digest(expected, actual): raise ValueError()
        payload = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
        if payload["exp"] < time.time(): raise ValueError()
        return int(payload["sub"])
    except Exception:
        raise HTTPException(401, "Login session expired. Please login again.")

def get_db():
    db = SessionLocal()
    try: yield db
    finally: db.close()

def current_user(authorization: Optional[str] = Header(default=None), db: Session = Depends(get_db)) -> User:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(401, "Please login first.")
    uid = read_token(authorization.split(" ", 1)[1])
    user = db.get(User, uid)
    if not user or not user.is_active: raise HTTPException(401, "Account unavailable.")
    return user

def admin_user(user: User = Depends(current_user)) -> User:
    if user.role != "admin": raise HTTPException(403, "Admin access required.")
    return user

# Simulated market: fictional training prices, NOT exchange quotes.
STOCKS = {
    "RELIANCE": ("Reliance Industries", 2890.0), "TCS": ("Tata Consultancy Services", 3910.0),
    "INFY": ("Infosys", 1700.0), "HDFCBANK": ("HDFC Bank", 1650.0),
    "ICICIBANK": ("ICICI Bank", 1200.0), "SBIN": ("State Bank of India", 800.0),
    "ITC": ("ITC Limited", 430.0), "LT": ("Larsen & Toubro", 3600.0),
    "WIPRO": ("Wipro", 480.0), "TATASTEEL": ("Tata Steel", 150.0),
    "BHARTIARTL": ("Bharti Airtel", 1580.0), "AXISBANK": ("Axis Bank", 1120.0),
    "MARUTI": ("Maruti Suzuki", 12400.0), "TATAMOTORS": ("Tata Motors", 720.0),
    "HINDUNILVR": ("Hindustan Unilever", 2450.0),
}
_market = {s: {"price": p, "prev_close": p, "updated": time.time()} for s, (_, p) in STOCKS.items()}

def market_snapshot():
    now = time.time()
    # Move prices gently at each API poll; keep within sensible positive bounds.
    for sym, item in _market.items():
        if now - item["updated"] >= 2:
            item["price"] = max(1.0, item["price"] * (1 + random.uniform(-0.0018, 0.0018)))
            item["updated"] = now
    return [{"symbol": s, "name": STOCKS[s][0], "price": round(v["price"], 2),
             "prev_close": round(v["prev_close"], 2),
             "change_pct": round((v["price"] / v["prev_close"] - 1) * 100, 2)} for s, v in _market.items()]

def money(v: float) -> float: return round(float(v) + 1e-9, 2)

def user_summary(db: Session, user: User):
    holdings = db.scalars(select(Holding).where(Holding.user_id == user.id, Holding.quantity > 0)).all()
    prices = {x["symbol"]: x["price"] for x in market_snapshot()}
    rows, invested, market_value = [], 0.0, 0.0
    for h in holdings:
        p = prices.get(h.symbol, h.avg_price)
        cost = h.quantity * h.avg_price; value = h.quantity * p; pnl = value - cost
        invested += cost; market_value += value
        rows.append({"symbol": h.symbol, "name": STOCKS.get(h.symbol, (h.symbol, 0))[0], "quantity": h.quantity,
                     "avg_price": money(h.avg_price), "ltp": money(p), "value": money(value), "pnl": money(pnl),
                     "pnl_pct": round((p / h.avg_price - 1) * 100, 2) if h.avg_price else 0})
    total = user.cash + market_value
    return {"cash": money(user.cash), "invested": money(invested), "market_value": money(market_value),
            "total_value": money(total), "pnl": money(total - user.starting_balance),
            "starting_balance": money(user.starting_balance), "holdings": rows}

class RegisterIn(BaseModel):
    name: str = Field(min_length=2, max_length=100)
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)
class LoginIn(BaseModel):
    email: EmailStr
    password: str
class TradeIn(BaseModel):
    symbol: str = Field(min_length=2, max_length=30)
    side: str
    quantity: int = Field(gt=0, le=1000000)
class BalanceIn(BaseModel):
    amount: float = Field(ge=0, le=100000000000)
    note: str = Field(default="Admin balance adjustment", max_length=255)
class StatusIn(BaseModel):
    is_active: bool

app = FastAPI(title="PaperTrade 2.0", version="2.0.0", description="Multi-user simulated paper trading education platform")

@app.on_event("startup")
def seed_admin():
    if not ADMIN_EMAIL or not ADMIN_PASSWORD: return
    db = SessionLocal()
    try:
        user = db.scalar(select(User).where(User.email == ADMIN_EMAIL))
        if user:
            if user.role != "admin": user.role = "admin"
            db.commit(); return
        admin = User(name="Platform Admin", email=ADMIN_EMAIL, password_hash=hash_password(ADMIN_PASSWORD),
                     role="admin", cash=STARTING_BALANCE, starting_balance=STARTING_BALANCE)
        db.add(admin); db.commit()
        db.add(WalletEntry(user_id=admin.id, amount=STARTING_BALANCE, balance_after=STARTING_BALANCE, note="Initial admin wallet")); db.commit()
    finally: db.close()

@app.get("/health")
def health(): return {"ok": True, "app": "PaperTrade 2.0"}

@app.post("/api/auth/register")
def register(data: RegisterIn, db: Session = Depends(get_db)):
    email = str(data.email).lower().strip()
    if db.scalar(select(User).where(User.email == email)): raise HTTPException(409, "This email is already registered.")
    user = User(name=data.name.strip(), email=email, password_hash=hash_password(data.password),
                cash=STARTING_BALANCE, starting_balance=STARTING_BALANCE)
    db.add(user); db.commit(); db.refresh(user)
    db.add(WalletEntry(user_id=user.id, amount=STARTING_BALANCE, balance_after=STARTING_BALANCE, note="Welcome virtual balance")); db.commit()
    return {"token": make_token(user.id), "user": {"id": user.id, "name": user.name, "email": user.email, "role": user.role}}

@app.post("/api/auth/login")
def login(data: LoginIn, db: Session = Depends(get_db)):
    user = db.scalar(select(User).where(User.email == str(data.email).lower().strip()))
    if not user or not verify_password(data.password, user.password_hash): raise HTTPException(401, "Email or password is incorrect.")
    if not user.is_active: raise HTTPException(403, "Your account is disabled. Contact admin.")
    return {"token": make_token(user.id), "user": {"id": user.id, "name": user.name, "email": user.email, "role": user.role}}

@app.get("/api/me")
def me(user: User = Depends(current_user), db: Session = Depends(get_db)):
    return {"id": user.id, "name": user.name, "email": user.email, "role": user.role,
            "is_active": user.is_active, "created_at": user.created_at.isoformat(), "account": user_summary(db, user)}

@app.get("/api/market")
def market(user: User = Depends(current_user)):
    return {"mode": "SIMULATED", "notice": "Training-only simulated prices. Not live NSE/BSE quotes.", "stocks": market_snapshot()}

@app.post("/api/trade")
def trade(data: TradeIn, user: User = Depends(current_user), db: Session = Depends(get_db)):
    sym, side = data.symbol.upper().strip(), data.side.upper().strip()
    if sym not in STOCKS: raise HTTPException(404, "Unknown symbol.")
    if side not in ("BUY", "SELL"): raise HTTPException(400, "Side must be BUY or SELL.")
    price = _market[sym]["price"]; total = money(price * data.quantity)
    # Locking is supported by PostgreSQL; SQLite ignores with_for_update.
    db_user = db.scalar(select(User).where(User.id == user.id).with_for_update())
    if side == "BUY":
        if total > db_user.cash: raise HTTPException(400, "Insufficient virtual cash.")
        holding = db.scalar(select(Holding).where(Holding.user_id == user.id, Holding.symbol == sym).with_for_update())
        if not holding:
            holding = Holding(user_id=user.id, symbol=sym, quantity=0, avg_price=0); db.add(holding)
        new_qty = holding.quantity + data.quantity
        holding.avg_price = ((holding.quantity * holding.avg_price) + total) / new_qty
        holding.quantity = new_qty; db_user.cash = money(db_user.cash - total)
    else:
        holding = db.scalar(select(Holding).where(Holding.user_id == user.id, Holding.symbol == sym).with_for_update())
        if not holding or holding.quantity < data.quantity: raise HTTPException(400, "Not enough shares in your portfolio.")
        holding.quantity -= data.quantity; db_user.cash = money(db_user.cash + total)
        if holding.quantity == 0: db.delete(holding)
    order = TradeOrder(user_id=user.id, symbol=sym, side=side, quantity=data.quantity, price=price, total=total)
    db.add(order); db.add(WalletEntry(user_id=user.id, amount=total if side == "SELL" else -total,
                                      balance_after=db_user.cash, note=f"{side} {data.quantity} {sym}"))
    db.commit(); db.refresh(order)
    return {"message": f"{side} order executed at simulated price.", "order": {"id": order.id, "symbol": sym, "side": side,
            "quantity": order.quantity, "price": money(price), "total": total, "created_at": order.created_at.isoformat()},
            "account": user_summary(db, db.get(User, user.id))}

@app.get("/api/portfolio")
def portfolio(user: User = Depends(current_user), db: Session = Depends(get_db)):
    return user_summary(db, user)

@app.get("/api/orders")
def orders(user: User = Depends(current_user), db: Session = Depends(get_db)):
    rows = db.scalars(select(TradeOrder).where(TradeOrder.user_id == user.id).order_by(TradeOrder.id.desc()).limit(250)).all()
    return [{"id": x.id, "symbol": x.symbol, "side": x.side, "quantity": x.quantity, "price": money(x.price),
             "total": money(x.total), "created_at": x.created_at.isoformat()} for x in rows]

@app.get("/api/wallet/history")
def wallet_history(user: User = Depends(current_user), db: Session = Depends(get_db)):
    rows = db.scalars(select(WalletEntry).where(WalletEntry.user_id == user.id).order_by(WalletEntry.id.desc()).limit(250)).all()
    return [{"id": x.id, "amount": money(x.amount), "balance_after": money(x.balance_after), "note": x.note,
             "created_at": x.created_at.isoformat()} for x in rows]

@app.get("/api/admin/users")
def admin_users(admin: User = Depends(admin_user), db: Session = Depends(get_db)):
    users = db.scalars(select(User).order_by(User.id.desc())).all()
    return [{"id": u.id, "name": u.name, "email": u.email, "role": u.role, "cash": money(u.cash),
             "starting_balance": money(u.starting_balance), "is_active": u.is_active,
             "created_at": u.created_at.isoformat()} for u in users]

@app.put("/api/admin/users/{user_id}/balance")
def set_balance(user_id: int, data: BalanceIn, admin: User = Depends(admin_user), db: Session = Depends(get_db)):
    target = db.scalar(select(User).where(User.id == user_id).with_for_update())
    if not target: raise HTTPException(404, "User not found.")
    old = target.cash; target.cash = money(data.amount)
    # Keep total P&L benchmark separate; admin can explicitly reset starting benchmark to new balance.
    target.starting_balance = money(data.amount)
    db.add(WalletEntry(user_id=target.id, amount=money(data.amount - old), balance_after=money(data.amount),
                       note=f"Admin adjustment by {admin.email}: {data.note}"))
    db.commit()
    return {"message": "Virtual balance updated.", "user_id": target.id, "cash": money(target.cash), "starting_balance": money(target.starting_balance)}

@app.put("/api/admin/users/{user_id}/status")
def set_status(user_id: int, data: StatusIn, admin: User = Depends(admin_user), db: Session = Depends(get_db)):
    target = db.get(User, user_id)
    if not target: raise HTTPException(404, "User not found.")
    if target.id == admin.id and not data.is_active: raise HTTPException(400, "You cannot disable your own admin account.")
    target.is_active = data.is_active; db.commit()
    return {"message": "User status updated.", "is_active": target.is_active}

@app.get("/api/admin/summary")
def admin_summary(admin: User = Depends(admin_user), db: Session = Depends(get_db)):
    return {"users": db.scalar(select(func.count(User.id))) or 0,
            "active_users": db.scalar(select(func.count(User.id)).where(User.is_active.is_(True))) or 0,
            "orders": db.scalar(select(func.count(TradeOrder.id))) or 0}

@app.get("/")
def home(): return FileResponse(BASE / "static" / "index.html")
app.mount("/static", StaticFiles(directory=BASE / "static"), name="static")
