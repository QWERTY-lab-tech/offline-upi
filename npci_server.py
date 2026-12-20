import os
import sqlite3
from cryptography.hazmat.primitives.asymmetric import ed25519
from crypto_engine import pub_to_b64, sign_data, verify_signature
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI(title="NPCI Mock Bank & Settlement Switch")

KEY_FILE = os.environ.get("AIRUPI_BANK_KEY_FILE", "bank_private.local.key")

if os.path.exists(KEY_FILE):
  with open(KEY_FILE, "rb") as f:
    BANK_PRIV = ed25519.Ed25519PrivateKey.from_private_bytes(f.read())
else:
  BANK_PRIV = ed25519.Ed25519PrivateKey.generate()
  with open(KEY_FILE, "wb") as f:
    f.write(BANK_PRIV.private_bytes_raw())
  try:
    os.chmod(KEY_FILE, 0o600)
  except OSError:
    pass

BANK_PUB_B64 = pub_to_b64(BANK_PRIV.public_key())


def init_db():
  conn = sqlite3.connect("bank.db")
  c = conn.cursor()
  c.execute("""
        CREATE TABLE IF NOT EXISTS accounts (
            vpa TEXT PRIMARY KEY,
            balance REAL,
            escrow_locked REAL
        )
    """)
  c.execute("""
        CREATE TABLE IF NOT EXISTS settled_txs (
            tx_hash TEXT PRIMARY KEY,
            sender TEXT,
            recipient TEXT,
            amount REAL
        )
    """)
  c.execute(
      "INSERT OR IGNORE INTO accounts VALUES ('rishi@okaxis', 5000.0, 0.0)"
  )
  c.execute(
      "INSERT OR IGNORE INTO accounts VALUES ('canteen@ybl', 10000.0, 0.0)"
  )
  conn.commit()
  conn.close()


init_db()


class LoadEscrowReq(BaseModel):
  vpa: str
  amount: float
  payer_pub_key: str


class SyncBatchReq(BaseModel):
  batch: list


@app.get("/api/bank_public_key")
def get_bank_key():
  return {"bank_pub_key": BANK_PUB_B64}


@app.post("/api/load_escrow")
def load_escrow(req: LoadEscrowReq):
  raise HTTPException(status_code=503, detail="Legacy escrow issuance disabled pending authenticated account binding")
@app.post("/api/sync_batch")
def sync_batch(req: SyncBatchReq):
  # The legacy client protocol does not bind certificates to a unique payer
  # account and escrow allowance. Never move balances based on these receipts.
  raise HTTPException(status_code=503, detail="Legacy settlement disabled pending certificate-bound atomic protocol")
@app.get("/api/accounts")
def list_accounts():
  conn = sqlite3.connect("bank.db")
  try:
    c = conn.cursor()
    c.execute("SELECT vpa, balance, escrow_locked FROM accounts")
    rows = c.fetchall()
  finally:
    conn.close()
  return [
      {"vpa": r[0], "balance": r[1], "escrow_locked": r[2]} for r in rows
  ]
