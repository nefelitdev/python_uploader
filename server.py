import sys
import time
import uuid
import threading
import shutil
import os
from pathlib import Path
from contextlib import asynccontextmanager
from fastapi import FastAPI, Request, HTTPException, BackgroundTasks
from fastapi.responses import PlainTextResponse, StreamingResponse
import uvicorn
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from sqlalchemy import create_engine, MetaData, Table, Column, String, Integer, select, update

class C:
    OK = '\033[92m'
    ERR = '\033[91m'
    RST = '\033[0m'

def out(m: str):
    sys.stdout.write(f"{C.OK}[INFO]{C.RST} {m}\n")
    sys.stdout.flush()

def err(m: str):
    sys.stderr.write(f"{C.ERR}[ERROR]{C.RST} {m}\n")
    sys.stderr.flush()

U_DIR = Path("uploads")
M_SIZE = int(os.getenv("APP_MAX_FILE_SIZE_MB", 1024)) * 1024 * 1024
EXP_SEC = int(os.getenv("APP_EXP_SEC", 1209600))
DB_URI = os.getenv("APP_DB_URI", "sqlite:///./files.db")

engine = create_engine(DB_URI, pool_pre_ping=True)
metadata = MetaData()

files_table = Table(
    "files", metadata,
    Column("fid", String, primary_key=True),
    Column("fname", String),
    Column("key_hex", String),
    Column("del_token", String),
    Column("is_private", Integer),
    Column("exp_time", Integer),
    Column("dl_limit", Integer),
    Column("dl_count", Integer)
)

def db_init():
    metadata.create_all(engine)

def db_get_by_fid(fid):
    with engine.connect() as conn:
        stmt = select(files_table).where(files_table.c.fid == fid)
        row = conn.execute(stmt).fetchone()
        return row._mapping if row else None

def db_ins(fid, fname, key_hex, del_token, is_private, exp_time, dl_limit):
    with engine.connect() as conn:
        stmt = files_table.insert().values(
            fid=fid, fname=fname, key_hex=key_hex, del_token=del_token, 
            is_private=is_private, exp_time=exp_time, dl_limit=dl_limit, dl_count=0
        )
        conn.execute(stmt)
        conn.commit()

def db_upd_key(fid, key_hex, exp_time):
    with engine.connect() as conn:
        stmt = update(files_table).where(files_table.c.fid == fid).values(key_hex=key_hex, exp_time=exp_time)
        conn.execute(stmt)
        conn.commit()

def db_inc_dl(fid):
    with engine.connect() as conn:
        stmt = update(files_table).where(files_table.c.fid == fid).values(dl_count=files_table.c.dl_count + 1)
        conn.execute(stmt)
        conn.commit()

def db_del(fid):
    with engine.connect() as conn:
        stmt = files_table.delete().where(files_table.c.fid == fid)
        conn.execute(stmt)
        conn.commit()

def internal_delete(fid: str):
    try:
        fd = U_DIR / fid
        if fd.exists():
            shutil.rmtree(fd)
        db_del(fid)
        out(f"Auto-deleted: {fid}")
    except Exception as e:
        err(f"Auto-delete failed for {fid}: {e}")

def clean():
    while True:
        time.sleep(3600)
        now = int(time.time())
        try:
            with engine.connect() as conn:
                stmt = select(files_table.c.fid).where(files_table.c.exp_time < now)
                rows = conn.execute(stmt).fetchall()
                for r in rows:
                    internal_delete(r.fid)
        except Exception as e:
            err(f"Clean failed: {e}")

@asynccontextmanager
async def lifespan(app: FastAPI):
    U_DIR.mkdir(exist_ok=True)
    db_init()
    threading.Thread(target=clean, daemon=True).start()
    out(f"Service running. Max size: {M_SIZE} bytes. DB: {DB_URI.split(':')[0]}")
    yield

app = FastAPI(lifespan=lifespan)

@app.get("/")
async def list_files(req: Request):
    files = []
    now = int(time.time())
    with engine.connect() as conn:
        stmt = select(files_table).where(files_table.c.is_private == 0, files_table.c.exp_time > now)
        rows = conn.execute(stmt).fetchall()
        for r in rows:
            del_time_str = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(r.exp_time))
            fp = U_DIR / r.fid / r.fname
            real_size = max(0, fp.stat().st_size - 16) if fp.exists() else 0
            
            files.append({
                "filename": r.fname,
                "fid": r.fid,
                "size_bytes": real_size,
                "link": f"{req.base_url}{r.fid}",
                "deletion_time": del_time_str,
                "downloads": f"{r.dl_count}/{r.dl_limit}" if r.dl_limit > 0 else f"{r.dl_count}/unlimited"
            })
    return {"total_public_files": len(files), "files": files}

@app.get("/{fid}")
async def get_info(fid: str, req: Request):
    sfid = "".join(c for c in fid if c.isalnum())
    row = db_get_by_fid(sfid)
    if not row:
        err(f"Info request failed, not found: {sfid}")
        raise HTTPException(status_code=404, detail="File not found")
        
    if row['is_private'] == 1:
        if req.headers.get("Access-Token") != row['del_token']:
            err(f"Unauthorized info access attempt: {sfid}")
            raise HTTPException(status_code=403, detail="Forbidden: Private file")

    fp = U_DIR / row['fid'] / row['fname']
    real_size = max(0, fp.stat().st_size - 16) if fp.exists() else 0
    del_time_str = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(row['exp_time']))
    
    return {
        "fid": row['fid'],
        "filename": row['fname'],
        "size_bytes": real_size,
        "private": bool(row['is_private']),
        "downloads_stat": f"{row['dl_count']}/{row['dl_limit']}" if row['dl_limit'] > 0 else f"{row['dl_count']}/inf",
        "expires_at": del_time_str,
        "direct_link": f"{req.base_url}{row['fid']}/{row['fname']}"
    }

@app.post("/{fname}")
@app.put("/{fname}")
async def up(fname: str, req: Request):
    cl = req.headers.get('content-length')
    if cl and int(cl) > M_SIZE:
        err(f"Size limit exceeded for: {fname}")
        raise HTTPException(status_code=413, detail="Payload Too Large")

    sf = "".join(c for c in fname if c.isalnum() or c in "._-")
    if not sf:
        err("Invalid filename attempt detected")
        raise HTTPException(status_code=400, detail="Bad Request")

    acc_type = req.headers.get("Access-Type", "Public").lower()
    is_priv = 1 if acc_type == "private" else 0
    
    try:
        dl_limit = int(req.headers.get("Limited-Downloads", 0))
    except ValueError:
        dl_limit = 0

    fid = str(uuid.uuid4().hex)[:12]
    del_token = str(uuid.uuid4().hex)
    exp_time = int(time.time()) + EXP_SEC
    
    fd = U_DIR / fid
    fd.mkdir(exist_ok=True)
    fp = fd / sf

    key = os.urandom(32)
    nonce = os.urandom(16)
    cipher = Cipher(algorithms.AES(key), modes.CTR(nonce))
    encryptor = cipher.encryptor()

    try:
        with open(fp, "wb") as f:
            f.write(nonce)
            async for ch in req.stream():
                f.write(encryptor.update(ch))
            f.write(encryptor.finalize())
            
        db_ins(fid, sf, key.hex(), del_token, is_priv, exp_time, dl_limit)
        base = str(req.base_url)
        info_url = f"{base}{fid}"
        dl_url = f"{base}{fid}/{sf}"
        
        auth_h = f"-H \"Access-Token: {del_token}\" " if is_priv else ""
        
        resp = (
            f"Info:      curl {auth_h}{info_url}\n"
            f"Download:  curl {auth_h}-O {dl_url}\n"
            f"Update:    curl -X PUT -H \"Access-Token: {del_token}\" --upload-file new_{sf} {dl_url}\n"
            f"Delete:    curl -X DELETE -H \"Access-Token: {del_token}\" {dl_url}\n"
        )
        
        out(f"Uploaded: {fid}/{sf} (Priv: {bool(is_priv)}, Lim: {dl_limit})")
        return PlainTextResponse(resp)
    except Exception as e:
        err(f"Write error on {sf}: {str(e)}")
        raise HTTPException(status_code=500, detail="Internal Server Error")

@app.put("/{fid}/{fname}")
async def update_file(fid: str, fname: str, req: Request):
    tok = req.headers.get("Access-Token")
    row = db_get_by_fid(fid)
    if not row or row['del_token'] != tok or row['fname'] != fname:
        raise HTTPException(status_code=403, detail="Forbidden")

    fp = U_DIR / fid / fname
    key = os.urandom(32)
    nonce = os.urandom(16)
    cipher = Cipher(algorithms.AES(key), modes.CTR(nonce))
    encryptor = cipher.encryptor()

    with open(fp, "wb") as f:
        f.write(nonce)
        async for ch in req.stream():
            f.write(encryptor.update(ch))
        f.write(encryptor.finalize())
            
    db_upd_key(fid, key.hex(), int(time.time()) + EXP_SEC)
    out(f"Updated: {fid}")
    return {"detail": "Updated"}

@app.delete("/{fid}/{fname}")
async def delete_file(fid: str, fname: str, req: Request):
    tok = req.headers.get("Access-Token")
    row = db_get_by_fid(fid)
    if not row or row['del_token'] != tok or row['fname'] != fname:
        raise HTTPException(status_code=403, detail="Forbidden")
    internal_delete(fid)
    return {"detail": "Deleted"}

def f_iter(fp: Path, key_b: bytes):
    with open(fp, "rb") as f:
        nonce = f.read(16)
        cipher = Cipher(algorithms.AES(key_b), modes.CTR(nonce))
        decryptor = cipher.decryptor()
        while ch := f.read(65536):
            yield decryptor.update(ch)
        yield decryptor.finalize()

@app.get("/{fid}/{fname}")
async def dl(fid: str, fname: str, req: Request, bg: BackgroundTasks):
    row = db_get_by_fid(fid)
    if not row or row['fname'] != fname:
        raise HTTPException(status_code=404)
        
    if row['is_private'] == 1 and row['del_token'] != req.headers.get("Access-Token"):
        raise HTTPException(status_code=403)

    db_inc_dl(fid)
    
    if row['dl_limit'] > 0 and (row['dl_count'] + 1) >= row['dl_limit']:
        bg.add_task(internal_delete, fid)

    key_b = bytes.fromhex(row['key_hex'])
    out(f"Download start: {fid}")
    return StreamingResponse(f_iter(U_DIR / fid / fname, key_b))

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8000, log_level="critical")
