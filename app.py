"""
SofaScore on-demand fetcher — Worker'ın cache-miss'te çağırdığı, origin'e gerçek-parmak-izli
istek atan küçük servis.

NEDEN: Origin `api.sofascore.com` Cloudflare Bot Management ile TLS-fingerprint bazlı 403 verir;
Cloudflare Worker fetch()'i ve Browser Rendering (hesap limiti) erişemez. `curl_cffi` (Chrome
BoringSSL TLS impersonation) 200 alır. Bu servis Worker DIŞINDA (gerçek fingerprint bırakan bir
host'ta) çalışır; Worker onu sıradan HTTPS + Bearer token ile çağırır.

GÜVENLİK: Yalnız `Authorization: Bearer <FETCHER_SECRET>` taşıyan istekler kabul edilir (Worker'ın
FETCHER_SECRET'ı ile aynı). `path` yalnız `/api/v1/...` ile başlayan SofaScore path'lerine
kısıtlıdır (SSRF/path-traversal önlemi) — origin host sabittir, dışarıdan verilmez.

KULLANIM (yerel):  uvicorn fetcher.app:app --host 0.0.0.0 --port 8080
Deploy: bkz. fetcher/README.md (Fly.io / Render / Railway / VPS + Docker).
"""
from __future__ import annotations
import os
import re

from curl_cffi import requests as creq
from fastapi import FastAPI, Header, HTTPException, Query
from fastapi.responses import JSONResponse

ORIGIN = "https://api.sofascore.com"
IMPERSONATE = "chrome"
TIMEOUT = 20
SECRET = os.environ.get("FETCHER_SECRET", "")
# Yalnız bu desene uyan path'lere izin (SSRF/traversal önlemi). Query string ayrı taşınır.
PATH_RE = re.compile(r"^/api/v1/[A-Za-z0-9/_\-]+(\?[A-Za-z0-9=&%_\-.]*)?$")

app = FastAPI(title="sofascore-fetcher", docs_url=None, redoc_url=None, openapi_url=None)
_session = creq.Session()
_session.headers.update({"User-Agent": "com.sofascore.results/260629/fetcher"})


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/fetch")
def fetch(path: str = Query(...), authorization: str = Header(default="")):
    # 1) Auth — sabit zamanlı olması şart değil (sır uzun/rastgele); yine de basit ve net.
    if not SECRET or authorization != f"Bearer {SECRET}":
        raise HTTPException(status_code=403, detail="forbidden")
    # 2) Path allowlist — origin host sabit; dışarıdan yalnız güvenli path gelebilir.
    if not PATH_RE.match(path):
        raise HTTPException(status_code=400, detail="invalid path")
    # 3) Origin'e gerçek-fingerprint istek.
    try:
        r = _session.get(ORIGIN + path, impersonate=IMPERSONATE, timeout=TIMEOUT)
    except Exception:
        raise HTTPException(status_code=502, detail="upstream fetch failed")
    # 4) Ham gövdeyi + status'ü Worker'a döndür (Worker kendi allowlist mapper'ından geçirir).
    return JSONResponse({"status": r.status_code, "body": r.text})
