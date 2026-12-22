"""
SofaScore on-demand fetcher — Worker'ın cache-miss'te çağırdığı, origin'e gerçek tarayıcı
oturumuyla giden küçük servis.

NEDEN DEĞİŞTİ (2026-12-22): Eski sürüm `api.sofascore.com`'a `curl_cffi` ile Chrome TLS parmak
izi taklit ederek gidiyordu. O yöntem ARTIK ÇALIŞMIYOR — canlı serviste üç ayrı yolda da 403.
Ölçümler:
  curl_cffi "chrome", Render'dan .................. 403 Forbidden
  aynısı, güncel Chrome UA ile .................... 403  (eski UA suçlu değil)
  aynısı, residential proxy üzerinden ............. 403  (IP meselesi DEĞİL — proxy'ye sarılma)
  chrome_android taklidi + tarayıcı header'ları ... 403 ama reason="challenge"  (7/7)
  GERÇEK Chrome, www.sofascore.com/api/v1/... ..... 200, tam veri
Yani blok bir Cloudflare JS challenge'ı; ban değil. Bir tarayıcı challenge'ı çözüyor ve
`cf_clearance` çerezini alıyor; ondan sonra sıradan istekler geçiyor.

TASARIM:
  1) Playwright/Chromium siteyi AÇAR, challenge'ı çözer, çerezleri toplar. Pahalı olan bu adım
     her istekte değil, yalnız çerez yokken/bayatken çalışır.
  2) Asıl istekler `curl_cffi` ile gider: toplanan çerezler + tarayıcının KENDİ User-Agent'ı +
     Chrome TLS parmak izi. Üçü de uyuşmalı, yoksa clearance geçersiz sayılır.

İKİ KRİTİK AYRINTI (ölçülerek bulundu, değiştirmeden önce tekrar ölç):
  • Host `api.sofascore.com` DEĞİL, `www.sofascore.com`. api host'u her türlü script'li
    istemciye 403 veriyor; sayfadan cross-origin fetch de CORS'a takılıyor. Çalışan tek yüzey
    same-origin `www.sofascore.com/api/v1/...`. (`api.sofascore.app` ise Varnish'ten boş 200.)
  • `cf_clearance` HttpOnly — sayfa JS'i göremez (`document.cookie` yalnız FCCDCF/_awl/_ga
    veriyor). Bu yüzden çerez tarayıcı context'inin İÇİNDEN alınmalı: `context.cookies()`.

GÜVENLİK: Yalnız `Authorization: Bearer <FETCHER_SECRET>` taşıyan istekler kabul edilir. `path`
yalnız `/api/v1/...` desenine uyabilir (SSRF/path-traversal önlemi); origin host koda gömülü,
dışarıdan verilmez.
"""
from __future__ import annotations

import asyncio
import os
import re
import time
from typing import Any

from curl_cffi import requests as creq
from fastapi import FastAPI, Header, HTTPException, Query
from fastapi.responses import JSONResponse

ORIGIN = "https://www.sofascore.com"
IMPERSONATE = "chrome"
TIMEOUT = 20
SECRET = os.environ.get("FETCHER_SECRET", "")
# Çerez bu süreden eskiyse istek öncesi yenilenir. cf_clearance tipik olarak ~30 dk yaşar;
# yarısında yenilemek, isteğin ortasında sürenin dolmasını önler.
COOKIE_MAX_AGE = int(os.environ.get("COOKIE_MAX_AGE_SECONDS", "900"))
HARVEST_TIMEOUT_MS = int(os.environ.get("HARVEST_TIMEOUT_MS", "45000"))
# Yalnız bu desene uyan path'lere izin (SSRF/traversal önlemi). Query string ayrı taşınır.
PATH_RE = re.compile(r"^/api/v1/[A-Za-z0-9/_\-]+(\?[A-Za-z0-9=&%_\-.]*)?$")

app = FastAPI(title="sofascore-fetcher", docs_url=None, redoc_url=None, openapi_url=None)


class Session:
    """Toplanan tarayıcı oturumu: çerezler + onları üreten User-Agent.

    UA ve çerezler BİRLİKTE geçerlidir — Cloudflare clearance'ı UA'ya (ve IP'ye) bağlar.
    Bu yüzden ikisi tek bir nesnede tutulur ve hep birlikte değiştirilir.
    """

    def __init__(self) -> None:
        self.cookies: dict[str, str] = {}
        self.user_agent: str = ""
        self.harvested_at: float = 0.0
        self.harvest_count: int = 0
        self.last_error: str = ""
        self.last_page: dict[str, Any] = {}
        self._lock = asyncio.Lock()

    @property
    def age(self) -> float:
        return time.time() - self.harvested_at if self.harvested_at else float("inf")

    @property
    def usable(self) -> bool:
        return bool(self.cookies) and self.age < COOKIE_MAX_AGE

    async def ensure(self, force: bool = False) -> bool:
        """Gerekiyorsa çerezleri yeniler. Lock: eşzamanlı istekler TEK bir tarayıcı açar
        (Chromium 512 MB'lık bir instance'ta aynı anda iki kez açılırsa OOM olur)."""
        if self.usable and not force:
            return True
        async with self._lock:
            # Lock'u beklerken başkası yenilemiş olabilir — tekrar bak.
            if self.usable and not force:
                return True
            return await self._harvest()

    async def _harvest(self) -> bool:
        from playwright.async_api import async_playwright

        # TESHIS: ilk denemede harvest "basarili" donup 0 cerez topladi ve hicbir yerde
        # neden yazmiyordu — justwatch'taki yutulan catch'in aynisi. Artik sayfanin HTTP
        # kodu, basligi, boyu ve cerez ADLARI (deger DEGIL) kaydediliyor.
        try:
            async with async_playwright() as p:
                browser = await p.chromium.launch(
                    headless=True,
                    args=[
                        "--no-sandbox",
                        "--disable-dev-shm-usage",  # /dev/shm küçük container'larda 64 MB
                        "--disable-gpu",
                        "--no-zygote",
                    ],
                )
                try:
                    ctx = await browser.new_context(locale="en-US")
                    page = await ctx.new_page()
                    nav = await page.goto(ORIGIN + "/", wait_until="domcontentloaded", timeout=HARVEST_TIMEOUT_MS)
                    # Challenge varsa çözülmesi birkaç saniye sürer; cf_clearance ÇEREZİNİ bekle.
                    # Sabit bir sleep yerine koşulu beklemek, hem hızlı hem güvenilir.
                    deadline = time.time() + HARVEST_TIMEOUT_MS / 1000
                    cookies: list[dict[str, Any]] = []
                    while time.time() < deadline:
                        cookies = await ctx.cookies()
                        if any(c["name"] == "cf_clearance" for c in cookies):
                            break
                        await page.wait_for_timeout(500)
                    ua = await page.evaluate("navigator.userAgent")
                    try:
                        html = await page.content()
                    except Exception:
                        html = ""
                    self.last_page = {
                        "status": nav.status if nav else None,
                        "url": page.url[:120],
                        "title": (await page.title())[:80],
                        "bytes": len(html),
                        "cookieNames": sorted(c["name"] for c in cookies),
                        "cfMarker": next((m for m in ("challenges.cloudflare.com", "cf-chl", "Just a moment",
                                                      "Sorry, you have been blocked", "Attention Required")
                                          if m in html), None),
                    }
                    print({"stage": "harvest", **self.last_page}, flush=True)
                    self.cookies = {c["name"]: c["value"] for c in cookies}
                    self.user_agent = ua
                    self.harvested_at = time.time()
                    self.harvest_count += 1
                    self.last_error = ""
                    # cf_clearance gelmediyse de çerezleri tut: bazı IP'lerde challenge hiç
                    # sunulmuyor ve istek çerezsiz de geçiyor. Durumu /health raporlar.
                    return True
                finally:
                    await browser.close()
        except Exception as e:  # harvest başarısızsa eldeki (bayat) çerezle devam et
            self.last_error = f"{type(e).__name__}: {e}"[:200]
            return bool(self.cookies)


session = Session()


# Hangi surumun kostugunu SUPHEYE YER BIRAKMADAN gosterir. 2026-12-22'de Render "live"
# raporlarken eski kod servis ediyordu ve bunu ayirt etmek bir tur yaktirdi.
BUILD = "2026-12-22-cookie-harvest-diag"


@app.get("/version")
async def version() -> dict[str, str]:
    return {"build": BUILD, "origin": ORIGIN}


@app.get("/health")
async def health() -> dict[str, Any]:
    """Durum görünür olsun: ÇEREZSİZ bir servis 403 fabrikasıdır ve eski sürümde bu
    dışarıdan fark edilmiyordu (upstream 403 iken servis yine HTTP 200 dönüyordu)."""
    return {
        "status": "ok",
        "cookies": len(session.cookies),
        "hasClearance": "cf_clearance" in session.cookies,
        "ageSeconds": None if session.harvested_at == 0 else int(session.age),
        "harvests": session.harvest_count,
        "lastError": session.last_error,
        "lastPage": session.last_page,
    }


def _call(path: str) -> Any:
    return creq.get(
        ORIGIN + path,
        impersonate=IMPERSONATE,
        headers={
            "User-Agent": session.user_agent,
            "Accept": "*/*",
            "Referer": ORIGIN + "/",
            "Origin": ORIGIN,
            "X-Requested-With": "XMLHttpRequest",
        },
        cookies=session.cookies,
        timeout=TIMEOUT,
    )


@app.get("/fetch")
async def fetch(path: str = Query(...), authorization: str = Header(default="")) -> JSONResponse:
    # 1) Auth — path kontrolünden ÖNCE: yetkisiz çağıran allowlist'i yoklayamasın.
    if not SECRET or authorization != f"Bearer {SECRET}":
        raise HTTPException(status_code=403, detail="forbidden")
    # 2) Path allowlist — origin host sabit; dışarıdan yalnız güvenli path gelebilir.
    if not PATH_RE.match(path):
        raise HTTPException(status_code=400, detail="invalid path")
    # 3) Tarayıcı oturumu hazır olsun (yoksa/bayatsa topla).
    await session.ensure()
    try:
        r = await asyncio.to_thread(_call, path)
    except Exception:
        raise HTTPException(status_code=502, detail="upstream fetch failed")
    # 4) 403 → clearance düşmüş olabilir. BİR kez zorla yenile ve tekrar dene.
    if r.status_code == 403:
        await session.ensure(force=True)
        try:
            r = await asyncio.to_thread(_call, path)
        except Exception:
            raise HTTPException(status_code=502, detail="upstream fetch failed")
    # 5) Hâlâ 403 ise bu VERİ DEĞİL, altyapı arızasıdır → çağırana 502 olarak bildir.
    #    Eski sürüm burada HTTP 200 + {"status":403} dönüyordu; servis bozukken sağlıklı
    #    görünüyordu ve tam da bu yüzden 5 ay fark edilmeden öldü kaldı.
    if r.status_code == 403:
        raise HTTPException(status_code=502, detail="challenge not cleared")
    # 6) Ham gövdeyi + status'ü Worker'a döndür (Worker kendi allowlist mapper'ından geçirir).
    return JSONResponse({"status": r.status_code, "body": r.text})
