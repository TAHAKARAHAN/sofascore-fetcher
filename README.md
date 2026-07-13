# sofascore-fetcher

`sofascore-api-gateway` (Cloudflare Worker) için on-demand origin fetcher. Cloudflare Worker
`fetch()`'i `api.sofascore.com`'un TLS-fingerprint korumasını aşamadığı için, origin'e gerçek
Chrome TLS parmak iziyle (`curl_cffi`) giden ve ham JSON döndüren küçük bir FastAPI servisi.

Worker cache-miss'te bu servisi çağırır → servis SofaScore'a gider (200) → Worker KV'ye yazıp
kendi allowlist mapper'ından geçirir.

## Endpoint

- `GET /health` → `{"status":"ok"}`
- `GET /fetch?path=/api/v1/...` (header: `Authorization: Bearer <FETCHER_SECRET>`) →
  `{"status": <int>, "body": <ham json string>}`

`path` yalnız `^/api/v1/...` desenine uyabilir (SSRF/traversal önlemi); origin host koda gömülü.

## Ortam değişkeni

- `FETCHER_SECRET` (zorunlu) — Worker'ın `FETCHER_SECRET`'ı ile aynı. `openssl rand -hex 32`.
- `PORT` (opsiyonel) — host enjekte eder; varsayılan 7860.

## Koyeb'de deploy (ücretsiz, kartsız)

1. https://app.koyeb.com → **Create Web Service** → **GitHub** → bu repo.
2. Builder: **Dockerfile** (otomatik algılanır).
3. **Environment variables** → **Secret** ekle: `FETCHER_SECRET` = güçlü rastgele değer.
4. Instance: **Free** → **Deploy**. Public URL: `https://<ad>.koyeb.app`.

## Yerel

```bash
pip install -r requirements.txt
FETCHER_SECRET=test uvicorn app:app --host 0.0.0.0 --port 7860
curl -s -H "Authorization: Bearer test" \
  "http://localhost:7860/fetch?path=%2Fapi%2Fv1%2Fteam%2F17" | head -c 120
```

Not: Datacenter IP'lerinde nadiren origin IP-block yapabilir; gerekirse `app.py`'de `curl_cffi`
`proxies=` ile bir proxy eklenir.
