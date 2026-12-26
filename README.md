# TechScan — Deep Tech Stack Scanner

Ứng dụng web kèm REST API dùng **cá nhân** để phân tích sâu công nghệ, hạ tầng DNS/TLS, HTTP headers/probes, WAF/anti-bot/CAPTCHA và cổng thanh toán của website từ URL đầu vào.

## Kiến trúc Pipeline 5 tầng

```text
React/Vite/Tailwind UI (Dark Mode)
        │  REST + SSE
        ▼
FastAPI (Uvicorn) ──► SQLite (WAL mode) + Screenshot store
        │
        ├── SSRF Guard (DNS pre-resolve + redirect & route checks)
        ├── Tier 1: Network, DNS (A/AAAA/CNAME/NS/MX/TXT/DMARC), TLS cert, CIDR/Cloud attribution
        ├── Tier 2: HTTP/2 headers, Redirect chain, Security score, Cookies, robots/sitemap/security.txt, Favicon MMH3, Read-only probes
        ├── Tier 3: Headless Playwright Chromium (network, DOM, iframe, Shadow DOM, window.* globals, challenge detection)
        ├── Tier 4: Deep Crawler (max_pages) + Safe Cart Probe (Add to Cart → Checkout Step 1 HARD STOP)
        └── Tier 5: Rule Engine 2 lớp (Community Wappalyzer + Custom Overlay VN/Global) + Unknown SDK Discovery
```

> **Lưu ý về Anti-bot / CAPTCHA:** Ứng dụng phát hiện và báo cáo đầy đủ WAF, bot manager và CAPTCHA (`challenge_detected`, `scan_status: "challenged" | "blocked"`, ảnh chụp màn hình tùy chọn). Chế độ `use_stealth` (`off`/`auto`/`on`) dùng **Camoufox** khi môi trường có cài (kiểm tra ở `GET /api/v1/health` → `camoufox.available`), nếu không khả dụng (thường gặp trên một số bản dựng **ARM64**) thì tự fallback sang Playwright Chromium với cờ giảm dấu vết automation và ghi cảnh báo vào `warnings`/`bypass_note` — server không crash. Ứng dụng **không** giải CAPTCHA và không gửi dữ liệu thanh toán/tài khoản thật (Hard Stop ở Tier 4).

## Cấu trúc thư mục

```text
techscan/
├── app/
│   ├── config.py             # Settings from .env
│   ├── database.py           # SQLite WAL repository & retention cleanup
│   ├── data_cidr.py          # Offline CIDR table for Cloudflare/AWS/GCP/Azure/Oracle/CDN
│   ├── events.py             # In-memory SSE pub/sub event bus
│   ├── main.py               # FastAPI app, REST API, SSE, static SPA serving
│   ├── models.py             # Pydantic v2 schemas
│   ├── security.py           # SSRF guard, IP filter, proxy validator, text sanitizer
│   └── scanner/
│       ├── pipeline.py       # 5-tier async orchestrator
│       ├── tier1_network.py  # DNS, SPF/verification, TLS, ASN/CIDR
│       ├── tier2_http.py     # Redirect-checked HTTP/2, security headers, MMH3 favicon, probes
│       ├── tier3_browser.py  # Playwright Chromium, JS globals, challenge detector
│       ├── tier4_crawler.py  # Priority deep crawler & Safe Cart Probe (Hard Stop)
│       └── tier5_rules.py    # Wappalyzer parser, 2-layer merge, unknown SDK discovery
├── data/rules/
│   ├── community/seed.json   # Offline seed (plus synced webappanalyzer.json)
│   └── custom/overlay.json   # Custom VN & global overlay (preserved on sync)
├── frontend/                 # React + Vite + TypeScript + Tailwind CSS
├── scripts/sync_rules.py     # Sync community rules from enthec/webappanalyzer
├── tests/                    # Automated pytest suite
├── Dockerfile                # Multi-stage ARM64/AMD64 build
└── docker-compose.yml
```

## Chạy cục bộ (Development)

### 1. Backend
```bash
python3.12 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
playwright install chromium

# (Tùy chọn) Đồng bộ bộ rule cộng đồng đầy đủ từ GitHub enthec/webappanalyzer:
python -m scripts.sync_rules

# Copy cấu hình
cp .env.example .env

# Khởi động API (mặc định http://127.0.0.1:8000, Swagger tại /docs)
uvicorn app.main:create_app --factory --host 127.0.0.1 --port 8000 --reload
```

### 2. Frontend
```bash
cd frontend
npm install
npm run build        # Build ra frontend/dist để FastAPI phục vụ trực tiếp
# Hoặc chế độ dev hot-reload (proxy /api -> :8000):
npm run dev
```

### 3. Chạy kiểm thử
```bash
.venv/bin/pytest -v
```

## Deploy bằng Docker Compose trên Oracle Cloud Infrastructure VPS ARM64 (4 OCPU / 24GB RAM)

1. **Chuẩn bị VPS Ubuntu ARM64 & cài Docker:**
   ```bash
   sudo apt update && sudo apt install -y ca-certificates curl
   curl -fsSL https://get.docker.com | sh
   sudo usermod -aG docker $USER
   newgrp docker
   ```

2. **Upload source & cấu hình `.env`:**
   ```bash
   cp .env.example .env
   # Chỉnh APP_ACCESS_TOKEN thành chuỗi ngẫu nhiên mạnh nếu expose qua reverse proxy/domain
   ```

3. **Build & khởi động container (`linux/arm64` hoặc `linux/amd64`):**
   ```bash
   docker compose up -d --build
   docker compose ps
   curl -sS http://127.0.0.1:8000/api/v1/health | python3 -m json.tool
   ```
   *(Khuyến nghị chạy 1 worker Uvicorn vì semaphore đồng thời và SSE event bus nằm in-process. `docker-compose.yml` đã giới hạn `mem_limit: 8g`, `shm_size: 1gb`, `init: true` để ổn định với Playwright trên 24GB RAM.)*

4. **Đồng bộ community rules trong container (tùy chọn):**
   ```bash
   docker compose exec techscan python -m scripts.sync_rules
   curl -X POST http://127.0.0.1:8000/api/v1/rules/sync
   ```

5. **Expose HTTPS ra ngoài (khuyến nghị Caddy hoặc Nginx):**
   Giữ cổng `8000` bind vào `127.0.0.1`, đặt `APP_ACCESS_TOKEN` trong `.env`, và cấu hình reverse proxy với `proxy_buffering off;` cho route SSE `/api/v1/scans/*/events`.

## REST API nhanh

```bash
# Tạo job quét (async + SSE)
curl -sS -X POST http://127.0.0.1:8000/api/v1/scans \
  -H 'Content-Type: application/json' \
  -d '{"url":"https://example.com","depth":"standard","safe_cart_probe":false,"save_screenshots":true}'

# Hoặc chờ kết quả ngay (?wait=true)
curl -sS -X POST 'http://127.0.0.1:8000/api/v1/scans?wait=true' \
  -H 'Content-Type: application/json' \
  -d '{"url":"https://example.com","depth":"fast"}'

# So sánh 2 lần quét
curl -sS 'http://127.0.0.1:8000/api/v1/scans/compare?a=<id1>&b=<id2>'

# Xuất JSON
curl -sS 'http://127.0.0.1:8000/api/v1/scans/<id>/export?format=json' -o report.json
```

Khi đặt `APP_ACCESS_TOKEN` trong `.env`, truyền header `X-API-Key: <token>` cho mọi route `/api/v1/*` (hoặc `?api_key=<token>` cho SSE / ảnh screenshot trên trình duyệt).
