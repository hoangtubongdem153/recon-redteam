# Recon Workbench

**Hệ thống tự động hóa giai đoạn trinh sát (reconnaissance) trong Red Team / Bug Bounty.**

Recon Workbench là một ứng dụng web kèm pipeline trinh sát tài sản Internet công khai, có thể lặp lại và **luôn bị ràng buộc bởi phạm vi (scope) được phép**. Công cụ gom nhiều tool mã nguồn mở (chủ yếu của ProjectDiscovery) vào một quy trình duy nhất, lưu lại cả đầu ra thô lẫn các quan sát đã chuẩn hóa theo phiên bản, rồi xuất báo cáo cho biết **cả phát hiện lẫn độ bao phủ của lần quét** (stage nào chạy, bị bỏ qua hay thất bại).

> ⚠️ **Chỉ sử dụng hợp pháp.** Chỉ quét các mục tiêu mà bạn được cấp phép rõ ràng (chương trình bug bounty, hợp đồng pentest/red team, hệ thống của chính bạn). Người dùng tự chịu trách nhiệm tuân thủ luật lệ của chương trình. Dự án này là bản phát hành làm việc ban đầu, **không đảm bảo** phát hiện được mọi tài sản hay mọi lỗ hổng.

---

## Điểm nổi bật

- **Scope-first:** mỗi giai đoạn đều kiểm tra lại phạm vi trước khi chấp nhận kết quả. Hỗ trợ allowlist/denylist domain (kể cả wildcard `*.example.com`), IP/CIDR public được phép và các tiền tố đường dẫn bị loại trừ (`/logout`, `/delete`, `/checkout`, …).
- **Quét cổng có kiểm soát:** chỉ chạy khi bật quyền quét cổng **và** khai báo rõ IP/CIDR public. DNS phân giải ra IP của CDN/bên thứ ba **không** tự động được đưa vào phạm vi quét cổng.
- **Ba profile quét:** `passive`, `standard`, `deep` (xem bên dưới).
- **Bảo vệ dữ liệu nhạy cảm:** giá trị query string lịch sử (token, id…) bị loại bỏ trước khi probe trực tiếp và khi xuất dữ liệu; chỉ giữ tên tham số.
- **Lưu bằng chứng:** raw stdout/stderr, `manifest.json` (SHA-256 từng artifact, phiên bản tool, snapshot scope, coverage) cho mỗi lần quét.
- **Tách "mức độ nghiêm trọng" và "độ tin cậy":** kết quả của scanner được gắn `needs_review`, cần người xác minh trước khi báo cáo.
- **So sánh giữa các lần quét:** phát hiện thay đổi (tài sản mới/biến mất) so với lần quét hoàn tất trước đó.
- **Lập lịch quét định kỳ** (Celery Beat), mỗi dự án tối đa một lần quét đang chạy.
- **Báo cáo & xuất dữ liệu:** xem trước Markdown/PDF ngay trên trang, xuất JSONL / CSV / TXT.
- **Nuclei an toàn hơn:** chọn template theo preset hoặc ID thủ công; tự động chặn tag `dos`, `bruteforce`, `local` (và `fuzz` nếu không bật DAST).

---

## Pipeline

```
subfinder → urlfinder / Wayback CDX → dnsx → httpx → katana → historical URL probe → naabu → nmap → dirsearch → nuclei
```

| Giai đoạn | Công cụ | Mục đích |
|---|---|---|
| 1 | `subfinder` | Liệt kê subdomain thụ động |
| 2 | `urlfinder` + Wayback CDX | Thu thập URL lịch sử (nguồn thụ động) |
| 3 | `dnsx` | Phân giải DNS (A/AAAA/CNAME), chỉ giữ IP public |
| 4 | `httpx` | Kiểm kê HTTP: status, title, công nghệ, server, IP, CDN, TLS |
| 5 | `katana` | Crawl web trong scope (giới hạn trang, thời gian, dung lượng) |
| 6 | `httpx` (historical probe) | Probe lại URL lịch sử (đã xóa giá trị query) |
| 7 | `naabu` | Quét cổng TCP trên IP được phê duyệt |
| 8 | `nmap` | Nhận diện dịch vụ/phiên bản trên cổng đã mở (profile Deep) |
| 9 | `dirsearch` | Dò đường dẫn bằng wordlist (profile Deep) |
| 10 | `nuclei` | Quét template đã chọn (profile Deep) |

### Các profile

| Profile | Nội dung |
|---|---|
| `passive` | Subdomain + URL thụ động + DNS |
| `standard` | `passive` + HTTP inventory, crawl, probe URL lịch sử và quét cổng đã được phê duyệt |
| `deep` | `standard` + Nmap service detection, dirsearch và Nuclei (khi được bật trong policy) |

---

## Kiến trúc

```
┌────────────┐   ┌────────────┐   ┌───────────────┐
│  web       │──▶│  api       │──▶│  PostgreSQL   │
│ React+nginx│   │  FastAPI   │   └───────────────┘
└────────────┘   └─────┬──────┘
                       │ Celery task
                 ┌─────▼──────┐   ┌───────────────┐
                 │   Redis    │◀──│  scheduler    │
                 └─────┬──────┘   │  (Celery Beat)│
                       │          └───────────────┘
                 ┌─────▼──────┐
                 │  worker    │  subfinder, dnsx, httpx, katana,
                 │ (Celery)   │  naabu, nmap, dirsearch, nuclei…
                 └────────────┘
```

- **Backend:** Python 3.11, FastAPI, SQLAlchemy 2, Celery (broker/backend Redis), ReportLab (xuất PDF).
- **Frontend:** React 19 + TypeScript + Vite, phục vụ qua nginx.
- **Cơ sở dữ liệu:** PostgreSQL 17 (khi chạy Docker). Môi trường test dùng SQLite.
- **Worker:** image Linux riêng, build các tool Go của ProjectDiscovery, cài Nmap, dirsearch và Chromium.

### Cấu trúc thư mục

```
.
├── backend/
│   ├── app/
│   │   ├── api.py              # REST API (FastAPI), xác thực bằng ADMIN_TOKEN
│   │   ├── scanner.py          # Pipeline quét, adapter các tool, ghi manifest
│   │   ├── scope.py            # Kiểm tra scope, chuẩn hóa domain/URL
│   │   ├── schemas.py          # Pydantic: Project, Policy, Scan, Schedule
│   │   ├── models.py           # ORM: Project, Scan, Observation, Finding, Schedule
│   │   ├── nuclei_presets.py   # Preset Nuclei và chọn template từ catalog
│   │   ├── tasks.py            # Celery task + lịch quét định kỳ
│   │   ├── report_pdf.py       # Xuất báo cáo PDF
│   │   └── recover_artifacts.py
│   ├── tests/                  # pytest: scope, pipeline, nuclei, nmap, wayback…
│   ├── wordlists/paths.txt     # Wordlist cho dirsearch
│   ├── Dockerfile              # Image API / scheduler
│   └── Dockerfile.worker       # Image worker (chứa các tool trinh sát)
├── frontend/                   # Dashboard React + TypeScript
├── config/                     # (tùy chọn) file provider API key cho OSINT
├── compose.yaml                # db, redis, api, worker, scheduler, web
└── .env.example
```

---

## Cài đặt và chạy bằng Docker Compose

**Yêu cầu:** Docker Engine đang chạy. Dự án được phát triển trên Windows nhưng worker quét chạy trong container Linux.

1. Sao chép `.env.example` thành `.env`, đặt `ADMIN_TOKEN` ngẫu nhiên (ít nhất 20 ký tự) và `POSTGRES_PASSWORD`.

   ```powershell
   Copy-Item .env.example .env
   ```

2. Build và khởi động:

   ```powershell
   docker compose up --build -d
   ```

3. Mở `http://localhost:8080` và nhập `ADMIN_TOKEN`.

Ghi chú:

- Cổng web chỉ bind vào `127.0.0.1`. Nếu truy cập từ xa, hãy đặt một reverse proxy HTTPS có xác thực phía trước.
- Lần build worker đầu tiên tải và biên dịch các tool ProjectDiscovery cùng dirsearch nên mất nhiều thời gian.
- Dịch vụ API không được publish ra ngoài theo mặc định; tài liệu API tại `/docs` của service API.

### API key cho nguồn OSINT (tùy chọn)

Đặt `subfinder-provider.yaml` và `urlfinder-provider.yaml` trong thư mục `config/` theo định dạng provider của từng tool. Các file này được mount **chỉ đọc** vào worker và **đã nằm trong `.gitignore`** — không commit key lên Git.

### Chạy test backend

```powershell
cd backend
pip install -r requirements.txt -r requirements-dev.txt
pytest
```

---

## Hướng dẫn sử dụng

### Tạo dự án đầu tiên

- Nhập domain gốc chính xác vào allowlist. Chỉ thêm `*.example.com` khi chương trình cho phép mục tiêu wildcard.
- Khai báo đầy đủ các domain bị loại trừ.
- Quét cổng yêu cầu thêm: **IP/CIDR public** được phép rõ ràng và bật quyền quét cổng. Chỉ phân giải DNS không đồng nghĩa với quyền quét IP.
- Đặt ngân sách (số host/URL/origin) và tốc độ request theo luật của chương trình; rà soát lại mỗi khi scope thay đổi.

### Policy mặc định (có thể chỉnh theo dự án)

| Tham số | Mặc định |
|---|---|
| `max_hosts` / `max_urls` / `max_web_origins` | 500 / 2000 / 40 |
| `http_rate_per_second` | 5 |
| `katana_max_pages_per_domain` / `katana_crawl_minutes` | 150 / 10 |
| `path_rate_per_second` (dirsearch) | 2 |
| `port_rate_per_second` | 100 |
| `allow_port_scan`, `allow_service_scan`, `allow_path_scan`, `allow_nuclei` | **tắt** |
| `excluded_path_prefixes` | `/logout`, `/signout`, `/delete`, `/checkout` |

### Nuclei

Yêu cầu profile **Deep**, bật Nuclei trong policy, và chọn ít nhất một preset (`technology`, `exposure`, `misconfiguration`, `vulnerability`, `tls_dns`) hoặc template ID đã được rà soát. Catalog template được lưu trong Docker volume nên không bị mất khi build lại worker; lần tải đầu tiên cần Internet.

---

## Dữ liệu chuẩn hóa và xuất kết quả

`GET /api/scans/{id}/export?format=jsonl` xuất mỗi dòng một đối tượng JSON gồm `schema_version`, `type`, `asset`, `scan_id`, `observed_at`, `source`, `discovered_from`, `data`.

- Lọc theo loại: `kind=domain`, `kind=http.origin`, `kind=http.endpoint`, `kind=network.port`.
- `format=txt`: mỗi dòng một tài sản, dùng làm đầu vào cho các tool CLI khác. `format=csv` cũng được hỗ trợ.
- Báo cáo: `/api/scans/{id}/report.md` và `/report.pdf`. Mỗi báo cáo xem trước tối đa 100 quan sát cho mỗi loại; trang tài sản có phân trang và các bản xuất JSONL/CSV chứa đầy đủ dữ liệu.
- Đường dẫn dirsearch trả HTTP 404 được lưu thành `http.path_probe` để không làm phình số endpoint.
- Artifact thô lưu tại `artifacts/<scan-id>`.

## Khi một giai đoạn bị bỏ qua hoặc thất bại

- **Wayback CDX** có thể trả HTTP 429: worker thử lại có giới hạn và ghi nhận vào coverage. Kết quả URLFinder vẫn dùng được riêng.
- **Nmap** chạy sau Naabu; cả hai cần bật quét cổng và có IP/CIDR public được phép.
- **Nuclei** cần profile Deep, đã bật và có template được chọn.
- Tool thiếu hoặc stage lỗi **được ghi vào coverage** thay vì báo là "không có kết quả".
- Không chủ động follow redirect.
- Raw output của tool có thể chứa dữ liệu nhạy cảm — hãy hạn chế quyền truy cập vào hệ thống triển khai.

## Hạn chế

- Độ bao phủ phụ thuộc vào nguồn, giai đoạn, ngân sách và tài sản quan sát được; không quy trình trinh sát bên ngoài nào chứng minh được là bao phủ hoàn toàn.
- UI hiện dùng một token quản trị duy nhất. Hãy triển khai riêng tư; phân quyền nhiều người dùng và audit log là việc tương lai.
- Worker đang cài bản mới nhất của các tool khi build. Với môi trường production nên ghim phiên bản tool và template Nuclei.
- Mỗi lần quét lưu quan sát riêng và so sánh sự hiện diện tài sản; chưa có so sánh theo từng trường, screenshot diff hay crawl có xác thực.
- Không trỏ scanner vào mạng nội bộ hoặc dải IP của bên thứ ba nằm ngoài phạm vi chương trình cho phép.
- Mọi phát hiện từ scanner (Nuclei, dirsearch, httpx…) cần được **xác minh thủ công** trước khi gửi báo cáo.
