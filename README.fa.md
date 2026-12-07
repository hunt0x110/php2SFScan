# php2SFScan

[![CI](https://github.com/hunt0x110/php2SFScan/actions/workflows/ci.yml/badge.svg)](https://github.com/hunt0x110/php2SFScan/actions/workflows/ci.yml)

**اسکنر آسیب‌پذیری PHP / وردپرس بر پایهٔ شواهد — فقط برای آزمایشگاه و تست مجاز.**

> [!WARNING]
> `php2SFScan` را فقط روی سیستم‌هایی اجرا کنید که مالک آن‌ها هستید یا مجوز کتبی و
> صریح برای ارزیابی آن‌ها دارید. اسکن پیش‌فرض غیرمخرب است. `NOT_DETECTED` هرگز
> به معنای «ایمن بودن» نیست.

`php2SFScan` یک اسکنر سبک و کم‌وابستگی برای سه مورد مشخص است:

| حوزهٔ پژوهشی | CVE | مؤلفه |
|---|---|---|
| PHP2Shell | `CVE-2026-109618` | مدیریت shutdown/کمبود حافظه در هستهٔ PHP |
| PHP2Shell | `CVE-2026-109619` | وضعیت global کهنه در PHP |
| XSS2Shell (مرحلهٔ ۱) | `CVE-2026-64638` | XSS بازتابی در `wp-login.php` وردپرس |

ابزار **شواهد** را گزارش می‌کند، نه حدس: هر verdict به سیگنال‌های مشاهده‌شده، سطح
تکرارپذیری و فهرست صریح محدودیت‌ها گره خورده است. هیچ‌گاه شل، اجرای فرمان از راه
دور، آپلود پلاگین یا زنجیرهٔ اکسپلویت تأییدشده ادعا نمی‌کند.

## دو نسخه، یک قرارداد

| نسخه | نقطهٔ ورود | پیش‌نیاز | تست |
|---|---|---|---|
| Python | `python/` — `python3 -m php2sfscan` | Python 3.9+ (تست‌شده روی 3.14)، بدون وابستگی اجباری | ۳۸۰ تست `pytest` |
| Go | `go/` — `go run ./cmd/php2sfscan` | Go 1.22+، بدون وابستگی خارجی | `go vet` + `go test ./...` |

هر دو نسخه همان دستورات، همان گزینه‌ها، همان verdictها و همان schema گزارش (2.0) را
دارند؛ بنابراین گزارش یکی را می‌توان با گزارش دیگری مقایسه کرد.

## اسکرین‌شات‌های یک اجرای واقعی

همهٔ تصاویر زیر از باینری‌های واقعی و روی فیکسچرهای آزمایشگاهی خود مخزن در
loopback گرفته شده‌اند.

### کنسول اپراتور

```text
[1] Scan a domain          RECON
[2] Scan an IP address      NODE
[3] Scan domain + IP        DUAL
[4] CDN-aware domain scan   EDGE
[5] View configuration     INTEL
[6] Exit                    SIGN OFF
```

![کنسول تعاملی: بنر کادردار، خط دامنهٔ مجاز و گزینه‌های برچسب‌خوردهٔ recon](docs/images/03-menu.png)

### یک یافتهٔ تأییدشدهٔ وردپرس همراه با شواهد

![وردپرس 6.9.4 — CONFIRMED_VULNERABLE همراه با شواهد رفتاری](docs/images/07-wp-findings.png)

### هدف وصله‌شده به‌عنوان آسیب‌پذیر گزارش نمی‌شود

![وردپرس وصله‌شدهٔ 7.0.3 — NOT_DETECTED](docs/images/09-wp-patched.png)

### بقیهٔ تصاویر

| تصویر | چه چیزی را نشان می‌دهد |
|---|---|
| ![راهنمای نسخهٔ Python](docs/images/01-python-help.png) | خروجی `--help` نسخهٔ Python: دستورات، گزینه‌های ایمنی، کلیدهای تست فعال |
| ![راهنمای نسخهٔ Go](docs/images/02-go-help.png) | خروجی `--help` نسخهٔ Go: سطح گزینه‌های یکسان |
| ![رد آدرس خصوصی](docs/images/04-refuse-private.png) | رد شدن هدف loopback بدون `--allow-private` |
| ![رد probe فعال](docs/images/05-refuse-probe.png) | رد شدن probe محدود فعال بدون تایپ `yes` |
| ![هدف پاک](docs/images/06-clean.png) | فیکسچر پاک: همهٔ تست‌ها `NOT_APPLICABLE` و بدون یافتهٔ ساختگی |
| ![خلاصه](docs/images/08-wp-summary.png) | شمارش verdictها، یادآوری آزمایشگاهی و هشدار `NOT_DETECTED` |
| ![probe محدود PHP](docs/images/10-php-probe.png) | probe فعال اختیاری روی فیکسچر آزمایشگاهی PHP |
| ![اثر انگشت عمیق](docs/images/11-deep-fingerprint.png) | `--deep-fingerprint`: مشاهدات اضافی همان مبدأ در اثر انگشت |
| ![گزارش JSON](docs/images/12-json.png) | گزارش ماشین‌خوان (schema 2.0) |
| ![تست‌ها](docs/images/13-tests.png) | مجموعهٔ تست Python: `380 passed` |

## شروع سریع

```bash
git clone https://github.com/hunt0x110/php2SFScan.git
cd php2SFScan

# نسخهٔ Python
cd python
python3 -m pip install -e .      # اختیاری؛ ./php2SFScan بدون آن هم کار می‌کند
./php2SFScan --version

# نسخهٔ Go
cd ../go
go build -o php2SFScan ./cmd/php2sfscan
./php2SFScan --version
```

هر دو نقطهٔ ورود رفتار یکسانی دارند:

```bash
python3 -m php2sfscan --version              # php2SFScan 2.1.0 (schema 2.0)
go run ./cmd/php2sfscan --version             # php2SFScan 2.1.0 (schema 2.0)
```

## اول روی آزمایشگاه داخلی امتحان کنید

مخزن فیکسچرهای مصنوعی loopback دارد (نگاه کنید به `docs/testing.md`). این‌ها سرورهای
HTTP معمولی‌اند که یک شرایط مشخص را شبیه‌سازی می‌کنند و عبارت
`SYNTHETIC LAB FIXTURE — not a real vulnerability` را چاپ می‌کنند. هیچ هدف عمومی
لمس نمی‌شود.

```bash
# ترمینال ۱ — اجرای یک هدف آزمایشگاهی
cd python
python3 tools/lab_server.py --scenario wordpress_vulnerable
#   scenario: wordpress_vulnerable
#   target:   http://127.0.0.1:43217/

# ترمینال ۲ — اسکن آن (مجوز و آدرس خصوصی صریحاً اعلام می‌شود)
cd python
./php2SFScan http://127.0.0.1:43217/ --authorized --allow-private
```

نسخهٔ Go همان سرور فیکسچر را دارد:

```bash
cd go
go run ./cmd/labserver --scenario wordpress_vulnerable
```

## معنی verdictها

| Verdict | معنا |
|---|---|
| `CONFIRMED_VULNERABLE` | شواهد رفتاری سیاست همان آسیب‌پذیری را برآورده کرد (در XSS: خود بازتاب؛ زنجیرهٔ RCE تست نشده) |
| `LIKELY_VULNERABLE` | شواهد رفتاری قوی اما ناقص |
| `POTENTIALLY_VULNERABLE` | فقط سوءظن نسخه/پیکربندی یا شواهد رفتاری ضعیف |
| `NOT_DETECTED` | تست پیاده‌سازی‌شده معیارش را ندید — **نه** اثبات ایمنی |
| `INCONCLUSIVE` | شواهد ناکافی، متناقض یا تست کامل نشد |
| `MITIGATED_OR_BLOCKED` | یک کنترل مانع تست شد؛ وضعیت مبدأ نامعلوم می‌ماند |
| `NOT_APPLICABLE` | مؤلفهٔ پیش‌نیاز شناسایی نشد |

## مدل ایمنی

- اسکن پیش‌فرض غیرمخرب و به‌عمد محافظه‌کارانه است.
- probe محدود PHP (`--active-probes`) اختیاری است، به `--authorized` و `--yes`
  (یا تایپ `yes`) نیاز دارد، **یک** درخواست multipart محدود می‌فرستد و حداکثر ۸ MiB است.
- آدرس‌های خصوصی و loopback رد می‌شوند مگر با `--allow-private` برای فیکسچر خودتان؛
  فایل scope (`--scope-file`) بقیه را محدود می‌کند.
- نرخ درخواست، تلاش مجدد، هم‌زمانی و سهمیهٔ درخواست هر هدف اعمال می‌شود.
- هدرهایی مثل `Authorization`، `Cookie` و `X-Api-Key` در گزارش‌ها پاک‌سازی می‌شوند.

## ساختار مخزن

```text
php2SFScan/
├── README.md · README.fa.md · README.ru.md
├── docs/
│   ├── tutorial-en.md · tutorial-fa.md · tutorial-ru.md
│   ├── architecture.md · testing.md · performance.md · upstream_audit.md
│   └── images/                     # ۱۳ اسکرین‌شات از اجرای واقعی
├── python/                         # نسخهٔ Python، تست‌ها، ابزارها، فیکسچرها
└── go/                             # نسخهٔ Go، تست‌ها، lab server
```

## مستندات

- **آموزش:** [English](docs/tutorial-en.md) · [فارسی](docs/tutorial-fa.md) · [Русский](docs/tutorial-ru.md)
- [معماری](docs/architecture.md) — ماژول‌ها، جریان داده و سیاست verdict
- [تست](docs/testing.md) — ۳۸۰ تست، فیکسچرها، پوشش TLS/DNS
- [کارایی](docs/performance.md) — keep-alive، محدودسازی نرخ و نتایج اندازه‌گیری‌شده
- [بازبینی upstream](docs/upstream_audit.md) — چه چیزی و چگونه بررسی شد

## محدودیت‌ها

- فقط همان سه CVE بررسی می‌شود؛ این ابزار یک audit کامل PHP یا وردپرس نیست.
- بنر نسخه می‌تواند پنهان، کهنه، جعلی یا backport شده باشد؛ نسخهٔ تمیز اثبات وصله
  بودن یا نبودن نیست.
- پاسخ CDN/WAF می‌تواند مبدأ را پنهان یا تغییر دهد؛ مشاهده‌ها عدم‌قطعیت را کم می‌کنند
  اما بدون تست صریح مبدأ، وضعیت مبدأ اثبات نمی‌شود.
- probe PHP یک بررسی محدود ناپایداری است، نه اکسپلویت؛ crash یا پاسخ خالی می‌تواند
  دلایل نامرتبط داشته باشد.
- آشکارساز وردپرس JavaScript اجرا نمی‌کند، احراز هویت نمی‌کند، application password
  نمی‌سازد، پلاگین آپلود نمی‌کند و شل اجرا نمی‌کند.
- رفتار واقعی DNS/TLS به resolver محیط و زنجیرهٔ گواهی بستگی دارد.

## مجوز

MIT © ۲۰۲۶ Rez Hunting — فایل [LICENSE](LICENSE) را ببینید. استفاده، تغییر و بازتوزیع کد
از جمله استفادهٔ تجاری آزاد است، به شرط حفظ متن حق نشر و اجازه‌نامه. نرم‌افزار «همان‌گونه
که هست» و بدون هیچ ضمانتی ارائه می‌شود و مسئولیت ماندن در محدودهٔ تست مجاز با شماست.

## اعتبار

ساختهٔ **Rez Hunting** — <https://github.com/hunt0x110>. اطلاعات اعتبار و بیانیهٔ
عدم کپی کد در [`NOTICE`](python/NOTICE) (نسخهٔ Python) و [`NOTICE`](go/NOTICE)
(نسخهٔ Go) آمده است.
