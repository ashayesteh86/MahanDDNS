# Mahan DDNS

[English](README.md) · **فارسی**

پنل و سرویس فارسی که IP عمومی سرور (IPv4 و IPv6) را هر چند دقیقه بررسی می‌کند و رکوردهای A و AAAA را از طریق API کلودفلر به‌روز نگه می‌دارد. همهٔ رکوردهای DNS را هم مدیریت می‌کند و گواهی SSL رایگان Let's Encrypt را فقط با رکورد DNS می‌گیرد (با خروجی PFX برای ویندوز).

![داشبورد](docs/screenshots/fa/dashboard.png)

| گواهی SSL (Let's Encrypt) | ساخت PFX برای ویندوز |
|---|---|
| ![گواهی SSL](docs/screenshots/fa/certs.png) | ![PFX](docs/screenshots/fa/pfx.png) |

![مدیریت DNS](docs/screenshots/fa/dns.png)

![کاربران](docs/screenshots/fa/users.png)

<sub>عکس‌ها با داده‌های نمایشی (example.com) گرفته شده‌اند.</sub>

## امکانات

- چند توکن API کلودفلر (رمزنگاری‌شده ذخیره می‌شوند) و انتخاب زون از فهرست
- رکورد A و AAAA جدا؛ اگر رکورد نبود ساخته می‌شود؛ پروکسی (ابر نارنجی) و TTL برای هر رکورد
- تشخیص IP از چند منبع (Cloudflare trace، ipify، icanhazip، ifconfig.co) با رأی‌گیری؛ فقط IP عمومی پذیرفته می‌شود
- کلودفلر فقط وقتی IP عوض شود صدا زده می‌شود، و هر ساعت یک بار رکوردها بازبینی می‌شوند (اگر کسی دستی عوضشان کرد)
- صفحه «مدیریت DNS»: نمایش همه نوع رکوردهای دامنه و افزودن، ویرایش و حذف دستی آن‌ها؛ رکوردهای زیر DDNS از تغییر IP و حذف دستی محافظت می‌شوند
- صفحه «گواهی SSL»: گواهی Let's Encrypt فقط با تأیید DNS (DNS-01): رکورد TXT `_acme-challenge` در کلودفلر ساخته و بعد پاک می‌شود؛ نام ستاره‌دار (wildcard)، کلید RSA یا ECDSA، سرور اصلی یا آزمایشی (staging)، تمدید خودکار (پیش‌فرض ۳۰ روز مانده به انقضا) با هشدار تلگرام
- دانلود گواهی: PFX با رمز برای ویندوز / IIS (AES-256، یا 3DES برای ویندوز سرور ۲۰۱۶ و قدیمی‌تر)، ZIP، `fullchain.pem`، `privkey.pem`، `cert.pem`، `chain.pem`؛ فایل‌های PEM روی سرور هم در `data/certs/<id>-<domain>/` نوشته می‌شوند تا سرویس‌های دیگر آن را mount کنند
- تاریخچه تغییر IP، به‌روزرسانی‌ها، گواهی‌ها و خطاها
- هشدار تلگرام برای تغییر IP و خطا (فقط وقتی رکوردی تازه خراب شود)
- دو زبان فارسی و انگلیسی برای همهٔ صفحه‌ها، پیام‌ها، تاریخچه و هشدارهای تلگرام؛ با دکمهٔ بالای صفحه عوض می‌شود
- کاربران با سه سطح دسترسی: مدیر (همه چیز)، اپراتور (رکوردها، DNS و گواهی‌ها) و فقط مشاهده (بدون تغییر و بدون کلید خصوصی)؛ تغییرها با نام کاربر ثبت می‌شوند
- ورود با رمز، محافظت CSRF، محدودیت تلاش ورود؛ پوسته Mahan / Mahan-Orbit

## توکن کلودفلر

My Profile › API Tokens › Create Token › قالب **Edit zone DNS**:
`Zone · DNS · Edit` و `Zone · Zone · Read`، با Zone Resources محدود به دامنه‌های لازم.

## اجرا

```bash
mkdir -p data && sudo chown 10001 data
docker compose up -d --build
docker logs mahan-ddns   # کد راه‌اندازی اولین ورود
```

پنل روی پورت `8140` (متغیر `PORT`). کانتینر با `network_mode: host` اجرا می‌شود تا IPv4 و IPv6 واقعی سرور را ببیند.

در اولین ورود، کد راه‌اندازی (از لاگ کانتینر یا `data/setup-code.txt`) و نام و رمز مدیر را وارد کنید.

| متغیر | پیش‌فرض | کار |
|---|---|---|
| `PORT` / `HOST` | `8140` / `0.0.0.0` | آدرس پنل |
| `TZ` | `Asia/Dubai` | منطقه زمانی نمایش |
| `DEFAULT_LANG` | `fa` | زبان اول نصب تازه (`fa` یا `en`)؛ بعداً از تنظیمات عوض می‌شود |
| `COOKIE_SECURE` | — | `1` وقتی پنل پشت HTTPS است |
| `DDNS_ENC_KEY` | فایل `data/secret.key` | کلید Fernet رمزنگاری توکن‌ها |

پشتیبان: کل پوشه `data/` (پایگاه داده SQLite و کلیدها) را با هم نگه دارید؛ بدون `secret.key` توکن‌ها قابل خواندن نیستند.

## توسعه

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements-dev.txt
.venv/bin/python -m pytest -q
```

## مجوز

[MIT](LICENSE). فونت Vazirmatn مجوز جدای خودش را دارد: [SIL OFL](app/static/mahan-theme/fonts/OFL.txt).
