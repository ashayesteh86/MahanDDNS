# Mahan DDNS

پنل و سرویس فارسی که IP عمومی سرور (IPv4 و IPv6) را هر چند دقیقه بررسی می‌کند و رکوردهای A و AAAA را از طریق API کلودفلر به‌روز نگه می‌دارد.

## امکانات

- چند توکن API کلودفلر (رمزنگاری‌شده ذخیره می‌شوند) و انتخاب زون از فهرست
- رکورد A و AAAA جدا؛ اگر رکورد نبود ساخته می‌شود؛ پروکسی (ابر نارنجی) و TTL برای هر رکورد
- تشخیص IP از چند منبع (Cloudflare trace، ipify، icanhazip، ifconfig.co) با رأی‌گیری؛ فقط IP عمومی پذیرفته می‌شود
- کلودفلر فقط وقتی IP عوض شود صدا زده می‌شود، و هر ساعت یک بار رکوردها بازبینی می‌شوند (اگر کسی دستی عوضشان کرد)
- تاریخچه تغییر IP، به‌روزرسانی‌ها و خطاها
- هشدار تلگرام برای تغییر IP و خطا (فقط وقتی رکوردی تازه خراب شود)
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
| `COOKIE_SECURE` | — | `1` وقتی پنل پشت HTTPS است |
| `DDNS_ENC_KEY` | فایل `data/secret.key` | کلید Fernet رمزنگاری توکن‌ها |

پشتیبان: کل پوشه `data/` (پایگاه داده SQLite و کلیدها) را با هم نگه دارید؛ بدون `secret.key` توکن‌ها قابل خواندن نیستند.

## توسعه

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements-dev.txt
.venv/bin/python -m pytest -q
```
