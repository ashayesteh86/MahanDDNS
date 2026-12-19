"""Two panel languages. Persian is the source text everywhere (code, templates, database); EN below holds the English.

Text is translated when it is shown, not when it is stored, so old history rows, errors and certificate reports
follow the language of whoever is reading. `{0}` marks a value; stored text with a value in it is matched back to
its pattern. tests/test_i18n.py fails when a text has no English."""
from __future__ import annotations

import re

LANGS = {"fa": "فارسی", "en": "English"}
_FA = re.compile("[\u0600-\u06FF]")
_SLOT = re.compile(r"\{(\d)\}")

EN = {
    # menu and frame
    "مدیریت": "Manage", "داشبورد": "Dashboard", "رکوردهای DDNS": "DDNS records", "مدیریت DNS": "DNS management",
    "گواهی SSL": "SSL certificates", "توکن‌های کلودفلر": "Cloudflare tokens", "تاریخچه": "History",
    "تنظیمات": "Settings", "نسخه": "Version", "منو": "Menu", "تغییر پوسته": "Change theme",
    "روشن / تیره": "Light / dark", "خروج": "Sign out", "به‌روزرسانی DNS کلودفلر": "Cloudflare DNS updater",
    "گواهی SSL · Mahan DDNS": "SSL certificates · Mahan DDNS", "مدیریت DNS · Mahan DDNS": "DNS management · Mahan DDNS",
    "ورود · Mahan DDNS": "Sign in · Mahan DDNS",
    # common words
    "نام": "Name", "نوع": "Type", "وضعیت": "Status", "مقدار": "Value", "توضیح": "Comment", "زمان": "Time",
    "رکورد": "Record", "رکوردها": "Records", "همه": "All", "حذف": "Delete", "ویرایش": "Edit", "ذخیره": "Save",
    "انصراف": "Cancel", "بستن": "Close", "دانلود": "Download", "روشن": "On", "خاموش": "Off", "☁️ روشن": "☁️ On",
    "فعال": "Active", "خودکار": "Automatic", "و": "and", "توکن": "Token", "جستجو": "Search", "جستجو…": "Search…",
    "پروکسی": "Proxy", "دامنه (زون)": "Domain (zone)", "آزمایش": "Test", "گزارش": "Report",
    "در حال بارگذاری…": "Loading…", "در حال بررسی…": "Checking…", "در حال فرستادن…": "Sending…",
    "در حال افزودن…": "Adding…", "در حال همگام‌سازی…": "Syncing…", "خطا": "Error", "خطا: {0}": "Error: {0}",
    "{0} خطا": "Errors: {0}", "در انتظار": "Waiting", "اول یک": "First add a", "توکن کلودفلر": "Cloudflare token",
    "اضافه کنید.": "to get started.",
    # dashboard
    "بررسی و همگام‌سازی الان": "Check and sync now", "IPv4 عمومی": "Public IPv4", "IPv6 عمومی": "Public IPv6",
    "پیدا نشد": "Not found", "رکورد A": "A records", "رکورد AAAA": "AAAA records",
    "سرور IPv6 عمومی ندارد": "The server has no public IPv6", "{0} به‌روز": "Up to date: {0}", "{0} دیگر": "Other: {0}",
    "آخرین بررسی": "Last check", "هر {0} دقیقه": "Every {0} min",
    "هنوز توکن کلودفلری اضافه نشده.": "No Cloudflare token yet.", "افزودن توکن": "Add a token",
    "وضعیت رکوردها": "Record status", "رکوردی تعریف نشده": "No records yet", "آخرین رویدادها": "Latest events",
    "هنوز تغییری ثبت نشده": "No changes yet", "به‌روز": "Up to date", "IP ندارد": "No IP",
    "هیچ IP عمومی پیدا نشد": "No public IP was found",
    # sign-in
    "ساخت حساب مدیر (اولین ورود)": "Create the admin account (first sign-in)", "ورود به پنل": "Sign in to the panel",
    "کد راه‌اندازی": "Setup code", "با": "Shown by", "روی سرور دیده می‌شود.": "on the server.",
    "نام کاربری": "Username", "رمز عبور": "Password", "تکرار رمز": "Repeat password",
    "ساخت حساب و ورود": "Create account and sign in", "ورود": "Sign in",
    "CSRF token mismatch — صفحه را تازه کنید": "CSRF token mismatch — reload the page",
    "تلاش زیاد؛ ۱۰ دقیقه بعد دوباره امتحان کنید": "Too many attempts; try again in 10 minutes",
    "کد راه‌اندازی اشتباه است (در لاگ کانتینر هست)": "Wrong setup code (it is in the container log)",
    "رمز باید حداقل ۸ حرف و هر دو بار یکسان باشد": "The password needs at least 8 characters and must match both times",
    "نام کاربری یا رمز اشتباه است": "Wrong username or password",
    "کاربر مدیر {0} ساخته شد": "Admin user {0} created",
    # tokens
    "افزودن توکن API": "Add an API token", "نام (برای خودتان)": "Name (for yourself)", "مثلاً Mahanet": "e.g. My company",
    "در داشبورد کلودفلر: My Profile › API Tokens › Create Token › قالب «Edit zone DNS». دسترسی‌ها:":
        "In the Cloudflare dashboard: My Profile › API Tokens › Create Token › “Edit zone DNS” template. Permissions:",
    "؛ زون‌ها را محدود به دامنه‌های لازم کنید. توکن رمزنگاری‌شده ذخیره می‌شود و دیگر نمایش داده نمی‌شود.":
        "; limit the zones to the domains you need. The token is stored encrypted and is never shown again.",
    "در حال بررسی توکن…": "Checking the token…", "بررسی و ذخیره": "Check and save", "توکن‌های ذخیره‌شده": "Saved tokens",
    "توکن «{0}» و {1} رکورد وابسته از پنل حذف شود؟ (در کلودفلر چیزی پاک نمی‌شود)":
        "Delete the token “{0}” and its DDNS records ({1}) from the panel? (Nothing is deleted on Cloudflare)",
    "هنوز توکنی اضافه نشده": "No tokens yet", "توکن پذیرفته نشد: {0}": "The token was not accepted: {0}",
    "توکن ذخیره شد": "Token saved", "{0} زون در دسترس است": "Zones available: {0}", "توکن سالم است": "The token works",
    "زون‌ها: {0}": "Zones: {0}",
    "توکن و رکوردهای DDNS وابسته از پنل حذف شدند (در کلودفلر چیزی پاک نشد). گواهی‌های SSL آن می‌مانند ولی تا توکن دیگری نگیرند تمدید نمی‌شوند":
        "The token and its DDNS records were removed from the panel (nothing was deleted on Cloudflare). "
        "Its SSL certificates stay, but they can no longer be renewed",
    # DDNS records
    "همگام‌سازی همه": "Sync all", "افزودن رکورد": "Add a record", "نام رکورد": "Record name",
    "«@» یعنی خود دامنه؛ مثلاً": "“@” means the domain itself; for example",
    "اگر نبود، بساز": "Create it if missing",
    "اگر رکورد از قبل در کلودفلر هست، فقط IP آن عوض می‌شود. برای SIP، VPN و سرویس‌های غیر وب پروکسی را خاموش بگذارید.":
        "If the record already exists on Cloudflare, only its IP changes. Keep the proxy off for SIP, VPN and other non-web services.",
    "افزودن و همگام‌سازی": "Add and sync", "رکوردهای موجود در کلودفلر": "Existing Cloudflare records",
    "همه نوع‌ها و ویرایش دستی": "All types and manual editing",
    "افزودن انتخاب‌شده‌ها به DDNS": "Add selected to DDNS",
    "رکوردهای A و AAAA را می‌توان به DDNS سپرد؛ بعد از افزودن، IP آن‌ها با IP عمومی همین سرور یکی می‌شود.":
        "A and AAAA records can be handed to DDNS; once added, their IP becomes this server's public IP.",
    "IP فعلی": "Current IP", "آخرین همگام‌سازی": "Last sync", "تغییر پروکسی": "Switch the proxy",
    "همگام‌سازی این رکورد": "Sync this record", "توقف": "Pause", "فعال‌سازی": "Enable",
    "{0} ({1}) از پنل حذف شود؟ رکورد در کلودفلر باقی می‌ماند.":
        "Remove {0} ({1}) from the panel? The record stays on Cloudflare.",
    "زونی در دسترس این توکن نیست": "This token has no zones", "({0} رکورد A/AAAA از {1})": "(A/AAAA: {0} of {1})",
    "در DDNS": "In DDNS", "همین سرور": "This server", "انتخاب {0}": "Select {0}",
    "افزودن {0} رکورد به DDNS": "Add selected to DDNS ({0})", "بدون IP": "no IP",
    "این رکوردها به IP همین سرور تغییر می‌کنند:": "These records will be changed to this server's IP:", "ادامه؟": "Continue?",
    "زون را انتخاب کنید": "Choose a zone", "حداقل یکی از A یا AAAA را انتخاب کنید": "Choose at least one of A or AAAA",
    "نام رکورد درست نیست": "The record name is not valid", "این رکورد قبلاً اضافه شده است": "This record is already added",
    "{0} اضافه و همگام شد": "{0} was added and synced",
    "رکوردی انتخاب نشد یا همه قبلاً در DDNS بودند": "No record was selected, or all were already in DDNS",
    "{0} رکورد به DDNS اضافه و همگام شد": "Records added to DDNS and synced: {0}",
    "رکورد از پنل حذف شد (رکورد کلودفلر دست نخورد)": "The record was removed from the panel (Cloudflare was not touched)",
    "{0} رکورد بررسی شد": "Records checked: {0}", "{0} تغییر": "Changes: {0}",
    "رکورد در کلودفلر نیست و ساختن خودکار خاموش است": "The record is not on Cloudflare and automatic creation is off",
    # DNS management
    "تازه‌سازی": "Refresh", "رکورد جدید": "New record", "نام، مقدار یا توضیح": "Name, value or comment",
    "نام («@» یعنی خود دامنه)": "Name (“@” is the domain itself)", "اولویت": "Priority",
    "پروکسی کلودفلر (ابر نارنجی)": "Cloudflare proxy (orange cloud)", "ذخیره در کلودفلر": "Save to Cloudflare",
    "۱ دقیقه": "1 minute", "۲ دقیقه": "2 minutes", "۵ دقیقه": "5 minutes", "۱۰ دقیقه": "10 minutes",
    "۳۰ دقیقه": "30 minutes", "۱ ساعت": "1 hour", "۴ ساعت": "4 hours", "۱۲ ساعت": "12 hours", "۱ روز": "1 day",
    "{0} ثانیه": "{0} seconds", "وزن": "Weight", "پورت": "Port", "مقصد": "Target", "پرچم": "Flags",
    "برچسب (issue، issuewild، iodef)": "Tag (issue, issuewild, iodef)", "آدرس IPv4": "IPv4 address",
    "آدرس IPv6": "IPv6 address", "متن": "Text", "سرور ایمیل": "Mail server", "نیم‌سرور": "Name server",
    "نام میزبان": "Host name", "دوباره وارد شوید": "Sign in again",
    "دامنه‌ای در دسترس این توکن نیست": "This token has no domains",
    "در حال خواندن رکوردها از کلودفلر…": "Reading records from Cloudflare…", "رکوردی پیدا نشد": "No records found",
    "داده رکورد (JSON)": "Record data (JSON)", "ویرایش رکورد": "Edit record", "رکورد جدید در {0}": "New record in {0}",
    "نام و IP این رکورد را DDNS نگه می‌دارد. برای تغییر دستی، اول آن را در «رکوردهای DDNS» حذف کنید.":
        "DDNS keeps the name and IP of this record. To change them by hand, remove it from “DDNS records” first.",
    "این رکورد به Cloudflare Tunnel وصل است؛ با تغییر مقدار یا خاموش کردن پروکسی، سرویس پشت آن از دسترس خارج می‌شود.":
        "This record points to a Cloudflare Tunnel; changing its value or turning the proxy off takes the service behind it offline.",
    "نام رکورد را وارد کنید؛ برای خود دامنه @ بزنید": "Enter the record name; use @ for the domain itself",
    "JSON درست نیست": "The JSON is not valid", "همه خانه‌ها را پر کنید": "Fill in every field",
    "رکورد در کلودفلر ویرایش شد": "The record was updated on Cloudflare",
    "رکورد در کلودفلر ساخته شد": "The record was created on Cloudflare",
    "{0} زیر DDNS است؛ اول آن را در «رکوردهای DDNS» حذف کنید.": "{0} is under DDNS; remove it from “DDNS records” first.",
    "این رکورد برای همیشه از کلودفلر حذف شود؟": "Permanently delete this record from Cloudflare?",
    "رکورد از کلودفلر حذف شد": "The record was deleted from Cloudflare", "حذف نشد: {0}": "Not deleted: {0}",
    "TTL درست نیست": "The TTL is not valid", "داده رکورد درست نیست": "The record data is not valid",
    "مقدار رکورد خالی است": "The record value is empty",
    "برای A یک IPv4 و برای AAAA یک IPv6 معتبر وارد کنید": "Enter a valid IPv4 for A, or a valid IPv6 for AAAA",
    "اولویت MX باید عددی بین ۰ تا ۶۵۵۳۵ باشد": "The MX priority must be a number from 0 to 65535",
    "این دامنه در دسترس توکن نیست": "The token cannot access this domain", "نوع رکورد را انتخاب کنید": "Choose a record type",
    "این رکورد دیگر در کلودفلر نیست؛ فهرست را تازه کنید": "This record is no longer on Cloudflare; refresh the list",
    "این رکورد در این فاصله عوض شده؛ فهرست را تازه کنید و دوباره ویرایش کنید":
        "This record has changed in the meantime; refresh the list and edit it again",
    "نام و IP این رکورد دست DDNS است؛ اول آن را از DDNS بردارید":
        "DDNS controls the name and IP of this record; remove it from DDNS first",
    "این رکورد زیر DDNS است؛ اول آن را از DDNS بردارید": "This record is under DDNS; remove it from DDNS first",
    # certificates
    "گواهی جدید": "New certificate", "نوع کلید": "Key type", "سرور Let's Encrypt": "Let's Encrypt server",
    "اصلی (گواهی معتبر)": "Production (trusted certificate)",
    "آزمایشی (staging، فقط برای امتحان)": "Staging (for testing only)", "ایمیل (اختیاری)": "Email (optional)",
    "دامنه‌ها (هر خط یکی؛ نام ستاره‌دار هم می‌شود)": "Domains (one per line; wildcard names work too)",
    "تمدید خودکار": "Automatic renewal", "تمدید خودکار: {0}": "Automatic renewal: {0}",
    "روش تأیید فقط رکورد DNS است: پنل رکورد TXT": "Domains are verified by DNS record only: the panel creates the TXT record",
    "را در کلودفلر می‌سازد، Let's Encrypt آن را می‌خواند و بعد رکورد پاک می‌شود. پورتی لازم نیست باز باشد و دامنه لازم نیست به این سرور اشاره کند. برای ویندوز و IIS کلید RSA 2048 مطمئن‌تر است. سرور اصلی برای هر مجموعه دامنه هفته‌ای ۵ گواهی می‌دهد؛ برای امتحان «آزمایشی» را انتخاب کنید (مرورگر آن را قبول نمی‌کند).":
        "on Cloudflare, Let's Encrypt reads it, and the record is then deleted. No port has to be open and the domain does "
        "not have to point to this server. For Windows and IIS, an RSA 2048 key is the safer choice. The production server "
        "issues 5 certificates a week for the same set of domains; choose “Staging” for tests (browsers do not trust it).",
    "گرفتن گواهی": "Get certificate", "گواهی‌ها": "Certificates", "آزمایشی": "Staging", "معتبر": "Valid",
    "در حال گرفتن…": "Issuing…", "اعتبار تا": "Valid until", "({0} روز مانده)": "(days left: {0})", "توکن: {0}": "Token: {0}",
    "حذف شده": "deleted", "فایل‌ها روی سرور:": "Files on the server:", "· صادرکننده:": "· Issuer:",
    "گزارش آخرین تلاش": "Report of the last attempt", "PFX برای ویندوز / IIS…": "PFX for Windows / IIS…",
    "ZIP (همهٔ فایل‌های PEM)": "ZIP (all PEM files)", "تمدید الان": "Renew now", "تلاش دوباره": "Try again",
    "خاموش کردن تمدید": "Turn renewal off", "روشن کردن تمدید": "Turn renewal on",
    "گواهی {0} از پنل و پوشهٔ certs حذف شود؟ سرورهایی که آن را نصب کرده‌اند تا تاریخ انقضا کار می‌کنند.":
        "Delete the certificate for {0} from the panel and the certs folder? Servers that already use it keep working until it expires.",
    "هنوز گواهی‌ای گرفته نشده": "No certificates yet", "تمدید چند روز پیش از انقضا": "Renew this many days before expiry",
    "پیام تلگرام برای صدور، تمدید و خطای گواهی": "Telegram message when a certificate is issued, renewed or fails",
    "بررسی هر ساعت انجام می‌شود؛ اگر تمدید نشد، ۶ ساعت بعد دوباره امتحان می‌شود. گواهی تمدیدشده در پوشهٔ certs جایگزین می‌شود، ولی در ویندوز باید PFX جدید را دوباره نصب کنید.":
        "Checked every hour; a failed renewal is tried again after 6 hours. A renewed certificate replaces the files in the "
        "certs folder, but on Windows you have to install the new PFX yourself.",
    "ساخت PFX": "Create PFX", "رمز فایل": "File password",
    "سازگار با ویندوز سرور ۲۰۱۶ و قدیمی‌تر (رمزنگاری 3DES)": "Compatible with Windows Server 2016 and older (3DES encryption)",
    "بدون این گزینه، فایل با AES-256 ساخته می‌شود که ویندوز سرور ۲۰۱۹ به بعد و ویندوز ۱۰/۱۱ باز می‌کنند. کلید خصوصی و زنجیرهٔ گواهی داخل فایل است. نصب در IIS: Server Certificates › Import، یا در PowerShell:":
        "Without this option the file uses AES-256, which Windows Server 2019 and later and Windows 10/11 can open. The file "
        "contains the private key and the certificate chain. To install it in IIS: Server Certificates › Import, or in PowerShell:",
    "دانلود PFX": "Download PFX", "رمز حداقل ۴ حرف باشد": "The password needs at least 4 characters",
    "رمز PFX حداقل ۴ حرف": "The PFX password needs at least 4 characters", "دو رمز یکسان نیستند": "The passwords do not match",
    "ایمیل درست نیست": "The email address is not valid",
    "درخواست فرستاده شد؛ معمولاً یکی دو دقیقه طول می‌کشد": "Request sent; it usually takes a minute or two",
    "گرفتن دوبارهٔ گواهی شروع شد": "Requesting the certificate again",
    "این گواهی در حال گرفتن است؛ کمی بعد حذف کنید": "This certificate is being issued; delete it a little later",
    "گواهی از پنل حذف شد": "The certificate was deleted from the panel",
    "تنظیمات تمدید ذخیره شد": "Renewal settings saved", "نام «{0}» درست نیست": "The name “{0}” is not valid",
    "حداقل یک دامنه وارد کنید": "Enter at least one domain", "هر گواهی حداکثر ۱۰۰ نام دارد": "A certificate can hold at most 100 names",
    # certificate progress report
    "در صف": "Queued", "سرورهای DNS زون پیدا نشد؛ ۳۰ ثانیه صبر می‌کنم": "The zone's name servers were not found; waiting 30 seconds",
    "رکوردها روی همهٔ سرورهای DNS کلودفلر دیده شد": "The records are visible on all Cloudflare name servers",
    "هنوز همه‌جا دیده نمی‌شود؛ با این حال ادامه می‌دهم": "Not visible everywhere yet; continuing anyway",
    "تأیید نشد": "Validation failed", "تأیید نشد — {0}": "Validation failed — {0}",
    "Let's Encrypt دیر جواب داد؛ دوباره امتحان کنید": "Let's Encrypt took too long to answer; try again",
    "توکن کلودفلر این گواهی حذف شده؛ گواهی را با توکن دیگری بسازید":
        "The Cloudflare token of this certificate was deleted; create the certificate with another token",
    "خواندن زون‌های کلودفلر": "Reading the Cloudflare zones",
    "«{0}» در هیچ‌کدام از زون‌های این توکن نیست": "“{0}” is not in any zone of this token",
    "اتصال به Let's Encrypt": "Connecting to Let's Encrypt", "اتصال به Let's Encrypt (آزمایشی)": "Connecting to Let's Encrypt (staging)",
    "Let's Encrypt برای {0} آزمون DNS نداد": "Let's Encrypt offered no DNS challenge for {0}",
    "{0} رکورد TXT ساخته شد: {1}": "TXT records created ({0}): {1}",
    "Let's Encrypt در حال بررسی رکوردهاست": "Let's Encrypt is checking the records",
    "مالکیت دامنه‌ها از قبل تأیید شده است": "The domains were already validated",
    "گواهی گرفته شد؛ اعتبار تا {0}": "Certificate issued; valid until {0}",
    "رکوردهای TXT موقت پاک شد": "The temporary TXT records were deleted",
    "کار نیمه‌تمام ماند (راه‌اندازی دوباره)": "Interrupted by a restart",
    # history
    "مقدار قبلی": "Old value", "مقدار جدید": "New value", "رویدادی ثبت نشده": "No events", "تغییر IP سرور": "Server IP changed",
    "رکورد به‌روز شد": "Record updated", "رکورد ساخته شد": "Record created", "افزودن دستی": "Added by hand",
    "ویرایش دستی": "Edited by hand", "حذف دستی": "Deleted by hand", "خطای گواهی": "Certificate error",
    "حذف گواهی": "Certificate deleted", "سیستم": "System", "IP عمومی سرور عوض شد": "The server's public IP changed",
    "دستی، توسط {0}": "By hand, by {0}", "صدور، توسط {0}": "Issued, by {0}", "تمدید، توسط {0}": "Renewed, by {0}",
    "نام: {0}": "Name: {0}", "پروکسی: {0}": "Proxy: {0}", "توضیح: {0}": "Comment: {0}",
    "توسط {0} (گواهی باطل نشد، فقط از پنل و پوشهٔ certs پاک شد)": "By {0} (not revoked, only removed from the panel and the certs folder)",
    # settings
    "بررسی IP": "IP check", "فاصله بررسی (ثانیه)": "Check interval (seconds)",
    "حداقل ۶۰. IP هر بار بررسی می‌شود؛ کلودفلر فقط وقتی تغییری باشد صدا زده می‌شود.":
        "At least 60. The IP is checked every time; Cloudflare is called only when something changed.",
    "بازبینی رکوردها در کلودفلر (ثانیه)": "Re-check records on Cloudflare (seconds)",
    "اگر کسی دستی رکورد را عوض کند، حداکثر بعد از این مدت درست می‌شود.": "If someone changes a record by hand, it is corrected within this time.",
    "نام سرور (در پیام‌ها)": "Server name (in messages)", "بررسی IPv4": "Check IPv4", "بررسی IPv6": "Check IPv6",
    "زبان پیش‌فرض و پیام‌های تلگرام": "Default language and Telegram messages",
    "هر کس زبان خودش را با دکمهٔ بالای صفحه عوض می‌کند.": "Each person can switch their own language with the button at the top.",
    "هشدار تلگرام": "Telegram alerts", "توکن ربات": "Bot token",
    "ذخیره شده — برای تغییر وارد کنید، - برای حذف": "Saved — type a new one to change it, - to delete it",
    "وقتی IP رکوردی عوض شد": "When the IP of a record changes", "وقتی رکوردی خطا داد": "When a record fails",
    "ذخیره تنظیمات": "Save settings", "اول توکن ربات را ذخیره کنید": "Save the bot token first",
    "ارسال پیام آزمایشی": "Send a test message", "تغییر رمز": "Change password", "رمز فعلی": "Current password",
    "رمز جدید": "New password", "تکرار رمز جدید": "Repeat new password", "تنظیمات ذخیره شد": "Settings saved",
    "ارسال نشد: {0}": "Not sent: {0}", "پیام آزمایشی فرستاده شد": "Test message sent", "رمز فعلی اشتباه است": "The current password is wrong",
    "رمز جدید باید حداقل ۸ حرف و هر دو بار یکسان باشد": "The new password needs at least 8 characters and must match both times",
    "رمز عوض شد": "Password changed",
    # users
    "کاربران": "Users", "کاربر جدید": "New user", "سطح دسترسی": "Access level", "مدیر": "Admin", "اپراتور": "Operator",
    "فقط مشاهده": "View only", "ساخت کاربر": "Create user", "آخرین ورود": "Last sign-in", "غیرفعال": "Disabled",
    "شما": "You", "ویرایش کاربر": "Edit user", "رمز جدید (خالی = بدون تغییر)": "New password (empty = no change)",
    "حساب فعال است": "Account is enabled", "کاربر {0} حذف شود؟": "Delete the user {0}?",
    "مدیر: همه چیز، با کاربران، توکن‌ها و تنظیمات. اپراتور: رکوردها، مدیریت DNS و گواهی‌ها، بدون کاربران، توکن‌ها و تنظیمات. فقط مشاهده: دیدن همهٔ رکوردها و گواهی‌ها، بدون تغییر و بدون دانلود کلید خصوصی.":
        "Admin: everything, including users, tokens and settings. Operator: records, DNS management and certificates, but not "
        "users, tokens or settings. View only: sees all records and certificates, cannot change anything or download private keys.",
    "حساب خودتان را از اینجا نمی‌شود تغییر داد": "You cannot change your own account here",
    "نام کاربری باید ۲ تا ۴۰ حرف انگلیسی، عدد یا . _ - @ باشد": "The username must be 2 to 40 letters, digits or . _ - @",
    "این نام کاربری قبلاً ساخته شده است": "This username already exists", "کاربر {0} ساخته شد": "User {0} created",
    "کاربر {0} ذخیره شد": "User {0} saved", "کاربر {0} حذف شد": "User {0} deleted",
    "کاربر ساخته شد: {0}، توسط {1}": "User created: {0}, by {1}", "کاربر حذف شد": "User deleted", "توسط {0}": "By {0}",
    "سطح دسترسی: {0} → {1}": "Access level: {0} → {1}", "فعال شد": "Enabled", "غیرفعال شد": "Disabled",
    "کاربر ساخته شد: {0}": "User created: {0}", "دامنه‌ها": "Domains", "دامنه‌ها: {0}": "Domains: {0}", "دامنه‌ها: {0} → {1}": "Domains: {0} → {1}",
    "همهٔ دامنه‌ها": "All domains", "فقط این دامنه‌ها": "Only these domains", "حداقل یک دامنه انتخاب کنید": "Choose at least one domain",
    "نام دامنه درست نیست": "The domain name is not valid", "این دامنه در دسترس شما نیست": "You do not have access to this domain",
    "این دامنه‌ها در دسترس شما نیست: {0}": "You do not have access to these domains: {0}",
    "مدیر همیشه به همهٔ دامنه‌ها دسترسی دارد.": "An admin always has access to all domains.",
    "کاربر محدود، رکوردها، گواهی‌ها و تاریخچهٔ دامنه‌های دیگر را نمی‌بیند.": "A limited user does not see the records, certificates or history of other domains.",
    "فهرست دامنه‌ها از کلودفلر خوانده نشد: {0}": "The list of domains could not be read from Cloudflare: {0}",
    "دامنه‌ای پیدا نشد": "No domains found", "دسترسی شما محدود به این دامنه‌هاست: {0}": "Your access is limited to these domains: {0}",
    "دسترسی ندارید": "No access", "سطح دسترسی شما اجازهٔ این کار را نمی‌دهد": "Your access level does not allow this",
    "بازگشت به داشبورد": "Back to the dashboard", "هنوز توکنی نیست؛ مدیر پنل باید آن را اضافه کند.": "No token yet; an admin has to add one.",
    # Telegram
    "پیام آزمایشی": "Test message", "گواهی صادر شد": "Certificate issued", "گواهی تمدید شد": "Certificate renewed",
    "گرفتن گواهی نشد": "Certificate request failed", "تا {0}": "Until {0}",
}


def _fill(text: str, args) -> str:
    return _SLOT.sub(lambda m: str(args[int(m.group(1))]) if int(m.group(1)) < len(args) else m.group(0), text)


def _pattern(src: str) -> re.Pattern:
    out, pos = "", 0
    for m in _SLOT.finditer(src):
        out += re.escape(src[pos:m.start()]) + f"(?P<v{m.group(1)}>.*?)"
        pos = m.end()
    return re.compile(out + re.escape(src[pos:]), re.S)


# the pattern with the most fixed text is tried first, so a specific text wins over a general one
_PATTERNS = [(_pattern(k), v) for k, v in sorted(EN.items(), key=lambda kv: -len(_SLOT.sub("", kv[0]))) if _SLOT.search(k)]


def tr(text, lang: str, *args) -> str:
    """The text in this language. Text without a translation (names, Cloudflare errors) comes back as it is."""
    text = "" if text is None else str(text)
    if args:
        return _fill(EN.get(text, text) if lang == "en" else text, args)
    if lang != "en" or not _FA.search(text):
        return text
    if text in EN:
        return EN[text]
    if " · " in text:
        return " · ".join(tr(part, lang) for part in text.split(" · "))
    for pat, en in _PATTERNS:
        m = pat.fullmatch(text)
        if m:
            vals = m.groupdict()
            return _SLOT.sub(lambda s: tr(vals["v" + s.group(1)], lang), en)
    return text


def tr_log(text, lang: str) -> str:
    """A certificate report: every line starts with a clock time."""
    out = []
    for line in (text or "").split("\n"):
        m = re.match(r"\d\d:\d\d:\d\d ", line)
        n = m.end() if m else 0
        out.append(line[:n] + tr(line[n:], lang))
    return "\n".join(out)
