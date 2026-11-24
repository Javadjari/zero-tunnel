<div align="center">

# PoolBridge
### یک پنل؛ کنترل دو سمت تونل

**SSH · Hedioum · BackPack**

`Ubuntu 22.04 / 24.04` · `amd64 / arm64` · `v0.7.0`

[نصب](#نصب) · [راه‌اندازی BackPack](docs/BACKPACK.md) · [پنل](docs/PANEL.md) · [تست‌ها](https://github.com/Javadjari/poolbridge/actions)

</div>

---

PoolBridge روی ایران، پورت SOCKS5 محلی می‌سازد و هر پورت را به یک IP خروجی نام‌گذاری‌شده در خارج وصل می‌کند. مدیریت تونل، انتخاب موتور، مشاهدهٔ وضعیت و بازسازی BackPack دو سمت از پنل ایران انجام می‌شود؛ نصب اولیه و اولین ارتقای PoolBridge روی هر دو سرور لازم است.

> **نسخهٔ ۰.۷ — سبک‌تر، با موتور مستقل BackPack**
> SSH برای آماده‌شدن واقعی کانال منتظر می‌ماند؛ Zero و Hysteria از محصول حذف شده‌اند. فونت وزیر محلی، درخواست‌های کمتر پنل، تاریخچهٔ کوچک‌تر و ساخت هسته با هم‌زمانی محدود اضافه شده‌اند.

## مسیر اتصال

```text
3x-ui / Xray روی ایران
        │
        ▼
127.0.0.1:10801 ── خروجی A
127.0.0.1:10802 ── خروجی B
        │
        ▼
   موتور انتخاب‌شده
        │
        ▼
سرور خارج ── اتصال به مقصد با IP خروجی انتخاب‌شده
```

پروکسی کاربران **SOCKS5 CONNECT / TCP** است. تنظیمات پنل 3x-ui دست‌کاری نمی‌شوند؛ outbound مناسب را از PoolBridge می‌گیری و در پنل خودت ادغام می‌کنی.

## سه موتور، انتخاب برای هر خارج

| موتور | انتقال داده | کاربرد در این نسخه |
|---|---|---|
| **SSH · پیشنهادی** | TLS پین‌شده داخل OpenSSH | اتصال استاندارد و سبک؛ انتظار محدود برای آماده‌شدن واقعی forward |
| **BackPack** | TLS پین‌شده داخل reverse TCP یا TCPMux | موتور رسمی مستقل؛ تنظیم دو سمت و تغییر حالت از ایران |
| **Hedioum** | native TLS/SSH mimic و Yamux | ساخت کم‌مصرف با پنجرهٔ ۱ MiB و فقط خروجی‌های دارای نگاشت |

سرعت و پایداری به مسیر واقعی بستگی دارند. موتور BackPack این نسخه به **TCP و TCPMux** محدود است؛ WSS، UDP، L3، spoofing و پنل داخلی آن فعال نمی‌شوند. نصب مستقل BackPack یا Hedioum وارد، حذف یا تغییر داده نمی‌شود.

## نصب

ابتدا **خارج** و سپس **ایران** را نصب کن. برای ریپوی خصوصی، توکن Fine-grained مربوط به همین مخزن با **Contents: Read-only** لازم است. توکن را در ورودی مخفی وارد کن:

```bash
sudo apt-get update && sudo apt-get install -y python3 ca-certificates && sudo python3 -c 'import getpass,urllib.request; t=getpass.getpass("GitHub token (Contents: read): "); r=urllib.request.Request("https://api.github.com/repos/Javadjari/poolbridge/contents/bootstrap.py?ref=main",headers={"Authorization":"Bearer "+t,"Accept":"application/vnd.github.raw+json","User-Agent":"PoolBridge-installer"}); exec(compile(urllib.request.urlopen(r,timeout=60).read(),"bootstrap.py","exec"),{"__name__":"__main__","BOOTSTRAP_TOKEN":t})'
```

نصب‌کننده سورس را از GitHub می‌گیرد، پیش‌نیازها و پوشه‌ها را می‌سازد، تست‌ها را اجرا می‌کند و سرویس‌ها و پنل را نصب می‌کند. مؤلفه‌های native هنگام استفاده با SHA256 ثابت دریافت می‌شوند؛ روی VPS کامپایل نمی‌شوند. کلید فقط‌خواندنی آپدیت زیر `/etc/poolbridge/github-token` با دسترسی root ذخیره می‌شود. [جزئیات نصب خصوصی](docs/PRIVATE-GITHUB.md).

از پوشهٔ کامل سورس هم می‌توان نصب کرد:

```bash
sudo bash install.sh
```

### خارج

نقش Foreign را انتخاب کن؛ IPهای واقعاً تخصیص‌یافته را فعال و نام‌گذاری کن. IP اصلی، پورت کنترل و API key بیست‌کاراکتری را بردار:

```bash
sudo poolbridge key
```

TCP پورت کنترل را برای IP ایران در فایروال میزبان و ارائه‌دهنده باز کن. SSH اصلی سیستم تغییر نمی‌کند؛ کنترل PoolBridge یک سرویس محدود و جداست.

### ایران

نقش Iran را انتخاب کن؛ در **سرورهای خارج ← افزودن**، IP اصلی خارج، پورت کنترل، کلید و نام را وارد کن. یک موتور انتخاب کن و برای هر خروجی، یک نگاشت محلی مثل `10801` بساز.

```bash
curl --fail --max-time 30 --socks5-hostname 127.0.0.1:10801 https://api.ipify.org
```

پاسخ باید IP همان خروجی باشد. IP خروجی باید روی رابط شبکه و در تنظیمات ارائه‌دهنده قابل استفاده باشد؛ NAT ارائه‌دهنده می‌تواند IP نهایی را عوض کند.

## BackPack؛ کنترل از ایران

پس از ارتقای هر دو سرور به ۰.۷:

1. **پنل ایران ← سرورهای خارج ← پروتکل ← BackPack** را باز کن.
2. `TCPMux` یا `TCP`، IP قابل‌دسترسی ایران و یک TCP پورت آزاد را وارد کن.
3. همان پورت ایران را در فایروال برای IP خارج مجاز کن؛ اگر NAT داری، forwarding ارائه‌دهنده هم لازم است.
4. پنل، موتور ایران را آماده و client خارج را از SSH احرازشده نصب و تنظیم می‌کند.
5. اتصال جدید با TLS پین‌شده و API بررسی می‌شود؛ سپس نگاشت‌ها جابه‌جا می‌شوند و پورت‌های SOCKS حفظ می‌شوند.

در reverse، **خارج به ایران وصل می‌شود**. نیازی به جابه‌جایی بین پنل‌ها برای تنظیم BackPack نیست. تغییر TCP/TCPMux روی همان پورت و بازسازی client خارج نیز از ایران انجام می‌شود. تغییر حالت یا restart، نشست‌های فعال را می‌تواند قطع کند. [راهنمای کامل](docs/BACKPACK.md).

## کنسول سبک

```bash
sudo poolbridge panel info
sudo poolbridge panel reset
```

نشانی HTTPS، پورت، مسیر اختصاصی و نام کاربری قابل تنظیم‌اند. رمز اولیه یک‌بار نمایش داده می‌شود. فونت **وزیر Variable** محلی و حدود ۴۱ KiB است؛ رابط CDN یا کتابخانهٔ جاوااسکریپت خارجی ندارد. فایل‌های ثابت cache می‌شوند؛ APIهای خصوصی `no-store` باقی می‌مانند.

- منابع میزبان هر **۱۰ ثانیه** و مسیرهای کنترل تقریباً هر **۳۰ ثانیه** نمونه‌برداری می‌شوند.
- پنل هر **۱۰ ثانیه** تازه می‌شود؛ در تب مخفی، درخواست دوره‌ای متوقف می‌شود.
- تاریخچهٔ نمودار فقط روی نمای کلی دریافت می‌شود؛ آخرین ۹۰ نمونه در حافظه‌اند و نگه‌داری SQLite تا ۷ روز است.
- probe مستقل Hedioum فقط هنگام ثبت، تغییر یا **بررسی مسیر** اجرا می‌شود؛ پایش خودکار سبک است.
- **بازسازی بک‌اند** تنظیمات را حفظ می‌کند؛ برای BackPack، client خارج را هم از کنترل ایران بازسازی می‌کند.

شمارنده‌های میزبان، مصرف اختصاصی کاربر 3x-ui یا تست سرعت نیستند. دادهٔ native Hedioum از شمارندهٔ هسته عبور نمی‌کند؛ برای آن عدد ساختگی نمایش داده نمی‌شود.

## رم ۱ گیگ

سرویس‌های متعلق به PoolBridge زیر یک گروه systemd هستند: فشار نرم در **۳۵٪ RAM** و سقف سخت در **۴۵٪**. پردازش native هر موتور حداکثر ۱۲۸ MiB و هدف GC برابر ۶۴ MiB دارد؛ این اعداد مصرف رزروشده نیستند. ظرفیت به ترافیک، تعداد موتورهای فعال و مصرف Xray و سرویس‌های دیگر بستگی دارد.

```bash
free -h
sudo systemctl show poolbridge.slice -p MemoryCurrent -p MemoryHigh -p MemoryMax
sudo systemd-cgtop
```

## ارتقا از ۰.۶

```bash
sudo poolbridge update
```

خارج و ایران را هر دو ارتقا بده. اتصال‌های Zero/Hysteria هنگام ارتقای ایران به **SSH بررسی‌شده** منتقل می‌شوند؛ نام، شناسهٔ خروجی و پورت‌های SOCKS حفظ می‌شوند. فقط پس از تأیید مسیر و ثبت تنظیمات، سرویس قدیمی جمع می‌شود. اگر ساخت جایگزین یا نصب شکست بخورد، نسخه، تنظیمات و سرویس‌های قبلی بازگردانده می‌شوند. ارتقا می‌تواند نشست‌های فعال را قطع کند.

روی ایران ۱ گیگ که زیر فشار است، پیش از آپدیت حافظه آزاد کن؛ این توقف موقت فقط متعلق به PoolBridge است:

```bash
sudo systemctl stop poolbridge-panel
sudo systemctl stop 'poolbridge-hedioum-link-*.service' 'poolbridge-backpack-server-*.service'
sudo poolbridge update
```

آپدیت موفق سرویس‌های لازم را دوباره راه می‌اندازد. برای سرور خارجِ بدون دسترسی، حذف client BackPack ممکن است همان لحظه ممکن نباشد؛ اطلاعات پاک‌سازی نگه داشته می‌شود و در restore/repair بعدی دوباره تلاش می‌شود.

## آزمون و نگهداری

مجموعهٔ CI روی اوبونتو ۲۲ و ۲۴، تست Go و Python، SSH تأخیردار، احراز هویت و pin، انتقال واقعی SOCKS با IP مبدأ منتخب، BackPack دو سمت، تغییر حالت، reconnect، پاک‌سازی خارج، ارتقای Zero/Hysteria، تست فشار، نصب، rollback، نصب مجدد و حذف را اجرا می‌کند. نتیجهٔ محیط CI جای اندازه‌گیری مسیر واقعی ایران/خارج را نمی‌گیرد.

```bash
sudo poolbridge logs
sudo journalctl --no-pager --full -u 'poolbridge-backpack-*' -n 100
sudo poolbridge uninstall          # نگه‌داری تنظیمات
sudo poolbridge uninstall --purge  # حذف کامل تنظیمات
```

## منبع مؤلفه‌ها

BackPack v2.0.0 به‌شکل باینری رسمی و تغییرنیافته اجرا می‌شود؛ [سورس و انتشار](https://github.com/AminMGMT/BackPack/releases/tag/v2.0.0) و [مجوز AGPL-3.0](https://github.com/AminMGMT/BackPack/blob/v2.0.0/LICENSE) در دسترس‌اند.

Based on BackPack by Amin Mohammadi (AminMGMT)
https://github.com/AminMGMT/BackPack

[Hedioum و ساخت کم‌مصرف GPL-3.0](docs/HEDIOUM.md) · [فونت وزیر v30.1.0](https://github.com/rastikerdar/vazir-font/tree/v30.1.0) با [SIL OFL](scripts/web/fonts/OFL.txt).

وضعیت و لاگ client BackPack خارج از **پنل ایران ← سرورهای خارج ← پروتکل ← وضعیت و لاگ client خارج** قابل دریافت است. درخواست فقط هنگام زدن دکمه اجرا می‌شود و کلیدها از متن لاگ حذف می‌شوند.
