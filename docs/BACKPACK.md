# BackPack در PoolBridge 0.7

موتور رسمی **BackPack v2.0.0** به‌شکل یک برنامهٔ مستقل اجرا می‌شود. نصب‌کنندهٔ اصلی BackPack، پنل داخلی، مانیتور جدا، L3، sysctl، TUN و تغییر SSH سیستم اجرا نمی‌شوند. فایل‌ها و سرویس‌های نصب مستقل آن حفظ می‌شوند.

## مسیر واقعی

```text
کنترل: ایران ── SSH احرازشده و محدود ── خارج
حامل reverse: client خارج ── TCP / TCPMux ── server ایران
داده: SOCKS محلی ایران ── TLS پین‌شده در حامل ── هستهٔ خارج ── IP خروجی منتخب
```

سرویس server ایران فقط forward داخلی را روی `127.0.0.1` عرضه می‌کند. فقط پورت حامل برای اتصال خارج روی شبکه گوش می‌دهد. کلید موتور با HMAC-SHA256، دامنهٔ مستقل و شناسهٔ اتصال از API key مشتق می‌شود؛ API key خام وارد TOML موتور نمی‌شود. `peer_auth=required` دو سمت فعال است. pin گواهی و اعتبارسنجی API دادهٔ PoolBridge حفظ می‌شوند.

## تنظیم از ایران

نصب اولیه و اولین ارتقای PoolBridge روی **هر دو سرور** لازم است. سپس فقط پنل ایران:

1. سرورهای خارج ← پروتکل ← BackPack.
2. حالت TCPMux یا TCP.
3. IP واقعی قابل‌دسترسی ایران و TCP پورت آزاد.
4. مجازکردن همین پورت برای IP خارج در فایروال ایران/ارائه‌دهنده؛ NAT به port forwarding نیاز دارد.
5. ذخیره؛ آماده‌سازی، دانلود مؤلفهٔ لازم، تنظیم client خارج و آزمون pinned TLS/API خودکار انجام می‌شوند.

IP عمومی از روی فهرست رابط‌ها حدس قطعی زده نمی‌شود؛ در صورت NAT آن را اصلاح کن. دامنه در callback این نسخه پذیرفته نمی‌شود؛ IPv4 یا IPv6 را وارد کن. قبل از ارتقای خارج، انتخاب BackPack خطای روشنِ «نیاز به نسخهٔ ۰.۷» می‌دهد.

## تغییر و بازیابی

تغییر TCP/TCPMux روی همان پورت، همان جفت سرویس را با قابلیت بازگشت تغییر می‌دهد؛ اتصال‌های فعال می‌توانند قطع شوند. تغییر از موتور دیگر، اتصال جدید را جدا می‌سازد و پیش از جایگزینی آزمون می‌کند. نگاشت‌های SOCKS و IP خروجی حفظ می‌شوند.

**بازسازی بک‌اند** از ایران، تنظیم server ایران و client خارج را بازسازی می‌کند و مسیر را دوباره بررسی می‌کند. حذف اتصال در ایران، فرمان پاک‌سازی client همان شناسه را به خارج می‌فرستد؛ هرگز سرویس مستقل `backpack-*` را حذف نمی‌کند. اگر خارج در دسترس نباشد، هویت و نشانگر خصوصی پاک‌سازی حفظ می‌شوند تا در restore/repair بعدی دوباره تلاش شود؛ حذف کامل نصب می‌تواند این دادهٔ محلی را از بین ببرد.

## تنظیمات کوچک

- دو session برای TCPMux؛ بافر session برابر ۱ MiB، بافر stream برابر ۶۴ KiB و frame برابر ۱۶ KiB.
- pool آمادهٔ client برابر ۲، حالت aggressive خاموش.
- سقف server برابر ۶۴ اتصال forwarded؛ ظرفیت واقعی بسته به بار کمتر می‌تواند باشد.
- UDP، web monitor، sniffer و pprof خاموش؛ `skip_optz=true`.
- هر پردازش: `GOMEMLIMIT=64MiB`، `MemoryMax=128M`، حداکثر دو پردازندهٔ منطقی Go و restart با فاصلهٔ ۵ ثانیه.
- همه زیر گروه منابع PoolBridge؛ نصب binary پیش‌ساخته با بررسی SHA256 آرشیو و فایل اجرایی، بدون کامپایل موتور روی VPS.

محدودیت‌های حافظه، تضمین سرعت یا پذیرش هر تعداد کاربر نیستند. هیچ ترتیب ثابتی از پروتکل‌ها برای همهٔ مسیرها سریع‌تر نیست؛ TCP و TCPMux را با بار یکسان مقایسه کن. TCPMux چند جریان را روی pool مشترک می‌برد و گیرکردن یک اتصال حامل می‌تواند بر جریان‌های دیگر اثر بگذارد.

## فایل‌ها و لاگ

```bash
sudo journalctl --no-pager --full -u 'poolbridge-backpack-*' -n 100
sudo systemctl show poolbridge.slice -p MemoryCurrent -p MemoryMax
```

فایل اجرایی: `/usr/local/lib/poolbridge/backpack`؛ TOML و state خصوصی: `/etc/poolbridge/backpack`؛ سرویس‌ها: `poolbridge-backpack-server-<id>` در ایران و `poolbridge-backpack-client-<id>` در خارج. فایل‌های `/etc/backpack`، `/root/BackPack` و `/usr/local/bin/backpack` نصب مستقل تغییر نمی‌کنند.

[انتشار و سورس اصلی v2.0.0](https://github.com/AminMGMT/BackPack/releases/tag/v2.0.0) · [مجوز AGPL-3.0](https://github.com/AminMGMT/BackPack/blob/v2.0.0/LICENSE).

Based on BackPack by Amin Mohammadi (AminMGMT)
https://github.com/AminMGMT/BackPack
