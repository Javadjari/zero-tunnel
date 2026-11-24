# نصب و آپدیت از GitHub خصوصی

مسیر سادهٔ پیشنهادی، **نصب خودکار مستقیم از GitHub** است: دستور بالای [README](../README.md) را اجرا کن. توکن فقط‌خواندنی را یک‌بار به‌صورت مخفی وارد می‌کنی و دانلود، ساخت پوشه‌ها، نصب پیش‌نیازها و تنظیم منبع آپدیت خودکار انجام می‌شود. مراحل SSH پایین یک روش جایگزین‌اند و برای نصب خودکار به آن‌ها نیاز نداری.

ریپوی این پروژه را Private نگه دار و در تنظیمات آن collaborator اضافه نکن تا دسترسی فعلاً محدود به خودت بماند. کلید API تونل، گواهی خصوصی و فایل واقعی `config.json` متعلق به `/etc/poolbridge` هستند و نباید در Git ثبت شوند.

برای دسترسی فقط‌خواندنی هر سرور، از **Deploy key مستقل برای همان سرور** استفاده کن. کلید عمومی را در GitHub → Repository → Settings → Deploy keys اضافه کن و گزینهٔ **Allow write access** را خاموش نگه دار. هر سرور کلید جدا دارد و می‌توانی بعداً آن را مستقل لغو کنی. [راهنمای رسمی GitHub](https://docs.github.com/en/authentication/connecting-to-github-with-ssh/managing-deploy-keys).

روی هر سرور اوبونتو، به‌عنوان root، اگر این نام فایل از قبل وجود ندارد:

```bash
sudo -i
install -d -m 700 /root/.ssh
ssh-keygen -t ed25519 -f /root/.ssh/poolbridge_deploy -C poolbridge-readonly
cat /root/.ssh/poolbridge_deploy.pub
```

خروجی فایل `.pub` را در Deploy keys ثبت کن. **فایل بدون پسوند `.pub` کلید خصوصی است و نباید در گفتگو یا GitHub کپی شود.** برای آپدیت بدون ورود تعاملی، کلید باید در ssh-agent در دسترس باشد یا گذرواژه نداشته باشد؛ انتخابش با خودت است.

این بخش را به `/root/.ssh/config` اضافه کن، تنظیمات موجود را پاک نکن:

```sshconfig
Host github-poolbridge
    HostName github.com
    User git
    IdentityFile /root/.ssh/poolbridge_deploy
    IdentitiesOnly yes
```

```bash
chmod 600 /root/.ssh/config
ssh -T github-poolbridge
```

در اولین اتصال، اثرانگشت کلید میزبان را با [مقادیر رسمی GitHub](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/githubs-ssh-key-fingerprints) تطبیق بده. پیام موفقیت SSH به GitHub معمولاً با exit code برابر ۱ برمی‌گردد؛ متن پیام را بررسی کن.

دستور نصب برای حساب `Javadjari` و ریپوی خصوصی `poolbridge`:

```bash
apt-get update
apt-get install -y git ca-certificates
git clone git@github-poolbridge:Javadjari/poolbridge.git /opt/poolbridge
cd /opt/poolbridge
bash install.sh
```

برای ثبت آدرس خصوصی به‌عنوان منبع آپدیت و دریافت نسخهٔ جدید:

```bash
poolbridge update --repo git@github-poolbridge:Javadjari/poolbridge.git --ref main
```

از آن به بعد:

```bash
poolbridge update
```

برای ریپوی Private، نصب با `curl` ناشناس از `raw.githubusercontent.com` کار نمی‌کند؛ clone با کلید فقط‌خواندنی مسیر نصب این پروژه است. توکن دسترسی را داخل URL، دستور نصب یا تاریخچهٔ shell ننویس.
