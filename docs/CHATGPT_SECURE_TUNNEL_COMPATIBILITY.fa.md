# سازگاری ChatGPT و Secure MCP Tunnel

## دامنه

این سند مرز اتصال آداپتر HTTP عمومی DevBridge به Secure MCP Tunnel شرکت OpenAI را
ثبت می‌کند. این سند به‌معنای فعال‌شدن Tunnel، Listener عمومی یا اتصال ChatGPT نیست.

## دو مدل احراز هویت متفاوت

### کلاینت‌های عمومی MCP

آداپتر فعلی فاز ۵ از Credential ثابت Bearer که اپراتور صادر می‌کند و Header
اختصاصی `X-DevBridge-Session` که سرور تولید می‌کند استفاده می‌کند. هر درخواست MCP
باید هر دو Header را داشته باشد. این آداپتر برای Hostهایی است که می‌توانند تبادل
`POST /session` را انجام دهند و Headerها را در درخواست‌های بعدی نگه دارند.
این سازوکار OAuth نیست و نباید به‌عنوان OAuth معرفی شود.

### اتصال سفارشی MCP در ChatGPT

اتصال احرازشده MCP در ChatGPT به جریان واقعی OAuth 2.1 مطابق مشخصات Authorization
در MCP نیاز دارد. ChatGPT کلید API دلخواه اپراتور یا Grant نوع
Machine-to-Machine / Client Credentials را جایگزین OAuth کاربر نمی‌کند.
Credential ثابت فعلی DevBridge نباید Access Token مربوط به OAuth نامیده شود و
نباید برای آن Issuer یا Discovery جعلی ساخته شود.

Secure MCP Tunnel شرکت OpenAI می‌تواند یک MCP Server محلی/خصوصی را بدون بازکردن
پورت ورودی به محصولات پشتیبانی‌شده OpenAI متصل کند. Tunnel Client داخل همان سیستم
یا شبکه اجرا می‌شود و درخواست‌ها را به Endpoint محلی منتقل می‌کند؛ اما به‌خودی‌خود
Bearer ثابت DevBridge را به OAuth کاربر تبدیل نمی‌کند.

## پروفایل‌های احتمالی اتصال

۱. **پروفایل OAuth مستقل برای هر کاربر (گزینهٔ ترجیحی برای استفادهٔ چندکاربره در ChatGPT):**
   - پیاده‌سازی Authorization Server واقعی OAuth 2.1 یا اتصال به یک Identity Provider
     معتبر و موجود.
   - انتشار Metadata صحیح برای Protected Resource و Authorization Server.
   - اعتبارسنجی Access Token در هر درخواست MCP و نگاشت Subject احرازشده به Client و
     سیاست Workspace در DevBridge.
   - اتصال هویت DevBridge Session و Approvalها به همان Subject.
   - آزمون Discovery، Authorization، Callback، تمدید/ابطال Token و مجوز ابزارها
     از مسیر واقعی اتصال ChatGPT.

۲. **پروفایل Tunnel تک‌اپراتوری (محدود و اختیاری):**
   - Tunnel Client در Secure MCP Tunnel امکان تزریق Headerهای HTTP ازپیش‌تنظیم‌شده
     به سمت MCP Origin مشخص‌شده را دارد.
   - بنابراین می‌توان Credential ثابت Backend را در Tunnel Client محلی نگه داشت و
     فقط در مسیر محلی Tunnel Client تا DevBridge فرستاد.
   - این مدل نمایندهٔ یک اپراتور محلی ازپیش‌مجاز است، نه هویت جداگانهٔ کاربران ChatGPT.
     نباید پشت یک Credential مشترک، دسترسی چند Client، دادهٔ کاربران مختلف یا قابلیت
     تغییر/اجرای دستور قرار بگیرد.
   - Credential باید در فایل Secret محلی با دسترسی محدود یا سازوکار امن Environment
     نگهداری شود؛ هرگز در Repository، تاریخچهٔ فرمان، تصویر صفحه یا چت قرار نگیرد.
   - پیش از پیاده‌سازی باید رفتار دقیق تزریق Header و تنظیم Connector با نسخهٔ مشخص
     Tunnel Client آزمایش شود.

## مسیر داده و مرز اعتماد

Secure MCP Tunnel نیاز به ورودی عمومی را حذف می‌کند، اما انتقال را کاملاً محلی
نمی‌کند. درخواست‌های MCP، آرگومان‌ها و پاسخ‌ها از سرویس Tunnel میزبانی‌شده توسط
OpenAI و ارتباط Tunnel Client عبور می‌کنند. فقط آخرین مسیر از Tunnel Client محلی
تا Listener مربوط به DevBridge داخل شبکهٔ محلی باقی می‌ماند.

Discovery مربوط به OAuth می‌تواند از مسیر Tunnel عبور کند، اما خود Authorization
Server به‌صورت خودکار Tunnel نمی‌شود. مرورگر یا عامل انجام‌دهندهٔ OAuth باید به
Authorization Server و Endpointهای لازم دسترسی داشته باشد.

## تصمیم‌های این PR

- آداپتر HTTP عمومی از STDIO جدا می‌ماند.
- Listener فقط روی Loopback و ابزارهای HTTP فقط‌خواندنی باقی می‌مانند.
- جریان Bearer و Session Header فعلی به‌عنوان اتصال سازگار با ChatGPT معرفی نمی‌شود.
- در این PR، Cloudflare Tunnel، Secure MCP Tunnel یا Listener عمومی فعال نمی‌شود.
- OAuth مستقل هر کاربر و Tunnel تک‌اپراتوری به‌عنوان دو انتخاب جداگانه برای فازهای
  بعدی نگهداری می‌شوند.
- ادغام PR تا پایان بررسی کد و CI انجام نمی‌شود؛ درخواست ادامهٔ پیاده‌سازی به‌تنهایی
  مجوز Merge محسوب نمی‌شود.

## منابع

- راهنمای احراز هویت OpenAI: https://developers.openai.com/plugins/build/auth
- راهنمای Secure MCP Tunnel: https://developers.openai.com/api/docs/guides/secure-mcp-tunnels
- راهنمای MCP Servers در OpenAI: https://developers.openai.com/api/docs/guides/tools-connectors-mcp
- معماری Tunnel Client: https://github.com/openai/tunnel-client/blob/master/docs/architecture.md
