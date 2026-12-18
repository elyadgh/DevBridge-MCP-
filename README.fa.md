# DevBridge MCP

**انتخاب زبان: [فارسی](README.fa.md) | [English](README.md)**

DevBridge MCP یک سرور محلی و خودمیزبانِ مبتنی بر پروتکل Model Context Protocol (MCP) است. این پروژه به کلاینت‌های هوش مصنوعیِ سازگار اجازه می‌دهد فقط به فضای‌کاری‌هایی دسترسی داشته باشند که صریحاً ثبت و مجاز شده‌اند.

> **وضعیت فعلی:** سرور محلی STDIO و یک پیش‌نمایش جداگانهٔ Streamable HTTP با احراز هویت پیاده‌سازی شده‌اند. Gateway فقط روی `127.0.0.1:8765` گوش می‌دهد، برای هر درخواست MCP به Credential از نوع Bearer و Session Header صادرشده توسط سرور نیاز دارد و فقط ابزارهای خواندنی (وضعیت سرور، فهرست Workspaceهای مجاز، فهرست پوشه و خواندن محدود متن) را ارائه می‌کند. این Listener عمومی نیست، Cloudflare به آن متصل نشده و سازگاری آن با هیچ MCP Host مشخصی تأیید نشده است. هویت Client و مجوزهای Workspace در HTTP اعمال می‌شوند؛ هویت STDIO همچنان محلی و وابسته به فرایند است. Workspaceها پیش‌فرض فقط‌خواندنی هستند. در ویندوز، `file.create` جداگانه قابل فعال‌سازی است. جایگزینی فایل موجود به دو مجوز هم‌زمان `file.replace` و `file.recover` نیاز دارد؛ این دو مجوز ابزارهای پیش‌نمایش/Commit و ابزارهای بازیابی با تأیید جداگانه را فعال می‌کنند. روش جایگزینی از ژورنال و Backup استفاده می‌کند، فایل اصلی را نگه می‌دارد و در یک فاصلهٔ کوتاه نام مقصد خالی است؛ بنابراین اتمیک نیست. اجرای فرایند در Windows فقط با تعریف فایل اجرایی توسط مالک سیستم و اعطای صریح مجوز `process.execute` به Workspace در دسترس است و هر اجرا به تأیید محلی نیاز دارد. فرایند فرزند به Workspace محدود یا Sandbox نمی‌شود. بررسی Git، تأیید سازگاری با Hostها، انتشار عمومی/راه‌دور، اتصال Cloudflare Tunnel و پشتیبانی تولیدی Linux هنوز پیاده‌سازی نشده‌اند. این پروژه محصول امنیتی مقاوم‌شده یا آمادهٔ استفادهٔ حساس نیست.

## هدف پروژه

- فراهم‌کردن دسترسی کنترل‌شده به پروژه‌ها و پوشه‌های توسعه.
- محدودکردن دسترسی به فضای‌کاری‌هایی که کاربر صریحاً ثبت کرده است.
- اعمال هویت مستقل Client، نشست، مجوز و Grant فضای‌کاری در پیش‌نمایش احرازشدهٔ HTTP.
- الزام تأیید انسانی برای عملیات حساس، پیش از فعال‌سازی هرگونه تغییر فایل یا اجرای فرایند.
- شروع با اجرای محلی روی Windows و حفظ هستهٔ قابل‌حمل برای توسعهٔ بعدی.
- اضافه‌کردن دسترسی راه‌دور فقط پس از تکمیل و اعتبارسنجی مرزهای امنیتی محلی.

## فناوری‌ها

- Python 3.12
- Official MCP Python SDK 2.3.0
- پیکربندی TOML
- pytest
- PyWin32 (وابستگی زمان اجرای ویندوز برای IPC رابط تأیید مورداعتماد)

راهنمای رسمی نصب SDK: [MCP Python SDK](https://py.sdk.modelcontextprotocol.io/get-started/installation/)

## نصب و راه‌اندازی

ابتدا مخزن را دریافت و محیط مجازی را ایجاد کنید:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
```

فایل نمونهٔ تنظیمات را کپی و مسیر فضای‌کاری را مشخص کنید:

```powershell
Copy-Item .\config.toml.example .\config.toml
notepad .\config.toml
$env:DEVBRIDGE_CONFIG = (Resolve-Path .\config.toml).Path
```

نمونهٔ تنظیمات:

```toml
[app]
name = "DevBridge MCP"
log_level = "INFO"

[workspaces.project]
root = "C:/Users/YourName/Projects/example"
enabled = true
# اختیاری: فعال‌سازی صریح ایجاد فایل جدید فقط در ویندوز
# operations = ["directory.list", "file.read", "file.create"]
# اختیاری: جایگزینی فایل موجود همراه با فعال‌سازی هم‌زمان بازیابی
# operations = ["directory.list", "file.read", "file.replace", "file.recover"]
# اختیاری: اجرای فرایندهای تأییدشده با ابزارهای تعریف‌شده توسط مالک سیستم (فقط Windows)
# توجه: فرایند فرزند به Workspace محدود نیست و Sandbox محسوب نمی‌شود.
# operations = ["directory.list", "file.read", "process.execute"]

# تعریف فایل اجرایی فقط در تنظیمات محلی؛ کلاینت MCP فقط شناسهٔ ابزار را انتخاب می‌کند.
# [process_tools.python]
# executable = "C:/Python312/python.exe"
# description = "Run approved Python tasks"
# timeout_seconds = 10
# max_output_bytes = 8192
```

اگر `operations` حذف شود، workspace فقط‌خواندنی می‌ماند. `file.create` فقط در ویندوز فعال می‌شود و برای هر عملیات به تأیید رابط مورداعتماد نیاز دارد. `file.replace` و `file.recover` باید با هم فعال شوند؛ هر جایگزینی و هر مرحلهٔ بازیابی تأیید مستقل دارد. جایگزینی فقط برای فایل متنی UTF-8 است؛ پیش‌نمایش محدود، فایل اصلی حداکثر ۱ مگابایت و محتوای جدید حداکثر ۸ کیلوبایت است. فقط مسیرهای مطلق، محلی و موجودی را ثبت کنید. ریشه‌های شبکه‌ای/UNC، لینک‌های نمادین، junctionها و reparse pointها پذیرفته نمی‌شوند. از ثبت مسیرهای بسیار گسترده مانند کل پوشهٔ کاربر یا کل درایو خودداری کنید.

اجرای سرور:

```powershell
devbridge
```

سرور از طریق STDIO منتظر اتصال یک MCP host می‌ماند. خروجی استاندارد (stdout) فقط برای پیام‌های پروتکل است و گزارش‌های برنامه در stderr نوشته می‌شوند.

## مدیریت محلی Credential کلاینت‌ها (فقط Windows)

یک فرمان محلی و جداگانه برای ساخت Credential و Grantهای Workspace موردنیاز Gateway احرازشدهٔ HTTP وجود دارد. این فرمان MCP Tool نیست؛ Gateway جداگانه اجرا می‌شود.

```powershell
devbridge-admin client create --label "Build agent"
devbridge-admin client rotate CLIENT_ID
devbridge-admin client revoke CREDENTIAL_ID
devbridge-admin client disable CLIENT_ID
```

- Credential شامل Secret تصادفی ۲۵۶ بیتی است و در حالت پیش‌فرض پس از ۹۰ روز منقضی می‌شود؛ با `--expires-in-days` می‌توان بازهٔ ۱ تا ۳۶۵۰ روز تعیین کرد.
- مقدار Bearer فقط یک‌بار نمایش داده می‌شود؛ همان لحظه آن را کپی و در محل امن نگهداری کنید. DevBridge فقط SHA-256 Digest را ذخیره می‌کند و امکان بازیابی Token خام وجود ندارد.
- Rotation، Credential قبلی را در همان تراکنش دیتابیس که Credential جدید ثبت می‌شود، لغو می‌کند.
- غیرفعال‌کردن Client تمام Credentialهای لغونشدهٔ آن را لغو می‌کند.
- **نکتهٔ مهم:** Credentialها فقط توسط Gateway احرازشدهٔ HTTP پذیرفته می‌شوند. این Credentialها برای احراز هویت STDIO نیستند و نباید از طریق Listener عمومی یا Tunnel تأییدنشده منتشر شوند.

## ابزارهای فعلی MCP

| ابزار | کاربرد |
|---|---|
| `get_server_status` | نمایش نسخه، مرحلهٔ پیاده‌سازی و نوع انتقال |
| `list_workspaces` | نمایش فضای‌کاری‌های فعال در تنظیمات محلی |
| `list_directory(workspace, path="")` | فهرست‌کردن یک سطح از پوشه؛ حداکثر ۲۰۰ ورودی |
| `read_text_file(workspace, path)` | خواندن فایل متنی UTF-8 با سقف ۱ MiB |
| `prepare_create_file(workspace, path, content)` | فقط ویندوز؛ پیش‌نمایش فایل جدید و درخواست تأیید محلی در صورت فعال‌سازی صریح |
| `commit_create_file(request_id)` | فقط ویندوز؛ اجرای یک درخواست تأییدشده بدون دریافت مسیر/محتوای قابل‌تغییر |
| `prepare_replace_file(workspace, path, content)` | فقط ویندوز؛ پیش‌نمایش جایگزینی فایل متنی موجود و درخواست تأیید |
| `commit_replace_file(request_id)` | فقط ویندوز؛ اجرای جایگزینی تأییدشده و نگهداری Backup اصلی |
| `list_replace_recovery_candidates(workspace)` | نمایش تراکنش‌های جایگزینی ناتمام در یک workspace مجاز |
| `prepare_file_recovery(transaction_id)` | درخواست تأیید جداگانه برای یک اقدام بازیابی که سرور تعیین کرده است |
| `commit_file_recovery(request_id)` | اجرای یک مرحلهٔ بازیابی تأییدشده؛ مسیر و اقدام از مدل دریافت نمی‌شود |
| `prepare_process_run(workspace, tool_id, arguments, working_directory="")` | فقط Windows؛ پیش‌نمایش اجرای ابزار تعریف‌شده توسط مالک سیستم و درخواست تأیید محلی، در صورت اعطای صریح `process.execute` |
| `commit_process_run(request_id)` | فقط Windows؛ اجرای یک درخواست فرایند تأییدشده؛ فایل اجرایی و آرگومان‌ها را از مدل دریافت نمی‌کند |

مسیرها نسبت به فضای‌کاری نام‌گذاری‌شده هستند و باید از `/` برای جداکردن اجزای مسیر استفاده کنند. مسیر مطلق، پیمایش به والد، جداکننده‌های مبهم، UNC، جریان‌های دادهٔ جایگزین ویندوز و نام‌های دارای نقطه/فاصلهٔ انتهایی رد می‌شوند. فایل دودویی، UTF-8 نامعتبر و فایل بزرگ‌تر از سقف تعیین‌شده قابل خواندن نیست.

## مرزهای امنیتی و قابلیت‌های غیرفعال

- بدون مجوزهای صریح تغییر فایل برای هر workspace، سرور فقط ابزارهای خواندن و فهرست‌کردن را ارائه می‌کند.
- `file.create` فقط فایل جدید می‌سازد و هرگز مقصد موجود را بازنویسی نمی‌کند.
- `file.replace` و `file.recover` مجوزهای جفت‌شده هستند؛ هر جایگزینی و هر مرحلهٔ بازیابی تأیید یک‌بارمصرف مستقل دارد.
- هر ایجاد یا جایگزینی فایل به تأیید رابط ویندوز، request ID یک‌بارمصرف، اعتبارسنجی مجدد Policy/Fingerprint و ژورنال تراکنش نیاز دارد.
- Replace از روش Backup-then-publish استفاده می‌کند و اتمیک نیست؛ نام مقصد در فاصلهٔ کوتاه بین دو Rename مبتنی بر HANDLE خالی می‌شود. Backup اصلی نگه داشته می‌شود و پاک‌سازی خودکار ندارد.
- بازیابی هنگام شروع سرور خودکار اجرا نمی‌شود. تراکنش‌های ناتمام فهرست و هر بار فقط یک اقدام با تأیید مستقل انجام می‌شود؛ وضعیت‌های مبهم به بررسی دستی نیاز دارند.
- Shell آزاد یا اجرای فرمان دلخواه به‌صورت رشته‌ای وجود ندارد. تنها مسیر اجرای فرایند، ابزارهای تعریف‌شده توسط مالک سیستم و دو ابزار `prepare_process_run` و `commit_process_run` است که فقط با مجوز صریح هر Workspace فعال می‌شوند.
- فرایند با سطح دسترسی حساب DevBridge اجرا می‌شود؛ پوشهٔ کاری Workspace یک Sandbox نیست و دسترسی به فایل‌های خارج از Workspace یا شبکه را مسدود نمی‌کند.
- ابزارهای بررسی Git هنوز پیاده‌سازی نشده‌اند.
- Gateway احرازشدهٔ HTTP فقط روی Loopback (`127.0.0.1:8765`) در دسترس است و ابزارهای آن فقط‌خواندنی هستند؛ Listener عمومی و Cloudflare Tunnel فعال نیستند.
- Transport مبتنی بر STDIO همچنان هویت محلی وابسته به فرایند دارد؛ احراز هویت مستقل Client فقط از طریق Gateway HTTP ارائه می‌شود.
- در ویندوز، خواندن فایل و فهرست‌کردن پوشه با HANDLEهای نگه‌داشته‌شده و پیمایش نسبی انجام می‌شود؛ این مسیر برای پروفایل پشتیبانی‌شدهٔ درایو محلی NTFS طراحی شده است.
- مسیر قابل‌حمل غیر ویندوز همان تضمین‌های handle-relative ویندوز را ارائه نمی‌کند.
- آزمون‌های CI جایگزین آزمون تعاملی روی دسکتاپ واقعی ویندوز و آزمون فشار هم‌زمان/تصادفی نیستند.

**اصل مهم:** محتوای فایل‌ها، لاگ‌ها و خروجی ابزارها دادهٔ غیرقابل‌اعتماد محسوب می‌شوند و نباید بتوانند سیاست سرور یا تصمیم تأیید انسانی را تغییر دهند. هیچ‌گاه قابلیت برنامه‌ریزی‌شده را به‌عنوان قابلیت پیاده‌سازی‌شده معرفی نکنید.

## اجرای آزمون‌ها

```powershell
python -m pytest
```

برای اجرای دستی پنجرهٔ آزمایشی تأیید روی Windows 10/11:

```powershell
python .\scripts\approval_ui_smoke_test.py
```

این اسکریپت از پایگاه دادهٔ موقت SQLite استفاده می‌کند و فقط مسیرهای Approve، Reject و بستن پنجره را آزمایش می‌کند؛ فایل‌های فضای‌کاری را نمی‌خواند یا تغییر نمی‌دهد و فرایندی اجرا نمی‌کند.

## مستندات فنی

- [مشخصات پروژه](docs/PROJECT_SPEC.md)
- [معماری](docs/ARCHITECTURE.md)
- [مدل امنیتی](docs/SECURITY.md)
- [برنامهٔ پیاده‌سازی](docs/IMPLEMENTATION_PLAN.md)
- [وضعیت فعلی پیاده‌سازی به فارسی](docs/IMPLEMENTATION_STATUS.fa.md)
- [طراحی اجرای کنترل‌شدهٔ فرایندها](docs/PHASE3_CONTROLLED_PROCESS_EXECUTION_DESIGN.fa.md)
- [آزمایش اجرای فرایند ویندوز و Job Object](docs/PHASE3_WINDOWS_PROCESS_LAUNCH_SPIKE.fa.md)
- [آزمایش محدودسازی stdout و stderr در ویندوز](docs/PHASE3_WINDOWS_PROCESS_STDIO_SPIKE.fa.md)
- [آزمایش ترکیبی اجرای فرایند و پوشهٔ کاری Workspace](docs/PHASE3_WINDOWS_PROCESS_COMBINED_LAUNCH.fa.md)
- [زیرساخت سرویس اجرای فرایند با تأیید انسانی](docs/PHASE3_PROCESS_APPROVAL_SERVICE.fa.md)
- [آزمایش Pin کردن پوشهٔ کاری Workspace](docs/PHASE3_WINDOWS_PROCESS_CWD_PIN_SPIKE.fa.md)
- [طراحی تأیید فاز ۲](docs/PHASE2_APPROVAL_DESIGN.md)
- [طراحی رابط و IPC تأیید مورداعتماد فاز ۲B](docs/PHASE2B_TRUSTED_APPROVAL_UI.md)
- [طراحی آداپتور فایل‌سیستم مبتنی بر HANDLE در ویندوز](docs/PHASE2C_WINDOWS_FILESYSTEM_ADAPTER_DESIGN.md)
- [پیاده‌سازی آزمایشی ایجاد فایل بدون بازنویسی در ویندوز](docs/PHASE2C_WINDOWS_CREATE_ONLY_STAGED_PUBLICATION.md)
- [دفتر ثبت تراکنش و طبقه‌بندی بازیابی](docs/PHASE2C_CREATE_TRANSACTION_JOURNAL.fa.md)
- [طراحی Replace و ژورنال](docs/PHASE2C_REPLACE_DESIGN.md)
- [آداپتر Replace ژورنال‌شده در ویندوز](docs/PHASE2C_WINDOWS_JOURNALLED_REPLACE_ADAPTER.fa.md)
- [سرویس کاربردی بازیابی Replace](docs/PHASE2C_REPLACE_RECOVERY_APPLICATION_SERVICE.fa.md)
- [اجراکننده بازیابی Replace](docs/PHASE2C_WINDOWS_REPLACE_RECOVERY_EXECUTOR.md)
- [دسترسی بازیابی فایل با HANDLE در ویندوز](docs/PHASE2C_WINDOWS_RECOVERY_FILE_HANDLES.fa.md)
- [مجری بازیابی تراکنش ایجاد فایل در ویندوز](docs/PHASE2C_WINDOWS_CREATE_RECOVERY.fa.md)
- [ACL پوشهٔ خصوصی داده‌های ویندوز](docs/PHASE2C_WINDOWS_PRIVATE_STATE_DIRECTORY.fa.md)
- [آداپتور ایجاد فایل ویندوز متصل به ژورنال](docs/PHASE2C_JOURNALLED_WINDOWS_CREATE_ADAPTER.fa.md)
- [سرویس برنامه‌ای ایجاد فایل با تأیید انسانی](docs/PHASE2C_CREATE_APPLICATION_SERVICE.fa.md)
- [فعال‌سازی صریح ابزارهای ایجاد فایل و چرخهٔ عمر سرور](docs/PHASE2C_SERVER_CREATE_OPT_IN.fa.md)
- [فعال‌سازی ابزارهای Replace و Recovery در MCP](docs/PHASE2C_SERVER_REPLACE_OPT_IN.fa.md)
- [آزمون توقف ناگهانی فرایند در بازیابی ایجاد فایل](docs/PHASE2C_WINDOWS_CREATE_RECOVERY_CRASH_TESTS.fa.md)
- [Create transaction journal and recovery classifier](docs/PHASE2C_CREATE_TRANSACTION_JOURNAL.md)

## نقشهٔ راه کلی

1. زیرساخت پایتون، تنظیمات، گزارش‌گیری و سرور MCP مبتنی بر STDIO.
2. ثبت فضای‌کاری و ابزارهای فقط‌خواندنی.
3. تکمیل مرزهای امنیتی و اجرای محدود عملیات تغییر فایل با تأیید انسانی.
4. اجرای کنترل‌شدهٔ فرایندها و بررسی Git.
5. جداسازی هویت و نشست چندکلاینتی.
6. انتقال راه‌دور از طریق HTTP و اتصال امن.

ترتیب و وضعیت واقعی هر کار در [برنامهٔ پیاده‌سازی](docs/IMPLEMENTATION_PLAN.md) نگهداری می‌شود.


## پیش‌نمایش HTTP احرازشده (فقط Loopback)

اولین آداپتر Streamable HTTP عمداً فقط‌خواندنی است و فقط روی
`127.0.0.1:8765` گوش می‌دهد. این Endpoint عمومی نیست و اتصال Cloudflare در آن
فعال نشده است.

در Windows ابتدا از ترمینال محلی Credential بسازید و مجوزهای لازم را فقط برای
Workspace موردنظر ثبت کنید:

```powershell
devbridge-admin client create --label "Local MCP client"
devbridge-admin client grant <client-id> --workspace <workspace-name> --operations directory.list file.read
devbridge-http
```

Credential فقط یک‌بار نمایش داده می‌شود. کلاینت سازگار باید ابتدا آن را با
Bearer به `POST /session` بفرستد، مقدار `session_id` برگشتی را نگه دارد و در
تمام درخواست‌های `/mcp` هر دو Header زیر را ارسال کند:
`Authorization: Bearer ...` و `X-DevBridge-Session`. شناسهٔ Session به‌تنهایی
Credential محسوب نمی‌شود.

این آداپتر فقط ابزارهای وضعیت، فهرست Workspaceهای مجاز، فهرست Directory و
خواندن محدود متن را ارائه می‌کند؛ ابزارهای تغییر فایل و اجرای فرایند در HTTP
ثبت نشده‌اند.

سازگاری با Hostهای مختلف MCP هنوز تأیید نشده است. Listener را از طریق Tunnel،
Reverse Proxy یا رابط عمومی در دسترس قرار ندهید.


## وضعیت انتشار Alpha

هدف انتشار اولیه نسخهٔ `0.1.0a1` (پیش‌انتشار مطابق PEP 440) است. پیش از نصب یا استفاده از این پیش‌نمایش آزمایشی و Windows-first، [شرایط انتشار Alpha و محدودیت‌های شناخته‌شده](docs/ALPHA_RELEASE_CHECKLIST.md) را مطالعه کنید.
