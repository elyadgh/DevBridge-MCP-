# نمونهٔ اولیهٔ خواندن Metadata با Dulwich

## وضعیت

فقط Prototype است. این ماژول به MCP متصل نشده و هیچ ابزار Git ثبت نشده است.

## موارد پیاده‌سازی‌شده در این نمونه

- استفاده از Dulwich نسخهٔ Pin‌شدهٔ 1.2.21 فقط به‌عنوان وابستگی توسعه.
- بازکردن دقیق Root مربوط به Workspace؛ بدون فراخوانی `Repo.discover()`.
- خواندن HEAD، شاخه‌های محلی `refs/heads/*` و تاریخچهٔ محدود Commitها.
- بدون اجرای Git، Shell یا subprocess.
- بدون فراخوانی فرمان‌های Dulwich Porcelain.
- ردکردن `.git` به‌صورت File، Root مربوط به Workspace یا پوشهٔ `.git` از نوع Reparse Point، فایل‌های `.git/commondir`، `.git/objects/info/alternates`، `.git/info/grafts` و `.git/shallow`.
- بستن شیء Repository پس از پایان بررسی.
- یک زیرکلاس خصوصی از `Repo`، `ConfigDict` خالی و Config Stack خالی ارائه می‌کند تا Config محلی/سیستمی بارگذاری نشود. تست Patch کردن `ConfigFile.from_path` یک کنترل رگرسیون برای همین مسیر است، نه اثبات ایمنی تمام مسیرهای Dulwich. تست‌های عدم تغییر Metadata، خروجی Branch/History، ارجاع‌های Metadata پشتیبانی‌نشده و محدودیت‌های نامعتبر نیز اضافه شده‌اند.

## محدودیت‌های صریح

پیمایش محدود فعلی Symlink/Reparse Pointهای مشاهده‌شده را رد می‌کند، اما مسیرمحور است و Race از نوع TOCTOU را پیش از بازکردن فایل توسط Dulwich حذف نمی‌کند. برای تمام Object Fileهای Git دسترسی مبتنی بر HANDLE ندارد و Status یا Diff را پیاده‌سازی نمی‌کند؛ بنابراین مرز امنیتی نهایی فایل‌سیستم نیست. تست Patch کردن `ConfigFile.from_path` فقط یک کنترل محدود برای جلوگیری از بارگذاری Config در مسیر فعلی Metadata است؛ اثبات ایمنی تمام مسیرهای Dulwich نیست.

وابستگی توسعه نباید تا پیش از تکمیل بازبینی مرز Repository به وابستگی Runtime تبدیل شود.

## دروازه‌های اعتبارسنجی بعدی

1. بررسی دقیق رفتار دسترسی به فایل Dulwich در Windows و Linux.
2. تست جایگزینی Symlink/Reparse Point در زیرپوشه‌های `.git/objects` و `.git/refs`.
3. اطمینان از Fail Closed شدن داده‌های خراب Pack/Index/Ref و عدم نوشتن روی دیسک.
4. تأیید اینکه هیچ Config Include، gitattributes Filter، Hook، Pager، Credential Helper یا Process خارجی بارگذاری/اجرا نمی‌شود.
5. فقط پس از آن طراحی Status مربوط به Staged/Unstaged و Diff محدود.
6. تا موفقیت تمام دروازه‌ها هیچ ابزار Git در MCP ثبت نشود.
