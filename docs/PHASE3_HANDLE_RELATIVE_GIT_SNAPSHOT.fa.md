# فاز ۳ — طراحی Snapshot امن Metadata گیت با HANDLE نسبی

## وضعیت

این سند فقط نقطهٔ کنترل طراحی است. هنوز Snapshot Copier یا ابزار Git در MCP پیاده‌سازی نشده است. نمونهٔ فعلی Dulwich همچنان غیرمتصل به MCP و مسیرمحور است.

## مسئله

نمونهٔ فعلی درخت .git را با lstat/scandir بررسی می‌کند و سپس Dulwich فایل‌ها را دوباره با Path باز می‌کند. یک فرایند هم‌زمان و مخرب در Workspace می‌تواند بین زمان بررسی و بازشدن فایل، Entry را جایگزین کند. پیمایش محدود برای تشخیص Symlink/Reparse Pointهای موجود مفید است، اما مرز امنیتی بدون Race نیست.

## راه‌حل پیشنهادی: Windows-first

نباید Dulwich مستقیماً Workspace یا .git زنده را بخواند. ابتدا باید Snapshot کوتاه‌عمر و خصوصی از حداقل Metadata لازم برای بررسی HEAD/Branch/Commit ساخته شود؛ این کار با Primitiveهای Handle-relative موجود انجام می‌شود. سپس Dulwich configless فقط روی Snapshot خصوصی اجرا می‌شود.

### دسترسی به منبع

1. Root مجاز Workspace با WindowsDirectoryChain باز و Handle آن نگه داشته شود.
2. ورود به .git فقط با Componentهای نسبی و HANDLE انجام شود؛ Handle پوشه‌ها تا پایان Snapshot نگه داشته شود و Delete Sharing مسدود باشد.
3. هر پوشه با list_directory_from_chain فهرست شود. هر Entry غیرقابل‌دسترسی، Unsupported، Symlink، Junction یا Reparse Point باعث Fail Closed شود.
4. هر فایل معمولی با WindowsOpenedFile.open_relative باز شود؛ باید Regular File تک‌لینکی و غیر Reparse باشد. Handle، Write/Delete Sharing عادی را مسدود می‌کند.
5. خواندن فقط از همان HANDLE و در Chunkهای محدود ۶۴ KiB انجام شود. Identity و Size پیش/پس از هر Read دوباره بررسی شوند و در صورت عدم تطابق، داده دور ریخته شود.
6. هیچ Source Path ساخته و دوباره باز نشود. فقط نام Componentهایی استفاده شود که نسبت به Parent HANDLE اعتبارسنجی شده‌اند.

### توسعه File Reader

API فعلی WindowsOpenedFile سقف پیش‌فرض ۱ MiB دارد. این پیش‌فرض برای تمام مصرف‌کنندگان فعلی باید حفظ شود. فقط برای Adapter مربوط به Git، پارامتر صریح max_file_size اضافه شود؛ با سقف سخت سمت سرور (پیشنهاد: ۲۵۶ MiB برای هر فایل). read_at همچنان Chunkهای ۶۴ KiB می‌خواند و Offset را با سقف همان Instance کنترل می‌کند. هیچ فراخواننده‌ای حق عبور از سقف سخت را ندارد.

### محتوای Snapshot

فقط حداقل Metadata لازم برای نمونهٔ فعلی کپی شود:

- .git/HEAD
- .git/packed-refs در صورت وجود
- .git/refs/**
- .git/objects/** شامل Loose Objectها و فایل‌های Pack/Index

موارد زیر کپی نشوند: .git/config، Hookها، Logها، Index، فایل‌های Exclude و هر نوع User Config. وجود .git/commondir، .git/objects/info/alternates، .git/info/grafts و .git/shallow باید رد شود. هیچ Symlink/Reparse Point دنبال نشود و File Type پشتیبانی‌نشده کپی نشود.

Snapshot زیر پوشهٔ Private State موجود در ویندوز و با DACL محافظت‌شده ساخته شود. از پوشهٔ موقت یکتا استفاده شود؛ هیچ Component مسیر از ورودی کاربر گرفته نشود. پاک‌سازی Snapshot باید در مسیر finally انجام شود. Snapshot دادهٔ دائمی برنامه نیست.

Dulwich باید همچنان از Repo سفارشی با Config خالی استفاده کند و Config Stack، Porcelain، Filter، Hook یا API شبکه‌ای بارگذاری/اجرا نشود.

## محدودیت منابع

| منبع | حد اولیه |
|---|---:|
| تعداد Entryهای Metadata | ۱۰۰٬۰۰۰ |
| اندازهٔ هر فایل | ۲۵۶ MiB |
| مجموع Snapshot | ۵۱۲ MiB |
| اندازهٔ Chunk خواندن | ۶۴ KiB |
| عمر Snapshot | فقط یک درخواست |
| حداکثر زمان | ۳۰ ثانیه |

تمام سقف‌ها سمت سرور هستند. عبور از هر سقف باید Fail Closed شود؛ Snapshot ناقص هرگز به Dulwich داده نشود.

## محدودهٔ پلتفرم

نسخهٔ اول فقط Windows NTFS است، چون APIهای Handle-relative موجود مختص ویندوزند. Hostهای غیر Windows باید نتیجهٔ Unsupported صریح بدهند و حق Fallback به کپی مسیرمحور ندارند. پیاده‌سازی Linux می‌تواند بعداً با Directory File Descriptor، openat، O_NOFOLLOW و بررسی Identity معادل اضافه شود؛ همراه با آزمون‌های خصمانهٔ مستقل.

## آزمون‌های اجباری

- جایگزینی Entry پس از Enumeration و قبل از Open؛ Handle بازشده باید به Parent اعتبارسنجی‌شده متصل بماند و Reparse Point را رد کند.
- تلاش برای Rename/Delete پوشهٔ .git در زمان Pin بودن Chain؛ عملیات عادی باید رد شود.
- تلاش برای Write/Delete فایل منبع در زمان بازبودن Read Handle؛ Open ناسازگار باید شکست بخورد.
- رد Hard Link، Symlink، Junction، Reparse Point، Device و Entry پشتیبانی‌نشده.
- رد .git به‌صورت Gitfile، Commondir، Alternates، Grafts، Shallow و Path Escape.
- رد سقف اندازهٔ فایل و Snapshot؛ دادهٔ ناقص هرگز به Dulwich داده نشود.
- اثبات عدم تغییر فایل‌های منبع .git پس از Snapshot و Inspection.
- پاک‌سازی Snapshot در موفقیت، Exception، Cancellation و عبور از Limit.
- اثبات عدم خواندن/اجرای Config Include مخرب، Filter، Hook، Pager، Credential Helper و External Diff.
- CI ویندوز به‌همراه اعتبارسنجی دستی NTFS؛ Ubuntu باید Fail Closed بودن مسیر Windows-only را ثابت کند.

## معیار پذیرش

فقط پس از موفقیت تمام آزمون‌های خصمانه، خواندن زندهٔ مسیرمحور Dulwich با خواندن Snapshot جایگزین شود. تا آن زمان هیچ ابزار Git در MCP ثبت نشود. Status و Diff مرحله‌ای جداگانه هستند.
