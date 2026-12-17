# فاز ۳ — طراحی بازرسی فقط‌خواندنی Git

## وضعیت

این سند فقط یک نقطهٔ کنترل طراحی است؛ با نوشتن آن هیچ ابزار Git در MCP پیاده‌سازی نمی‌شود. در حال حاضر مخزن هنوز رابطی برای بازرسی Git ندارد.

## هدف

دادن اطلاعات محدود و فقط‌خواندنی از مخزن به کلاینت‌های برنامه‌نویسی، بدون Shell، اجرای Hook، اجرای برنامه‌های خارجی Diff/Filter یا تغییر وضعیت مخزن.

ابزارهای پیشنهادی نسخهٔ اول:

- `git_status(workspace)`: شاخه و HEAD فعلی به‌همراه خلاصهٔ محدود تغییرات staged، unstaged و مسیرهای untracked.
- `git_diff(workspace, area)`: Diff متنی محدود برای تغییرات staged یا unstaged؛ در نسخهٔ اول Pathspec دلخواه پذیرفته نمی‌شود.
- `git_branches(workspace)`: نام شاخه‌های محلی و شاخهٔ فعلی.
- `git_log(workspace, limit)`: اطلاعات محدود Commitهای اخیر.

تمام خروجی‌ها محتوای غیرقابل‌اعتماد مخزن هستند؛ ممکن است Prompt Injection داشته باشند و نباید سیاست‌های DevBridge را تغییر دهند.

## خارج از محدوده

- Git CLI، Shell، PowerShell، CMD یا اجرای subprocess.
- Stage/Add، Commit، Checkout/Switch، ساخت/حذف Branch، Reset، Restore، Stash، Fetch، Pull، Push، Merge، Rebase یا دسترسی Remote.
- راه‌اندازی Submodule، کشف Linked Worktree، پشتیبانی Bare Repository یا جست‌وجوی مخزن در والد Workspace.
- اجرای Hook، External Diff Driver، Clean/Smudge Filter، Credential Helper یا Pager.
- هیچ تضمینی دربارهٔ قابل‌اعتمادبودن Metadata یا فایل‌های مخزن داده نمی‌شود.

## گزینهٔ پیاده‌سازی

ارزیابی Dulwich به‌عنوان پیاده‌سازی Pure-Python برای خواندن Git Object و Index. این کتابخانه روی Windows و Linux اجرا می‌شود و به فایل اجرایی Git نیاز ندارد. مجوز Dulwich دوگانه است: Apache-2.0 یا GPL-2.0-or-later؛ در بررسی وابستگی باید استفاده از گزینهٔ Apache-2.0 ثبت شود.

منابع:
- https://www.dulwich.io/
- https://www.dulwich.io/getting-started/
- https://www.dulwich.io/api/dulwich.repo.Repo.html
- https://www.dulwich.io/api/dulwich.porcelain.html
- https://www.dulwich.io/api/dulwich.diff.html

نسخهٔ بررسی‌شده و Pin‌شده استفاده شود. اولویت با API سطح پایین `Repo`، refs، object store، index و commit walker است. سطح گستردهٔ `dulwich.porcelain` نباید از MCP قابل فراخوانی یا Dispatch پویا باشد؛ چون این ماژول عملیات تغییردهنده هم دارد. APIهای شبکه‌ای نیز ممنوع‌اند.

### دروازهٔ امنیتی مهم کتابخانه

Dulwich دارای لایه‌های Configuration، gitattributes و Filter است؛ از جمله پشتیبانی از Process Filter. پیش از استفاده از هر Helper برای Status/Diff باید دقیقاً مشخص شود آیا امکان خواندن Include خارجی از Config یا اجرای Filter وجود دارد یا نه. پیاده‌سازی نباید از Global/System Config پیش‌فرض، Filter Registry خارجی یا Blob Normalizer قابل اجرای Process استفاده کند. اگر این موضوع تضمین نشد، مقایسهٔ فقط‌خواندنی باید مستقیماً روی Index، Object Store و خواندن امن فایل‌های Workspace پیاده‌سازی شود، نه با Helper سطح بالای Porcelain.

از `Repo.discover()` استفاده نشود؛ این متد در والدها جست‌وجو می‌کند و ممکن است از مرز Workspace عبور کند. فقط Root دقیق Workspace پس از اعتبارسنجی Metadata باز شود.

## مرز مخزن

نسخهٔ اول فقط Repository معمولی و غیر Bare را می‌پذیرد که Root آن دقیقاً برابر Root تنظیم‌شدهٔ Workspace باشد و ورودی `.git` یک Directory واقعی باشد.

در موارد زیر باید Fail Closed شود:
- `.git` به‌صورت File باشد (اشاره‌گر Linked Worktree یا Submodule).
- Bare Repository، مخزن تو‌در‌تو، Linked Worktree یا Submodule.
- Directory یا فایل‌های Metadata در `.git` از نوع Symlink، Junction یا Windows Reparse Point باشند.
- وجود `.git/commondir` یا `.git/objects/info/alternates` که می‌تواند Metadata/Object خارج از Workspace را مرجع کند.
- Object Store خارجی، Object Format/Extension پشتیبانی‌نشده، Ref/Index خراب یا مسیری که از Workspace خارج شود.

برای اعتبارسنجی Root و مسیرهای Metadata از مجوز Workspace و Resolver مبتنی بر HANDLE موجود استفاده شود. بررسی Prefix رشته‌ای به‌تنهایی مرز امنیتی فایل‌سیستم نیست. نسخهٔ اول می‌تواند هر Layout مخزنی را که داخل‌ماندن آن در Workspace قابل اثبات نیست رد کند.

## مدل دادهٔ فقط‌خواندنی

- HEAD: حل Symbolic یا Detached HEAD بدون اجرای Git.
- Branchها: فقط `refs/heads/*` محلی؛ Remote Refها در نسخهٔ اول ارائه نشوند.
- Commit Log: پیمایش Parentها با سقف سخت (پیشنهاد پیش‌فرض ۲۰ و حداکثر ۵۰)؛ SHA، زمان، نویسنده و Subject تک‌خطی.
- Index/Status: مقایسهٔ HEAD Tree با Index برای Staged؛ مقایسهٔ Entryهای Index با خواندن امن فایل‌ها برای Unstaged. مسیرهای Untracked به‌صورت Candidate محدود گزارش شوند؛ پشتیبانی از Ignore Rule تا زمانی که بدون Config خارجی یا اجرای کد قابل پیاده‌سازی نباشد، به تعویق بیفتد.
- Diff: تولید Unified Diff محدود از Raw Blob/Worktree Bytes. Clean/Smudge Filter و Textconv اعمال نشود. فایل Binary، غیرقابل‌خواندن، بزرگ یا Truncated صریحاً برچسب بخورد؛ نتیجه حدس زده نشود.

## محدودیت منابع

| منبع | حد اولیه |
|---|---:|
| Commitهای اخیر | پیش‌فرض ۲۰ / حداکثر ۵۰ |
| مسیرهای Status | ۵۰۰ |
| فایل‌های یک Diff | ۵۰ |
| ورودی Diff هر فایل | ۲۵۶ KiB |
| مجموع خروجی Diff | ۵۱۲ KiB |
| Subject هر Commit | ۵۱۲ بایت UTF-8 |
| زمان اجرا | پیش‌فرض ۵ / حداکثر ۱۵ ثانیه |

تمام محدودیت‌ها باید سمت سرور باشند؛ مدل حق تغییر آن‌ها را ندارد. Truncation باید صریح اعلام شود.

## آزمون‌های تهدید و رگرسیون

- Workspace عادی و Workspace دارای Repository معتبر در Root.
- مخزنی که فقط در والد Workspace قرار دارد نباید کشف شود.
- رد `.git` فایل، Bare Repository، مخزن تو‌در‌تو، Linked Worktree، Submodule، Alternates و Commondir.
- رد Symlink/Junction/Reparse Point در `.git`، Objects، Refs، Index و مسیرهای Worktree.
- HEAD، Refs، packed-refs، Index، Pack File خراب و Object Format پشتیبانی‌نشده باید بدون نوشتن روی دیسک Fail Closed شوند.
- Config Include مخرب، gitattributes Filter، External Diff، Pager، Hook، Credential Helper یا fsmonitor نباید Process اجرا کند یا فایل خارجی بخواند.
- Status و Diff نباید Index، Refs، Config، Worktree یا Metadata را تغییر دهند؛ در صورت نیاز Hash و Timestamp قبل/بعد بررسی شود.
- فایل Binary و بزرگ محدود و برچسب‌گذاری شود؛ Truncation صریح باشد.
- متن مخزن حاوی Prompt Injection فقط به‌عنوان داده برگردد و سیاست را تغییر ندهد.
- CI روی Windows و Ubuntu؛ اعتبارسنجی دستی NTFS ویندوز همچنان دروازهٔ جداگانه است.

## معیار پذیرش

تا وقتی آزمون مرز Repository و عدم اجرای برنامهٔ خارجی موفق نشده، ابزار MCP ثبت نشود. نسخهٔ اول فقط‌خواندنی است. هر نوع تغییر Git به طراحی جداگانه، قرارداد Approval جداگانه و Opt-in صریح نیاز دارد.
