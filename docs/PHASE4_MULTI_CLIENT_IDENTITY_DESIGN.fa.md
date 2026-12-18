# فاز ۴ — طراحی هویت چندکلاینتی و جداسازی نشست‌ها

## وضعیت

این مرحله علاوه بر سند طراحی، زیرساخت ذخیره‌سازی و Provisioning محلی دارد. فایل `src/devbridge/client_registry.py` شِمای Versioned دیتابیس SQLite را برای Client، Digest مربوط به Credential، Grantهای Workspace و رویدادهای Audit تعریف می‌کند. فرمان `devbridge-admin` در Windows امکان ساخت، Rotation، لغو و غیرفعال‌کردن Credential را به‌صورت محلی فراهم می‌کند؛ Secret فقط یک‌بار نمایش داده می‌شود و فقط SHA-256 Digest ذخیره می‌شود. این Store، CLI و سرویس مستقل `ClientAuthenticationService` به درخواست‌های MCP متصل نیستند. سرویس اعتبارسنجی، Digest، وضعیت Client، Revocation و Expiry را در یک Lookup دیتابیس بررسی می‌کند و فقط شناسه‌های Client و Credential را برمی‌گرداند. `ClientSessionProvider` حافظه‌ای اکنون Sessionهای مبهم و ساخته‌شده توسط سرور ایجاد می‌کند، هر Session را به Client و Credential تأییدشده متصل می‌کند، انقضای Idle و مطلق و سقف تعداد Sessionها را اعمال می‌کند و هنگام استفاده از Context وضعیت Credential را دوباره بررسی می‌کند. این Provider هنوز به Transport یا اجرای MCP Tool متصل نشده است. بررسی وضعیت Credential به‌تنهایی در برابر Revocation هم‌زمان که بلافاصله پس از بررسی Commit شود، سد اتمیک ایجاد نمی‌کند؛ پیش از اتصال باید ابطال Credential و Approval/Commit هماهنگ شوند. اتصال Transport، ابطال Approvalها، رابط گرافیکی مدیریتی و Listener راه‌دور هنوز پیاده‌سازی نشده‌اند. Credentialهای صادرشده هنوز برای احراز هویت به سرور قابل استفاده نیستند. مدل هویت محلی STDIO بدون تغییر باقی مانده است.

سیاست Authorization اکنون یک Dynamic Grant Provider اختیاری و Fail-Closed برای Contextهایی دارد که صریحاً `AUTHENTICATED_CLIENT` هستند. Grantها بر اساس Client ID پایدار و تأییدشده خوانده می‌شوند؛ رکوردها اعتبارسنجی می‌شوند و در صورت خطای Provider یا دادهٔ خراب، دسترسی رد می‌شود. هیچ Fallbackای به Grantهای محلی STDIO وجود ندارد. این فقط یک قابلیت در لایهٔ Policy است: سرور فعلی هنوز `LocalIdentityProvider` می‌سازد، Provider متصل به Client Registry نصب نمی‌کند و درخواست احرازشدهٔ MCP را Dispatch نمی‌کند. Dynamic Grant Provider هنوز به Commit Lease اتمیک متصل نشده است؛ بر این اساس نباید Mutation راه‌دور فعال شود. زیرساخت Commit Lease اکنون می‌تواند علاوه بر Client/Credential فعال، Grant دقیق همان Client برای Workspace و Operation را نیز در همان تراکنش `BEGIN IMMEDIATE` بررسی کند؛ بنابراین تغییر Grant نمی‌تواند بین بررسی مجوز و اجرای Callback وارد شود. این قابلیت فقط یک Primitive ذخیره‌سازی تست‌شده است و هنوز به Dispatch درخواست MCP یا سرویس‌های Application متصل نشده است.

## هدف و مرزها

هدف، آماده‌سازی سرور برای استفادهٔ هم‌زمان چند MCP Client مستقل است؛ بدون اشتراک هویت، مجوز Workspace، Approval یا Session.

در این فاز:
- Listener عمومی یا Transport راه‌دور اضافه نمی‌شود.
- هویت از Tool Argument، بدنهٔ JSON-RPC، Query Parameter، Environment Variable تحت کنترل Client یا Proxy Header غیرقابل‌اعتماد پذیرفته نمی‌شود.
- هیچ MCP Tool برای ساخت Client، صدور Credential، تغییر Grant، Rotation یا Revocation ساخته نمی‌شود.
- Session مشترک، اعتماد بین Clientها، Wildcard Grant یا دسترسی ضمنی وجود ندارد.
- Principal فعلی STDIO به Remote Client تبدیل نمی‌شود.
- Cloudflare Access جایگزین احراز هویت MCP نیست.

## حفظ مرز فعلی STDIO

LocalIdentityProvider فعلی بدون تغییر باقی می‌ماند:
- یک فرایند سرور معادل یک Trust Context محلی است.
- Principal فعلی همان local-stdio-host باقی می‌ماند.
- این هویت، احراز هویت محصولی نیست و نباید بین Clientهای نامرتبط Multiplex شود.
- Session آن با Shutdown یا Restart فرایند منقضی می‌شود.

هویت چندکلاینتی Provider جداگانه‌ای خواهد داشت که فقط توسط Transport Adapter احرازشدهٔ آینده استفاده می‌شود. رفتار STDIO برای شبیه‌سازی چند Client تغییر نمی‌کند.

## هویت Client تحت مالکیت سرور

هر Client راه‌دور دریافت می‌کند:
- یک client_id پایدار، مبهم و تولیدشده توسط سرور.
- یک Label اختیاری که مدیر سیستم تعیین می‌کند و صرفاً Metadata است، نه عامل احراز هویت.
- مجموعهٔ صریح Grantهای عملیات برای هر Workspace.
- Credential Record؛ نسخهٔ اول می‌تواند برای سادگی فقط یک Credential فعال برای هر Client داشته باشد.

Client ID پایدار، Principal مجوزدهی است. Credential ID و Secret، Principal نیستند. Rotation Credential نباید Client ID یا Grantهای Workspace را تغییر دهد.

## قالب و ذخیره‌سازی Credential

- Secret با حداقل ۲۵۶ بیت آنتروپی رمزنگارانه تولید شود.
- Credential کامل فقط یک‌بار هنگام Provisioning یا Rotation نمایش داده شود.
- Credential فقط در Header زیر و از طریق TLS ارسال شود: Authorization: Bearer.
- فقط SHA-256 Digest از Secret تصادفی ذخیره شود؛ Token خام هرگز Persist نشود. با توجه به آنتروپی بالا و تصادفی‌بودن Secret، Password Hash کند لازم نیست؛ مقایسهٔ Digestها باید Constant-Time باشد.
- Credential ID، Client ID، Digest، زمان ساخت/انقضا، وضعیت Active/Revoked و اطلاعات Rotation در State Store محافظت‌شده ذخیره شوند.
- Credential در Log، Approval Preview، نتیجهٔ MCP یا Export معمول تنظیمات نوشته نشود.
- Provisioning، Rotation، Disablement و Revocation فقط عملیات مدیریتی خارج از MCP هستند.

Transport Adapter باید قبل از ورود درخواست به Application Service، Credential را اعتبارسنجی کند. Credential ناشناخته، منقضی، لغوشده یا بدفرمت باید Fail Closed شود.

## چرخهٔ عمر Session

- پس از احراز هویت موفق، سرور Session را با شناسهٔ تصادفی رمزنگارانه تولید می‌کند.
- هر Session دقیقاً به یک Client ID پایدار، Credential Record، Transport و Server Instance متصل است.
- Client فقط از سازوکار Session در پروتکل Transport می‌تواند شناسهٔ مبهم Session را ارائه کند. این شناسه صرفاً Lookup Key است، نه مدرک هویت. هر درخواست باید Credential را نیز احراز کند یا از سازوکار دقیقاً تعریف‌شدهٔ معادل استفاده شود که Revocation فوری Credential را ممکن کند.
- جدول Session فعال تحت مالکیت سرور است. Session ناشناخته، منقضی، لغوشده، متعلق به Client دیگر یا Server Instance قبلی رد می‌شود.
- عمر Idle و Absolute Session توسط سرور تعیین می‌شود؛ Client نمی‌تواند با تغییر Timestamp یا فیلدهای Session انقضای خود را تمدید کند.
- Shutdown، Crash/Restart، Revocation یا Rotation Credential، Sessionهای مربوط را باطل می‌کند. Sessionهای فعال در نسخهٔ اول می‌توانند فقط در حافظه باشند؛ در نتیجه Restart همهٔ Sessionها را ذاتاً منقضی می‌کند.

Session ID هرگز از Tool Argument دریافت نمی‌شود. Header مربوط به Session فقط وقتی پذیرفته می‌شود که به Session ساخته‌شده توسط سرور و Credential معتبر همان Client متصل باشد.

## Request Context و Application Serviceها

هویت چندکلاینتی باید در Provider جداگانه پیاده‌سازی شود؛ LocalIdentityProvider فعلی نباید برای این کار تضعیف شود.

Request Context داخلی و Immutable حداقل شامل موارد زیر خواهد بود:
- principal_id / client_id پایدار،
- session_id تولیدشده توسط سرور،
- Server Instance ID،
- نوع Transport اعتبارسنجی‌شده،
- سطح اطمینان هویت،
- زمان ایجاد Session.

اعتبار Context بر اساس وضعیت Session فعال در Provider و Object Identity (یا Capability داخلی هم‌ارز و غیرقابل‌جعل) بررسی می‌شود؛ برابری فیلدهای Dataclass به‌تنهایی کافی نیست. Application Serviceها فقط RequestContext داخلی دریافت می‌کنند و Bearer Token را Parse نمی‌کنند.

سیاست Workspace همچنان Default-Deny است. هر Grant به یک Client Principal پایدار، یک Workspace دقیق و یک Allowlist بسته از Operationها محدود می‌شود. Wildcard یا Inheritance ضمنی ممنوع است. Principal فعلی STDIO فقط Grantهای پیکربندی‌شدهٔ خودش را حفظ می‌کند.

## اتصال Approval و Revocation

Approval فعلی از قبل client_id، session_id، Workspace، Operation، آرگومان‌های Canonical، Resource Fingerprint و Expiry را Bind می‌کند. این اتصال باید حفظ شود.

تغییرات لازم پیش از انتشار چندکلاینتی:
- Principal و Session پایدار Client پیش از نمایش Approval و دوباره پیش از Commit اعتبارسنجی شوند.
- با بسته‌شدن یا انقضای Session، درخواست‌های Pending و Approved همان Session باطل شوند.
- با Revocation یا Rotation Credential، تمام Sessionهای ساخته‌شده با Credential لغوشده و Approvalهای متصل به آن‌ها باطل شوند.
- با Disable شدن Client، تمام Sessionها و Approvalهای Pending/Approved آن Client باطل شوند.
- Approval صادرشده برای Client A باید برای Client B رد شود؛ حتی اگر Workspace، Operation و Arguments یکسان باشند.
- رابط محلی مورداعتماد تنها مرجع Approval است. Client راه‌دور فقط می‌تواند درخواست تأیید کند و از MCP نمی‌تواند خودش را تأیید کند.

ابطال Approval باید با تغییر وضعیت Revocation در سمت سرور اتمیک باشد؛ اگر سازگاری دو Store قابل تضمین نیست، سیستم باید Fail Closed شود.

## Grantهای Workspace و مدیریت

- Client جدید در ابتدا هیچ Grantی ندارد.
- Grantها فقط توسط مدیر محلی و از مسیر مدیریتی مورداعتماد تغییر می‌کنند.
- Grant به Client Principal پایدار متصل است، نه Credential قابل Rotation.
- تغییر Grant باعث تغییر Policy Version قطعی می‌شود.
- Approvalهای متصل به Policy Version قبلی باطل می‌شوند.
- Label کلاینت در Authorization نقشی ندارد.
- Client A نمی‌تواند Grant یا Credential مربوط به Client B را فهرست، حدس یا تغییر دهد.
- هیچ عملیات مدیریتی یا Credential Management در MCP Tool Surface ارائه نمی‌شود.

نسخهٔ اول از مجموعهٔ بستهٔ Operationهای شناخته‌شدهٔ فعلی استفاده می‌کند. افزودن Operation جدید نیازمند تغییر صریح در Code، Configuration و Tests است.

## Persistence و نگهداری Secret

- Metadata و Digestهای Credential در State Store محافظت‌شده ذخیره می‌شوند؛ Credential خام هرگز Persist نمی‌شود.
- Sessionهای فعال در نسخهٔ اول می‌توانند فقط در حافظه باشند؛ Session ID پس از Restart نباید معتبر بماند.
- تغییرات Client/Grant باید Audit Event شامل Actor، Target Client، Operation، Timestamp و Outcome داشته باشند، اما هرگز Token Value ثبت نشود.
- Migration دیتابیس باید Versioned، Transactional و در برابر Version ناشناخته Fail Closed باشد.
- Backup/Restore نباید Credential لغوشده یا Session منقضی را دوباره معتبر کند. پس از Restore همهٔ Sessionها باطل می‌شوند و وضعیت Revocation Credential پیش از پذیرش درخواست Reconcile می‌شود.

## کنترل سوءاستفاده در HTTP آینده

- TLS برای تمام اتصال‌های غیر Loopback.
- محدودیت خطای احراز هویت به‌ازای Client و مبدأ.
- محدودیت اندازهٔ Request Body، Header، Concurrency و Response.
- محدودیت تعداد Session فعال و فرایند فعال به‌ازای Client.
- بررسی فوری Revocation در هر درخواست.
- مدیریت سخت‌گیرانهٔ Origin و Proxy؛ به Headerهای Forwarded، Identity یا Access از Peer نامعتبر اعتماد نشود.
- خطای عمومی احراز هویت که وجود یا عدم وجود Client ID یا Credential را افشا نکند.
- Log و Audit با Redaction.

Cloudflare Access می‌تواند لایهٔ بیرونی دفاع باشد، اما DevBridge همچنان باید Credential خودش را احراز کند و Workspace Policy خودش را اعمال کند. فقط Proxy محلی که مشخصاً پیکربندی و احراز شده باشد می‌تواند Metadata هویت تأییدشده ارائه کند؛ این اعتماد به طراحی و تست جداگانه نیاز دارد.

## آزمون‌های تهدید و رگرسیون

- دو Client با Grantهای متفاوت نتوانند به Workspace یا عملیات یکدیگر دسترسی پیدا کنند.
- قرار دادن Client ID در Tool Argument، Request JSON یا Query Parameter نتواند هویت را تغییر دهد.
- Credential مفقود، بدفرمت، منقضی، لغوشده، ناشناخته یا Rotation‌شده Fail Closed شود.
- Digest Credential در Error یا Log هیچ Secretی افشا نکند.
- Session ID توسط سرور تولید شود، غیرقابل حدس باشد، به یک Client متصل باشد و همراه Credential کلاینت دیگر رد شود.
- بستن Session، Approvalهای Pending و Approved آن را باطل کند.
- Revocation یا Rotation Credential، تمام Sessionها و Approvalهای مرتبط را باطل کند.
- Disable کردن Client و تغییر Grant، Session/Approvalهای قدیمی را طبق سیاست باطل کند.
- Replay Approval بین Client، Session، Workspace یا Server Instance رد شود.
- درخواست‌های هم‌زمان نتوانند بین Revocation و Commit Race ایجاد کنند و پس از مؤثرشدن Revocation عملیاتی انجام دهند.
- Restart سرور همهٔ Sessionها و Approvalهای قدیمی را بی‌اعتبار کند.
- Clientهای موازی از محدودیت منابع سراسری یا اختصاصی Client عبور نکنند.
- مدیریت Credential از MCP Toolها قابل دسترسی نباشد.
- تست‌ها و رفتار STDIO فعلی بدون تغییر باقی بمانند.
- CI روی Windows و Ubuntu؛ تست واقعی TLS/Proxy به فاز Transport تعلق دارد.

## Primitive هماهنگی Commit و Revocation

در Registry یک Lease تراکنشی اختیاری اضافه شده است. این متد با `BEGIN IMMEDIATE` قفل نوشتن SQLite را می‌گیرد، فعال‌بودن دقیق جفت Client/Credential را دوباره بررسی می‌کند و Callback محدود را پیش از آزادکردن تراکنش اجرا می‌کند. Lease می‌تواند Workspace و Operation دقیق را نیز الزام کند و Grant همان Client را در همان تراکنش بررسی کند؛ بنابراین تغییر Grant نمی‌تواند بین بررسی مجوز و Callback وارد شود. PR #80 این Lease دقیق را به مسیرهای Commit تأییدشدهٔ Create، Replace، اجرای Process و Recovery متصل می‌کند؛ مصرف Approval و Side Effect محافظت‌شده درون تراکنش اجرا می‌شوند. این اتصال فقط در لایهٔ Application Service است: `create_server_runtime` هنوز `LocalIdentityProvider` می‌سازد، Transport احرازشده‌ای این Contextها را ایجاد نمی‌کند و Listener راه‌دور یا MCP Dispatch فعال نشده است. عملیات لغو، Rotation، غیرفعال‌سازی و تغییر Grant Registry از همان مرز تراکنش نوشتن استفاده می‌کنند؛ بنابراین ترتیب بین Callback و تغییر وضعیت Credential/Grant قطعی و بین‌فرایندی است. Provider محلی Session نیز بستن Session را با Commit در حال اجرا هماهنگ می‌کند. بستن یک Session نیز تمام Approvalهای Pending و Approved متصل به همان Client/Session را به‌صورت تراکنشی در Approval Store باطل می‌کند. مسیر مدیریتی چرخهٔ عمر Credential نیز رکوردهای Pending و Approved کل Client را باطل و Sessionهای همان Client را در فرایند جاری حذف می‌کند. فرایندهای دیگر ممکن است شیء Session را تا درخواست بعدی در حافظه نگه دارند، اما هر درخواست و Commit باید وضعیت Credential را از Registry معتبر دوباره بررسی کند. اگر پاک‌سازی Approval Store پس از لغو Credential شکست بخورد، خود Credential همچنان غیرقابل استفاده است، چون Commit Lease با Fail Closed رد می‌شود.

## ترتیب پیاده‌سازی

1. تعریف مدل Versioned برای Client/Credential و تست Migration بدون اضافه‌کردن Transport.
2. پیاده‌سازی Provisioning، Rotation، Disablement و Revocation فقط از مسیر مدیریتی.
3. پیاده‌سازی Authenticated-Client Identity/Session Provider جداگانه با Sessionهای In-Memory.
4. توسعهٔ Workspace Policy و Approval Invalidation برای چند Principal.
5. افزودن تست جداسازی دو Client، Race مربوط به Revocation، Replay و Restart.
6. فقط پس از موفقیت این تست‌ها، طراحی و پیاده‌سازی Streamable HTTP در فاز ۵.

## معیار پذیرش

در این فاز Listener راه‌دور یا MCP Tool مدیریت Credential فعال نمی‌شود. پشتیبانی چندکلاینتی فقط وقتی پذیرفته است که هر درخواست به Client/Session معتبر و تحت مالکیت سرور متصل باشد، Authorization و Approval Replay بین Clientها رد شود، Revocation پیش از Commit مؤثر باشد و Trust Model فعلی STDIO بدون تغییر بماند.
