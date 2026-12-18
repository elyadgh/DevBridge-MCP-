# فاز ۵ — طراحی Transport احرازشدهٔ Streamable HTTP

## وضعیت

این سند فقط طراحی است. با اضافه‌شدن آن هیچ Listener، Route احرازشده یا دسترسی راه‌دوری فعال نمی‌شود. نقطهٔ ورود فعلی پروژه همچنان MCP STDIO است.

نسخهٔ وابستگی پروژه روی **mcp==2.3.0** قفل شده است. پیاده‌سازی باید دقیقاً با همین نسخهٔ نصب‌شده بررسی شود. SDK از طریق **MCPServer.streamable_http_app()** یک برنامهٔ ASGI برای Streamable HTTP ارائه می‌کند؛ چرخهٔ عمر Session Manager و اجرای Lifespan نیز باید در اختیار برنامهٔ میزبان باشد. مراجع: [یادداشت انتشار SDK نسخهٔ ۲.۳.۰](https://github.com/modelcontextprotocol/python-sdk/releases/tag/v2.3.0) و [مستندات میزبانی ASGI](https://py.sdk.modelcontextprotocol.io/run/asgi/).

## اهداف

- افزودن Transport اختیاری و احرازشدهٔ Streamable HTTP بدون تغییر یا تضعیف STDIO.
- استفادهٔ مجدد از Application Serviceها، Workspace Policy، Approval، Registry و Commit Leaseهای موجود.
- احراز هویت تمام درخواست‌های HTTP با Credential صادرشده توسط مدیر سیستم.
- اتصال هر درخواست به یک Context نشست ساخته‌شده و تحت مالکیت سرور.
- محدودکردن Listener به Loopback در این مرحله.
- ردکردن درخواست‌های فاقد Credential/Session معتبر، بدفرمت، منقضی، لغوشده، غیرفعال یا متعلق به Client دیگر.
- خارج نگه‌داشتن Cloudflare Tunnel و انتشار عمومی از این فاز.

## موارد خارج از محدوده

- Listener عمومی، Port Forwarding روتر یا Cloudflare Tunnel.
- Authorization Server مبتنی بر OAuth یا ورود با مرورگر در برش اول. Credentialهای فعلی توسط مدیر سیستم صادر می‌شوند و OAuth Access Token نیستند؛ نباید آن‌ها را OAuth-compliant معرفی کرد.
- پذیرش هویت، Workspace، Operation، Approval یا Session از Tool Argument، بدنهٔ JSON-RPC، Query Parameter یا Proxy Header غیرقابل‌اعتماد.
- ابزار MCP برای Provisioning کلاینت، Rotation Credential، تغییر Grant یا Revocation.
- استفاده از Cloudflare Access به‌جای احراز هویت DevBridge.
- Shell آزاد یا عملیات Mutation جدید.

## معماری Transport و Application

دو نقطهٔ ورود مستقل حفظ شوند:

1. **Runtime مربوط به STDIO:** همان LocalIdentityProvider، Grantهای محلی پیکربندی‌شده، رفتار ابزارها و چرخهٔ عمر فعلی بدون تغییر بماند. درخواست STDIO از Registry کلاینت‌های راه‌دور عبور نکند.
2. **Runtime احرازشدهٔ HTTP:** Provider مستقل برای Identity/Session، Policy مبتنی بر Grantهای Registry و Resolver برای Request Context ساخته شود. Domain/Application Serviceها و پارامترهای صریح RequestContext آن‌ها مجدداً استفاده شوند.

Runtime مربوط به HTTP نباید Principal محلی STDIO یا Grantهای ثابت آن را استفاده کند. هر Tool Handler، Context خود را از Accessor تحت مالکیت سرور دریافت می‌کند که در مرز احرازشدهٔ Transport تنظیم شده است. Context باید در بلوک finally پاک‌سازی شود و بین Taskهای هم‌زمان ASGI نشت نکند.

### Endpointهای HTTP

از یک برنامهٔ والد ASGI استفاده شود که هم MCP ASGI Sub-Application و هم Endpointهای Session مربوط به DevBridge را مدیریت کند.

| Endpoint | متد | هدف | احراز هویت |
|---|---|---|---|
| /session | POST | ساخت Session تحت مالکیت سرور | Bearer Credential |
| /session | DELETE | بستن Session درخواست‌دهنده و باطل‌کردن Approvalهای آن | Bearer + Session Header |
| /mcp | POST/GET/DELETE | Transport مربوط به MCP Streamable HTTP | Bearer + Session Header |

پاسخ ساخت Session فقط شناسهٔ مبهم Session مربوط به DevBridge را برگرداند و Header زیر را داشته باشد: **Cache-Control: no-store**. پاسخ هرگز نباید Credential یا جزئیات داخلی Registry را برگرداند.

### Header مستقل Session در DevBridge

برای Session هویتی برنامه از Header اختصاصی **X-DevBridge-Session** استفاده شود. فرض نکنید **Mcp-Session-Id** در پروتکل MCP معادل آن است:

- شناسه‌های Session مربوط به SDK متعلق به لایهٔ Transport خود MCP هستند.
- SDK قفل‌شدهٔ پروژه رفتار Streamable HTTP را در نسل‌های مختلف پروتکل پشتیبانی می‌کند؛ مسیر Stateless جدید به Header قدیمی MCP وابسته نیست.
- Approval و Commit Validation به یک Session پایدار DevBridge در چند فراخوانی جداگانهٔ Prepare/Commit نیاز دارند.

شناسهٔ Session در DevBridge صرفاً Lookup Key است و به‌تنهایی اثبات هویت نیست. هر درخواست به /mcp باید هر دو Header زیر را داشته باشد:

- Authorization: Bearer <operator-issued-credential>
- X-DevBridge-Session: <server-issued-session-id>

مرز Transport باید برای هر درخواست و پیش از Dispatch در MCP، متد ClientSessionProvider.authenticate_request(bearer_token, session_id) را فراخوانی کند. این متد مرجع تطبیق Session فعال با Client و Credential دقیق باقی می‌ماند. نتیجهٔ احراز هویت بین درخواست‌ها Cache نشود.

Client ابتدا باید با Bearer Credential خود POST /session را فراخوانی کند، شناسهٔ برگشتی را نگه دارد و در تمام درخواست‌های MCP هر دو Header را بفرستد. اگر یک MCP Host نتواند این تبادل اولیه یا Header اختصاصی در هر درخواست را انجام دهد، در برش اول Transport پشتیبانی نمی‌شود؛ به حالت Bearer-only یا Anonymous تنزل ندهید. پیش از اعلام سازگاری هر Host، این رفتار باید واقعاً روی آن آزمایش شود.

## احراز هویت و Request Context

- دقیقاً یک Authorization Header با Scheme از نوع Bearer Parse شود. Header تکراری، بدفرمت، خالی، بیش‌ازحد بزرگ یا دارای Encoding نامعتبر رد شود.
- نبودن یا بدفرمت‌بودن X-DevBridge-Session باعث رد درخواست شود.
- Session Provider پیش از عبور درخواست به MCP ASGI App فراخوانی شود.
- RequestContext تغییرناپذیر برگشتی در Context Variable مخصوص همان درخواست یا سازوکار معادل Server-owned Request State قرار گیرد. Application Serviceها فقط همین Context را دریافت کنند و هرگز Header یا Bearer Token را Parse نکنند.
- Context در تمام مسیرهای موفقیت، خطا و Cancellation پاک‌سازی شود.
- Bearer، Session ID یا Authorization Header خام هرگز Log نشوند.
- خطای احراز هویت عمومی باشد و وجود یا عدم وجود Client، Credential یا Session را افشا نکند.
- خطای Registry/Storage باید Fail Closed باشد؛ آن را به هویت Anonymous یا Local تبدیل نکنید.
- Revocation، Rotation، Disablement، بستن Session و Exact Workspace-Operation Commit Lease از سازوکارهای Lifecycle و تراکنش SQLite موجود استفاده کنند.

Integration اختیاری TokenVerifier و AuthSettings در SDK بر مبنای OAuth Resource Server Metadata طراحی شده است. نباید Issuer جعلی تعریف کرد یا Scheme Credentialهای صادرشده توسط مدیر DevBridge را به‌اشتباه OAuth معرفی کرد. در آینده، پس از انتخاب Issuer واقعی و Flow صدور Credential برای Client، می‌توان از Bearer Middleware داخلی SDK استفاده کرد.

## ترکیب ASGI و مرز شبکه

- برنامهٔ Streamable HTTP با API دقیق نسخهٔ قفل‌شدهٔ mcp==2.3.0 ساخته شود؛ یک تست سازگاری کوچک باید ساخت و راه‌اندازی App را بررسی کند.
- Lifespan برنامهٔ ASGI میزبان باید MCP Session Manager را راه‌اندازی و متوقف کند و تمام منابع DevBridge را با ترتیب قطعی ببندد.
- HTTP Server فقط روی 127.0.0.1 Bind شود. در این فاز هر تنظیمی که 0.0.0.0، :: یا آدرس غیر Loopback درخواست کند رد شود.
- حفاظت DNS-Rebinding و Host/Origin در SDK فعال بماند و فقط Host/Origin دقیق Loopback موردنیاز Clientهای محلی مجاز شود.
- در برش اول CORS مرورگری فعال نشود. اگر بعداً لازم شد، Origin Allowlist دقیق و فقط Header/Methodهای ضروری MCP و Session DevBridge تعریف شوند.
- به Forwarded، X-Forwarded-For، X-Forwarded-Host، Headerهای هویتی Cloudflare یا Metadata دلخواه Proxy اعتماد نشود. پشتیبانی Proxy متعلق به فاز بعدی و نیازمند مرز Trusted Proxy مشخص است.
- سقف Sessionهای MCP Transport از سقف Sessionهای DevBridge مستقل باشد؛ هر دو باید محدود باشند.
- برای Request Body، اندازهٔ Header، تعداد درخواست‌های درحال اجرا و هم‌زمانی هر Client محدودیت صریح تعیین شود. پیش از پیاده‌سازی، مقدار عددی پیش‌فرض انتخاب و مستند شود؛ هیچ تنظیم نامحدودی پذیرفته نیست.
- رفتار عادی Streaming در MCP حفظ شود، مگر آنکه نیاز محصولی مشخص و آزموده‌شده استفاده از JSON-only را توجیه کند.

## ثبت Toolها و ترکیب Serviceها

ثبت Toolها بازآرایی شود تا همان تعریف ابزارها با یکی از دو Resolver قابل ترکیب باشد: Resolver مربوط به Context محلی STDIO یا Resolver مربوط به Context احرازشدهٔ درخواست HTTP.

منطق Authorization دامنه‌ای در HTTP Adapter تکرار نشود. تمام ابزارها همچنان از Application Service مشترک و WorkspacePolicy استفاده کنند. Policy مربوط به HTTP باید از RegistryWorkspaceGrantProvider استفاده کند و Default-Deny باقی بماند.

پیش از فعال‌کردن هر Mutation از طریق HTTP، باید اثبات شود که:
- Prepare و Commit از همان Client/Session Context تحت مالکیت سرور استفاده می‌کنند.
- Approval به Client، Session، Workspace، Operation، Arguments، Resource Fingerprint و Policy Version متصل است.
- Commit، Exact Workspace-Operation Lease را دریافت می‌کند.
- Revocation Credential یا تغییر Grant نمی‌تواند از Commit Lease عبور کند.
- رابط محلی مورداعتماد همچنان تنها مرجع Approval است.

برش عمودی اول فقط ابزارهای Status، فهرست Workspace، فهرست Directory و خواندن محدود متن را ارائه کند. ابزارهای Mutation در HTTP احرازشده تا زمان موفقیت تست‌های انتها‌به‌انتهای Approval و Commit روی Windows غیرفعال بمانند.

## دروازه‌های آزمون ضروری

### آزمون‌های Authentication و Session

- Credential غایب، بدفرمت، تکراری، منقضی، لغوشده یا ناشناخته رد شود.
- Session ID غایب، بدفرمت، ناشناخته، منقضی یا متعلق به Client دیگر رد شود.
- Credential معتبر همراه Session کلاینت دیگر رد شود.
- Rotation، Revocation و Disablement کلاینت، درخواست بعدی را مسدود کند.
- بستن Session، Approvalهای Pending و Approved آن را باطل کند.
- مرزهای Idle و Absolute Timeout اعمال شوند.
- قطعی Registry یا خرابی داده Fail Closed شود.
- ساخت Session و تلاش‌های احراز هویت محدود و Rate-limit شوند.

### آزمون‌های Transport

- App با نسخهٔ قفل‌شدهٔ MCP SDK ساخته و اجرا شود.
- مسیرهای MCP Discovery/Initialize، فهرست ابزارها و فراخوانی Tool با نسخه‌های پروتکل پشتیبانی‌شده کار کنند.
- درخواست فاقد Headerهای معتبر DevBridge هرگز به Tool Dispatch نرسد.
- Context درخواست بین دو Client هم‌زمان یا درخواست‌های متوالی روی Worker مشترک نشت نکند.
- خاتمهٔ Session مربوط به MCP Transport و Session مربوط به DevBridge رفتار صریح و آزموده‌شده داشته باشد.
- Host Header، Origin، DNS-Rebinding، Body بزرگ، Header بدفرمت، Method پشتیبانی‌نشده و Cancellation امن مدیریت شوند.
- Listener فقط روی Loopback Bind شود؛ آدرس Socket واقعی آزموده شود.
- تست‌های موجود STDIO بدون تغییر باقی بمانند و موفق شوند.

### آزمون‌های Authorization و Mutation

- دو Client با Grantهای مجزا فقط به Workspaceهای خود دسترسی داشته باشند.
- Client فاقد Grant برای تمام عملیات Workspace با Default-Deny مواجه شود.
- Grant خواندن، Mutation را مجاز نکند.
- Prepare/Commit نتوانند از مرز Client یا Session عبور کنند.
- Revocation و تغییر Grant با Commitهای تأییدشده Serialize شوند.
- تا زمان عبور از دروازه‌های فوق و آزمون End-to-End رابط Approval مورداعتماد، هیچ Mutation Tool از HTTP ارائه نشود.

## ترتیب اجرا

1. افزودن طراحی Transport و تست سازگاری SDK مختص نسخهٔ قفل‌شده.
2. افزودن Abstraction برای Request Context Resolver بدون تغییر رفتار STDIO.
3. ترکیب Runtime احرازشدهٔ HTTP بدون ابزار Mutation.
4. افزودن تبادل /session و Gate مربوط به Bearer/Session در هر درخواست.
5. افزودن Streamable HTTP فقط روی Loopback و تست‌های Denial/Concurrency در سطح Transport.
6. بررسی سازگاری واقعی Hostهای هدف با Header اختصاصی Session.
7. پس از پایدارشدن Transport فقط‌خواندنی، بررسی جداگانهٔ امنیتی برای ارائهٔ Mutation Toolها.

## معیارهای پذیرش

- رفتار STDIO و هویت محلی آن بدون تغییر باقی بماند.
- هر درخواست HTTP به Bearer Credential تأییدشده و Session فعال DevBridge متصل باشد.
- Grantهای Workspace هر Client از طریق Policy مشترک اعمال شوند.
- هیچ Interface عمومی یا Remote Network در دسترس قرار نگیرد.
- هیچ درخواستی بدون عبور از مرز Authentication/Session به MCP Dispatch نرسد.
- هویت یا Session از طریق MCP Tool Argument قابل تعیین نباشد.
- CI ویندوز و اوبونتو موفق باشد و دروازه‌های دستی مخصوص Windows Desktop/NTFS جداگانه مستند شوند.
- سازگاری فقط برای Hostهایی اعلام شود که تبادل Session و Header اختصاصی آن‌ها واقعاً آزمایش شده است.
