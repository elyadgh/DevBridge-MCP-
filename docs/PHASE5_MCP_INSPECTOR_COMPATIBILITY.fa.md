# سازگاری MCP Inspector — فاز ۵

## وضعیت

**رویه مستند شده، اما هنوز با اجرای واقعی تأیید نشده است.** پیش‌نمایش HTTP فعلی DevBridge فقط روی Loopback فعال است و فقط ابزارهای خواندنی را ارائه می‌کند. این سند روش آزمایش آن با MCP Inspector CLI را توضیح می‌دهد. تا زمانی که اجرای موفق واقعاً مشاهده نشود، نباید سازگاری Inspector را تأییدشده اعلام کرد.

اتصال دو مرحله دارد، چون DevBridge به Session ساخته‌شده توسط سرور نیاز دارد:

1. ارسال Bearer Credential صادرشده توسط مدیر به `POST /session`.
2. ارسال هم‌زمان Bearer Credential و Header برگشتی `X-DevBridge-Session` در تمام درخواست‌های MCP به `/mcp`.

Inspector برای Streamable HTTP از Headerهای سفارشی تکرارشونده پشتیبانی می‌کند؛ اما قابلیت Header ثابت آن، تبادل `POST /session` مربوط به DevBridge را انجام نمی‌دهد و Session ID برگشتی را به‌صورت پویا دریافت نمی‌کند. بنابراین Session باید جداگانه ساخته شود. مراجع: [تنظیمات سرور Inspector](https://github.com/modelcontextprotocol/inspector/blob/main/docs/mcp-server-configuration.md) و [مستندات CLI مربوط به Inspector](https://github.com/modelcontextprotocol/inspector/blob/main/clients/cli/README.md).

## پیش‌نیازها

- DevBridge را با روش مستندشدهٔ اجرای HTTP احرازشده به‌صورت محلی اجرا کنید.
- تأیید کنید Listener روی `127.0.0.1:8765` قرار دارد؛ آن را روی شبکهٔ محلی یا اینترنت منتشر نکنید.
- یک Client آزمایشی مستقل و کوتاه‌عمر با Grant فقط‌خواندنی برای یک Workspace آزمایشی و دورریختنی بسازید.
- برای آزمایش دستی از Credential آزمایشی استفاده کنید. Credential اصلی را در ترمینال، چت، Screenshot یا فایل‌های Repository قرار ندهید.
- نسخهٔ پشتیبانی‌شدهٔ Node.js نصب باشد (`^22.23.4` یا `^24.22.1` یا `>=26.12.1`). برای تکرارپذیری، این رویه Inspector نسخهٔ **2.19.0** را Pin می‌کند؛ هنگام ارتقا، نسخه را آگاهانه بازبینی و تغییر دهید. مراجع: [انتشار Inspector نسخهٔ 2.19.0](https://github.com/modelcontextprotocol/inspector/releases/tag/2.19.0) و [نیازمندی‌های Package](https://www.npmjs.com/package/@modelcontextprotocol/inspector).

## مرحلهٔ ۱ — ساخت Session در DevBridge

نمونه برای PowerShell:

```powershell
$secure = Read-Host "DevBridge test bearer credential" -AsSecureString
$ptr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
try {
  $env:DEVBRIDGE_BEARER = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr)
} finally {
  [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr)
  $secure.Dispose()
}
$session = Invoke-RestMethod `
  -Method Post `
  -Uri "http://127.0.0.1:8765/session" `
  -Headers @{ Authorization = "Bearer $env:DEVBRIDGE_BEARER" }

$env:DEVBRIDGE_SESSION = $session.session_id
if (-not $env:DEVBRIDGE_SESSION) { throw "DevBridge did not return session_id" }
```

پاسخ باید دارای `session_id` غیرخالی باشد. این شناسه را Metadata حساس در نظر بگیرید و آن را Log یا منتشر نکنید. Session ID Credential نیست و بدون Bearer Credential متناظر نباید پذیرفته شود.

اگر درخواست ناموفق بود، متوقف شوید. برای اتصال، به حالت Bearer-only نروید، الزام Session را حذف نکنید و اعتبارسنجی Host/Origin را غیرفعال نکنید.

## مرحلهٔ ۲ — فهرست‌کردن ابزارها با Inspector CLI

```powershell
npx --yes @modelcontextprotocol/inspector@2.19.0 --cli `
  "http://127.0.0.1:8765/mcp" `
  --transport http `
  --method tools/list `
  --header "Authorization: Bearer $env:DEVBRIDGE_BEARER" `
  --header "X-DevBridge-Session: $env:DEVBRIDGE_SESSION"
```

مستندات Inspector نسخهٔ ۲، گزینهٔ تکرارشوندهٔ `--header "Name: Value"` را برای Clientهای HTTP/SSE تعریف می‌کند. هر دو Header بالا برای DevBridge الزامی‌اند.

**آرگومان‌های خط فرمان ممکن است برای Processهای محلی دیگر قابل مشاهده باشند یا در گزارش‌های Shell/Process باقی بمانند.** فقط از Credential آزمایشی و دورریختنی، روی سیستم مورداعتماد استفاده کنید و بلافاصله پس از تست آن را لغو کنید. این روش فقط برای Smoke Test سازگاری است و روش پیشنهادی انتقال Secret در محیط عملیاتی نیست.

نام ابزارهای مورد انتظار در پیش‌نمایش HTTP فعلی:

- `get_server_status`
- `list_workspaces`
- `list_directory`
- `read_text_file`

پیش‌نمایش HTTP نباید ابزار Mutation یا اجرای Process ارائه کند. اگر Inspector ابزارهای دیگری نشان داد، ادامه ندهید و علت را بررسی کنید.

## مرحلهٔ ۳ — اعتبارسنجی یک فراخوانی فقط‌خواندنی

پس از موفقیت `tools/list`، با Inspector CLI یک ابزار خواندنی مانند `get_server_status` یا `list_workspaces` را روی Workspace آزمایشی فراخوانی کنید. موفقیت `tools/list` به‌تنهایی مجوز Tool Call، جداسازی Workspace یا رفتار Revocation را اثبات نمی‌کند.

برای ثبت کامل نتیجهٔ سازگاری، موارد زیر را ثبت کنید:

- نسخهٔ دقیق Inspector و Node.js؛
- سیستم‌عامل و Commit SHA مربوط به DevBridge؛
- موفقیت ساخت Session (فقط Status را ثبت کنید، نه Token یا Session ID)؛
- موفقیت `tools/list` و یک `tools/call` فقط‌خواندنی؛
- تأیید نبود ابزارهای Mutation/Process؛
- نتیجهٔ تست منفی با Session Header حذف‌شده یا نامنطبق؛
- تأیید لغو Credential آزمایشی در پایان.

Secretها را در CI Log ثبت نکنید و Transcript ترمینالی را که Headerها را دارد Upload نکنید.

## مرحلهٔ ۴ — بستن Session و لغو Credential آزمایشی

در PowerShell:

```powershell
Invoke-RestMethod `
  -Method Delete `
  -Uri "http://127.0.0.1:8765/session" `
  -Headers @{
    Authorization = "Bearer $env:DEVBRIDGE_BEARER"
    "X-DevBridge-Session" = $env:DEVBRIDGE_SESSION
  }

Remove-Item Env:DEVBRIDGE_SESSION
Remove-Item Env:DEVBRIDGE_BEARER
```

سپس Credential آزمایشی را با دستور محلی `devbridge-admin` لغو کنید. بستن Session و Revocation Credential دو اقدام پاک‌سازی مستقل‌اند؛ هر دو باید انجام شوند.

## محدودیت‌ها و مرز تأیید سازگاری

- این رویه برای **Inspector CLI** است، نه رابط مرورگری Inspector.
- پشتیبانی Header سفارشی در Inspector فقط تزریق Header را حل می‌کند؛ Bootstrap مربوط به Session در DevBridge را پیاده‌سازی نمی‌کند.
- این رویه هنوز روی Gateway در حال اجرای پروژه آزمایش نشده است. تا زمان موفقیت مراحل دقیق روی یک Build در حال اجرا، سازگاری Inspector تأییدشده نیست.
- این سند سازگاری Claude Desktop، Cursor، VS Code، ChatGPT یا هیچ MCP Host دیگری را تأیید نمی‌کند.
- این سند مجوز Bind عمومی، اعتماد به Reverse Proxy، Cloudflare Tunnel، Secure MCP Tunnel یا ابزارهای Mutation نیست.
- برای سازگارکردن Client، بررسی‌های احراز هویت و Session در DevBridge را تضعیف نکنید. Hostی که قادر به Bootstrap و ارسال هر دو Header نباشد، با این Adapter پشتیبانی نمی‌شود.
