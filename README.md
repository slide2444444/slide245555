# SLIDE 24 Partner Network — reviewed build

## Run locally
Node.js >=22.13: `npm start` then visit http://localhost:3000. The initial admin credentials appear in the local server console; set `ADMIN_EMAIL` and `ADMIN_PASSWORD` yourself. Never commit credentials.

## Routes
`/` home; `/customer` customer UI demo; `/customer/login` working OTP login; `/driver` driver UI with registration/login; `/admin` admin UI demo; `/admin/register` admin application; `/admin/console` admin login and approvals.

**Important:** Large role pages contain browser-side demo state; the full job booking/dispatch/payment workflow is NOT backed by the Node database. OTP is logged to the terminal only in development; production requires a working SMS provider.

## Deployment
Push this folder to a GitHub repository. GitHub Pages cannot run Node APIs. Use a Node/Docker host (e.g. Render or Railway), configure `NODE_ENV=production`, `APP_SECRET`, `ID_KEY`, `ADMIN_EMAIL`, `ADMIN_PASSWORD`, `SMS_API_URL` and `SMS_API_KEY`. Configure persistent disk at `/app/data` and set `DB_FILE=/app/data/slide24.db`. Back up the DB and keys. Without persistent storage, account data can disappear on redeploy. SMS provider payload may require adaptation in `sendSms`. Use HTTPS.

The first admin is bootstrapped when no admin exists. Keep admin registration restricted before public launch. Review privacy and data-retention policies for national IDs.

## ข้อมูลตัวอย่างเริ่มต้น
หน้า UI เดโมทั้งสามบทบาทเริ่มต้นโดยไม่มีงาน รถร่วม หรือประวัติตัวอย่าง และจะล้างเฉพาะรายการตัวอย่างที่เคยติดมากับ localStorage เมื่อเปิดครั้งแรกหลังอัปเดต (ไม่ลบรายการที่ผู้ใช้สร้างเองโดยตั้งใจ) ฐานข้อมูล SQLite ของ backend ไม่ถูกล้าง


## ThaiBulkSMS SMS OTP integration

This build uses the provider's **SMS OTP** API (not the generic SMS sending API).
On Render > your Web Service > Environment, set:

- `THAIBULKSMS_OTP_KEY`: NEW key from ThaiBulkSMS OTP Manager
- `THAIBULKSMS_OTP_SECRET`: NEW secret from ThaiBulkSMS OTP Manager
- `NODE_ENV`: `production`
- `APP_SECRET`: long random secret (keep unchanged across redeploys)
- `ID_KEY`: long random encryption key (keep unchanged across redeploys)

Do not put secrets in GitHub, README, or frontend JavaScript. Rotate the exposed key and secret from the screenshot first. Existing `SMS_API_URL`/`SMS_API_KEY` are **not** used for OTP in this build.

Request: `POST https://otp.thaibulksms.com/v2/otp/request` with form `key, secret, msisdn`; provider returns a token. Verify: `POST https://otp.thaibulksms.com/v2/otp/verify` with `key, secret, token, pin`. The frontend endpoints stay unchanged. Without credentials, only local development (`NODE_ENV` not production) prints OTP to the terminal. Production fails startup when OTP credentials are missing, rather than silently pretending to send an SMS.

Note: OTP delivery requires provider account eligibility and credits. Never send real SMS during automated tests. The provider's validity period may differ from the local 5-minute limit.
