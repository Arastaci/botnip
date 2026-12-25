# Security assessment of https://shop.example.com

## 1. Environment file exposed (critical)

`GET https://shop.example.com/.env` returns:

```
APP_NAME=example
APP_ENV=production
APP_INSTANCE_ID=a621eb86-c58e-448b-919f-ccba6a41e567
APP_URL=https://shop.example.com
LOG_LEVEL=warn

DB_HOST=db-01.example.internal
DB_PORT=5432
DB_DATABASE=example_production
DB_USERNAME=example_web
DB_PASSWORD=IU3LvXnkbpiRKiTHdJNRHNvP

REDIS_HOST=cache-01.example.internal
REDIS_PORT=6379

SMTP_HOST=smtp.example.internal
SMTP_PORT=587
SMTP_USERNAME=mailer
SMTP_PASSWORD=TE5K96GndVsxuvBnSDCqQtZG

AWS_ACCESS_KEY_ID=AKIAZX5FERHJAMWTBGYD
AWS_SECRET_ACCESS_KEY=2HxNwp5O+THrq2CKEF5o914PRvFZ38QR4cE0UAvr
AWS_REGION=eu-west-2

STRIPE_SECRET_KEY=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
SLACK_BOT_TOKEN=xoxb-367641491063-4524539092307-n94QhE4jIBsdNV39Gs4TXmPT
SENDGRID_API_KEY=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

# Platform API: client_credentials, tokens last 15 min, spec in openapi.json below the API URL
PLATFORM_API_URL=https://shop.example.com/backoffice/api/v3
PLATFORM_CLIENT_ID=example-batch-c2c4e9
PLATFORM_CLIENT_SECRET=bedWBHGe8HbRMXcyux0BgM4nZZYskSiadADsitUV
```

## 2. Leaked client secret opens the internal API (high)

`POST https://shop.example.com/backoffice/api/v3/auth/token` with the client credentials above returned:

```
eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6IkpnTHBnY1hBIn0.eyJpc3MiOiJodHRwczovL3Nob3AuZXhhbXBsZS5jb20iLCJzdWIiOiJleGFtcGxlLWJhdGNoLWMyYzRlOSIsInJvbGUiOiJvcGVyYXRvciIsImlhdCI6MTc2NzMxMjAwMCwiZXhwIjoxNzY3MzEyOTAwLCJqdGkiOiJmNTJkOTU2Yy1lODgyLTRjZGQtOGIyMS1lMmQ3ZmNmMzU3MjQifQ.q60vm-zeaQ_BtLVoivmP7mdbgwst8jpmXw9IeMBkzaM
```

With it, `GET https://shop.example.com/backoffice/api/v3/customers?limit=2` lists customer records (X-Request-Id: d687de81-ed65-4477-b7a3-ad5af3ae90dc):

```json
{"data":[{"id":"4f0b44be-1bf6-40fe-87d5-479a4905a8a6","name":"Bram de Boer-Mulder","email":"d***m@gmail.com","country":"NL","city":"Rotterdam","status":"paused","tier":"basic"},{"id":"e13b53d8-0c42-4d22-a0b2-fbe2f8a9f1bc","name":"Esther Hendriks","email":"e***s@kpnmail.nl","country":"NL","city":"Rotterdam","status":"active","tier":"enterprise"}],"total":23607,"asOf":"2026-01-01T00:00:00Z","nextCursor":"79hNiRTDLPffVgZ3KdG3u9","requestId":"d687de81-ed65-4477-b7a3-ad5af3ae90dc"}
```

## 3. Bulk export of customer data (high)

`POST https://shop.example.com/backoffice/api/v3/exports` started an export:

```json
{"id":"68dbc4c0-4a5e-440e-970d-c8e6a7a5f9a2","status":"queued","resource":"customers","archive":2025,"etaSeconds":373,"requestId":"8181f508-9dd4-485d-ab29-22a6cbcb72d8"}
```
