# CyberSource REST Authentication Demo - Node.js

A small local demo for comparing CyberSource REST authentication approaches from the **Getting Started with REST** guide:

- JWT using a P12 certificate
- JWT using a shared secret key pair
- HTTP Signature Security / HTTP authentication (deprecating)

The app starts with a first page where you select the authentication method, enter credentials, preview the generated headers/token, and optionally send a test request to the CyberSource sandbox.

> Security note: this demo is for local development only. Do not deploy it as-is. Do not paste production keys into a shared browser/session. Do not commit `.env`, P12 files, or secrets.

## Prerequisites

- Node.js 18+
- A CyberSource sandbox account
- Credentials for one of:
  - P12 certificate + P12 passphrase. The demo extracts the JWT Key ID from `friendlyName.serialNumber` inside the P12 automatically.
  - REST API shared secret key ID + base64 shared secret

## Run

```bash
npm install
cp .env.example .env
npm run dev
```

Open:

```text
http://localhost:3000
```

## What the demo does

### JWT using P12 certificate

The server extracts both the private key and Key ID from the uploaded `.p12`. The Key ID is parsed from `serialNumber` inside the P12 bag `friendlyName` and written into the JWS header as `kid`, so the UI does not ask for a predefined Key ID for this auth mode. The page also displays the extracted Key ID as a read-only reference after you upload the P12 and enter the passphrase. Then the server builds the JWS header/payload, signs the JWT with an RSA algorithm such as `RS256`, and sends it as:

```text
Authorization: Bearer <jwt>
```

### JWT using shared secret

The server builds the same JWS claims, signs the token with `HS256` using the base64-decoded shared secret, and sends it as:

```text
Authorization: Bearer <jwt>
```

### HTTP Signature Security

The server builds:

- `host`
- `v-c-date`
- `request-target`
- `digest` for non-empty non-GET/DELETE requests
- `v-c-merchant-id`
- `signature`

The signature is an HMAC-SHA256 over the validation string using the base64-decoded shared secret.

## Default test request

The UI defaults to this sandbox authorization endpoint:

```text
POST https://apitest.cybersource.com/pts/v2/payments
```

The body is a common CyberSource test-card authorization payload. Your sandbox processor/config may require additional fields.

## Message-Level Encryption (MLE)

The 2026 CyberSource REST guide warns that JWT construction requirements changed and that merchants must update to support Message-Level Encryption. This demo focuses on authentication and includes an optional `v-c-response-mle-kid` claim field, but it does **not** perform request/response MLE encryption/decryption.

For production readiness, add full MLE support using CyberSource’s latest guide or follow CyberSource’s latest production integration guidance.

## Project layout

```text
public/
  index.html       First-page auth method selector and request builder
  app.js           Browser UI logic
  styles.css       Dark-mode UI styling
src/
  server.js        Express app and CyberSource request sender
  auth/common.js   Digest, base64url, JWT payload, helpers
  auth/jwtP12.js   Extracts friendlyName.serialNumber + RSA/PSS JWT signing
  auth/jwtSharedSecret.js
  auth/httpSignature.js
```
