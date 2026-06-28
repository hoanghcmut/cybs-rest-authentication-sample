const crypto = require('crypto');

function normalizeHost(host) {
  return String(host || '')
    .replace(/^https?:\/\//i, '')
    .replace(/\/+$/g, '')
    .trim();
}

function normalizePath(path) {
  const value = String(path || '').trim();
  if (!value) return '/pts/v2/payments';
  return value.startsWith('/') ? value : `/${value}`;
}

function normalizeMethod(method) {
  return String(method || 'POST').toUpperCase();
}

function hasRequestBody(method, bodyText) {
  const upper = normalizeMethod(method);
  return !['GET', 'DELETE'].includes(upper) && Boolean(String(bodyText || '').trim());
}

function canonicalizeJsonBody(bodyText) {
  const raw = String(bodyText || '').trim();
  if (!raw) return '';

  try {
    return JSON.stringify(JSON.parse(raw));
  } catch (error) {
    throw new Error(`Request body must be valid JSON. ${error.message}`);
  }
}

function sha256Base64(text) {
  return crypto.createHash('sha256').update(text, 'utf8').digest('base64');
}

function base64url(input) {
  const buffer = Buffer.isBuffer(input) ? input : Buffer.from(String(input), 'utf8');
  return buffer
    .toString('base64')
    .replace(/=/g, '')
    .replace(/\+/g, '-')
    .replace(/\//g, '_');
}

function hmacBase64Url(signingInput, base64Secret, algorithm = 'sha256') {
  const secret = decodeBase64Secret(base64Secret);
  const signature = crypto.createHmac(algorithm, secret).update(signingInput, 'utf8').digest();
  return base64url(signature);
}

function hmacBase64(signingInput, base64Secret, algorithm = 'sha256') {
  const secret = decodeBase64Secret(base64Secret);
  return crypto.createHmac(algorithm, secret).update(signingInput, 'utf8').digest('base64');
}

function decodeBase64Secret(base64Secret) {
  const clean = String(base64Secret || '').trim();
  if (!clean) {
    throw new Error('Shared secret is required and must be base64 encoded.');
  }

  const decoded = Buffer.from(clean, 'base64');
  if (!decoded.length) {
    throw new Error('Shared secret could not be base64 decoded.');
  }
  return decoded;
}

function buildJwtParts({
  alg,
  keyId,
  merchantId,
  host,
  method,
  resourcePath,
  bodyText,
  mleResponseKeyId,
}) {
  const normalizedMethod = normalizeMethod(method);
  const normalizedHost = normalizeHost(host);
  const normalizedPath = normalizePath(resourcePath);
  const canonicalBody = canonicalizeJsonBody(bodyText);
  const now = Math.floor(Date.now() / 1000);

  const header = {
    alg,
    typ: 'JWT',
    kid: String(keyId || '').trim(),
  };

  const payload = {
    iat: now,
    exp: now + 120,
    iss: String(merchantId || '').trim(),
    jti: crypto.randomUUID(),
    'request-host': normalizedHost,
    'request-method': normalizedMethod.toLowerCase(),
    'request-resource-path': normalizedPath,
    'v-c-jwt-version': '2',
    'v-c-merchant-id': String(merchantId || '').trim(),
  };

  if (mleResponseKeyId) {
    payload['v-c-response-mle-kid'] = String(mleResponseKeyId).trim();
  }

  if (hasRequestBody(normalizedMethod, canonicalBody)) {
    payload.digest = sha256Base64(canonicalBody);
    payload.digestAlgorithm = 'SHA-256';
  }

  validateRequired({
    merchantId: payload.iss,
    keyId: header.kid,
    host: normalizedHost,
    resourcePath: normalizedPath,
  });

  const encodedHeader = base64url(JSON.stringify(header));
  const encodedPayload = base64url(JSON.stringify(payload));
  const signingInput = `${encodedHeader}.${encodedPayload}`;

  return {
    header,
    payload,
    signingInput,
    canonicalBody,
    normalizedMethod,
    normalizedHost,
    normalizedPath,
  };
}

function validateRequired(fields) {
  const missing = Object.entries(fields)
    .filter(([, value]) => value === undefined || value === null || String(value).trim() === '')
    .map(([key]) => key);

  if (missing.length) {
    throw new Error(`Missing required field(s): ${missing.join(', ')}`);
  }
}

function makeJwtHeaders({ token, host }) {
  return {
    'content-type': 'application/json',
    host,
    authorization: `Bearer ${token}`,
  };
}

function redactHeaders(headers) {
  const output = { ...headers };
  if (output.authorization) output.authorization = output.authorization.replace(/Bearer\s+.+/i, 'Bearer <redacted-jwt>');
  if (output.signature) output.signature = output.signature.replace(/signature="[^"]+"/, 'signature="<redacted-signature>"');
  return output;
}

module.exports = {
  base64url,
  buildJwtParts,
  canonicalizeJsonBody,
  hmacBase64,
  hmacBase64Url,
  hasRequestBody,
  makeJwtHeaders,
  normalizeHost,
  normalizeMethod,
  normalizePath,
  redactHeaders,
  sha256Base64,
  validateRequired,
};
