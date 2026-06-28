const {
  canonicalizeJsonBody,
  hmacBase64,
  hasRequestBody,
  normalizeHost,
  normalizeMethod,
  normalizePath,
  sha256Base64,
  validateRequired,
} = require('./common');

function buildHttpSignature(options) {
  const host = normalizeHost(options.host);
  const method = normalizeMethod(options.method);
  const resourcePath = normalizePath(options.resourcePath);
  const merchantId = String(options.merchantId || '').trim();
  const keyId = String(options.keyId || '').trim();
  const canonicalBody = canonicalizeJsonBody(options.bodyText);
  const date = new Date().toUTCString();

  validateRequired({ host, resourcePath, merchantId, keyId });

  const signedHeaderNames = ['host', 'v-c-date', 'request-target'];
  const validationLines = [
    `host: ${host}`,
    `v-c-date: ${date}`,
    `request-target: ${method.toLowerCase()} ${resourcePath}`,
  ];

  const headers = {
    'content-type': 'application/json',
    host,
    'v-c-date': date,
    'v-c-merchant-id': merchantId,
  };

  if (hasRequestBody(method, canonicalBody)) {
    const digest = `SHA-256=${sha256Base64(canonicalBody)}`;
    headers.digest = digest;
    signedHeaderNames.push('digest');
    validationLines.push(`digest: ${digest}`);
  }

  signedHeaderNames.push('v-c-merchant-id');
  validationLines.push(`v-c-merchant-id: ${merchantId}`);

  const validationString = validationLines.join('\n');
  const signatureHash = hmacBase64(validationString, options.sharedSecretBase64, 'sha256');

  headers.signature = `keyid="${keyId}", algorithm="HmacSHA256", headers="${signedHeaderNames.join(' ')}", signature="${signatureHash}"`;

  return {
    authType: 'http-signature',
    headers,
    canonicalBody,
    debug: {
      signedHeaderNames,
      validationString,
    },
  };
}

module.exports = { buildHttpSignature };
