require('dotenv').config();

const path = require('path');
const express = require('express');
const multer = require('multer');

const { buildJwtWithP12, inspectP12Credentials } = require('./auth/jwtP12');
const { buildJwtWithSharedSecret } = require('./auth/jwtSharedSecret');
const { buildHttpSignature } = require('./auth/httpSignature');
const { normalizeHost, normalizeMethod, normalizePath, redactHeaders } = require('./auth/common');

const app = express();
const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 2 * 1024 * 1024 },
});

app.use(express.static(path.join(__dirname, '..', 'public')));
app.use(express.json({ limit: '1mb' }));

app.get('/api/defaults', (_req, res) => {
  res.json({
    host: process.env.CYBS_HOST || 'apitest.cybersource.com',
    merchantId: process.env.CYBS_MERCHANT_ID || '',
    keyId: process.env.CYBS_KEY_ID || '',
    sharedSecretBase64: process.env.CYBS_SHARED_SECRET_BASE64 ? '<loaded-from-env>' : '',
    mleResponseKeyId: process.env.CYBS_MLE_RESPONSE_KEY_ID || '',
  });
});


app.post('/api/p12/inspect', upload.single('p12File'), async (req, res) => {
  try {
    const details = inspectP12Credentials(req.file?.buffer, req.body.p12Passphrase || '');
    res.json({
      keyId: details.keyId,
      keyIdSource: details.keyIdSource,
      friendlyName: details.friendlyName,
      obtainedFromFriendlyNameSerialNumber: details.obtainedFromSerialNumber,
    });
  } catch (error) {
    res.status(400).json({ error: error.message });
  }
});

app.post('/api/auth/preview', upload.single('p12File'), async (req, res) => {
  try {
    const result = buildAuthResult(req.body, req.file);
    res.json(formatPreview(result));
  } catch (error) {
    res.status(400).json({ error: error.message });
  }
});

app.post('/api/auth/send', upload.single('p12File'), async (req, res) => {
  try {
    const result = buildAuthResult(req.body, req.file);
    const response = await sendCyberSourceRequest(req.body, result);
    res.json({
      ...formatPreview(result),
      cybersourceResponse: response,
    });
  } catch (error) {
    const status = error.statusCode && Number.isInteger(error.statusCode) ? error.statusCode : 400;
    res.status(status).json({ error: error.message, details: error.details });
  }
});

function buildAuthResult(body, file) {
  const authMethod = String(body.authMethod || '').trim();
  const host = normalizeHost(body.host || process.env.CYBS_HOST || 'apitest.cybersource.com');
  const method = normalizeMethod(body.method || 'POST');
  const resourcePath = normalizePath(body.resourcePath || '/pts/v2/payments');
  const merchantId = String(body.merchantId || process.env.CYBS_MERCHANT_ID || '').trim();
  const keyId = String(body.keyId || process.env.CYBS_KEY_ID || '').trim();
  const sharedSecretBase64 = getSharedSecret(body.sharedSecretBase64);
  const mleResponseKeyId = String(body.mleResponseKeyId || process.env.CYBS_MLE_RESPONSE_KEY_ID || '').trim();
  const jwtAlgorithm = String(body.jwtAlgorithm || '').trim();
  const bodyText = String(body.requestBody || '').trim();

  const options = {
    host,
    method,
    resourcePath,
    merchantId,
    keyId,
    sharedSecretBase64,
    mleResponseKeyId,
    jwtAlgorithm,
    bodyText,
  };

  if (authMethod === 'jwt-p12') {
    return buildJwtWithP12({
      ...options,
      p12Buffer: file?.buffer,
      p12Passphrase: body.p12Passphrase || '',
    });
  }

  if (authMethod === 'jwt-shared-secret') {
    return buildJwtWithSharedSecret(options);
  }

  if (authMethod === 'http-signature') {
    return buildHttpSignature(options);
  }

  throw new Error('Select a supported authentication method.');
}

function getSharedSecret(valueFromForm) {
  if (valueFromForm && valueFromForm !== '<loaded-from-env>') return String(valueFromForm).trim();
  return String(process.env.CYBS_SHARED_SECRET_BASE64 || '').trim();
}

function formatPreview(result) {
  return {
    authType: result.authType,
    request: {
      headers: result.headers,
      redactedHeaders: redactHeaders(result.headers),
      body: result.canonicalBody,
    },
    debug: result.debug,
    token: result.token,
  };
}

async function sendCyberSourceRequest(formBody, authResult) {
  const host = normalizeHost(formBody.host || process.env.CYBS_HOST || 'apitest.cybersource.com');
  const method = normalizeMethod(formBody.method || 'POST');
  const resourcePath = normalizePath(formBody.resourcePath || '/pts/v2/payments');
  const url = `https://${host}${resourcePath}`;
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 30_000);

  try {
    const response = await fetch(url, {
      method,
      headers: authResult.headers,
      body: ['GET', 'DELETE'].includes(method) ? undefined : authResult.canonicalBody,
      signal: controller.signal,
    });

    const text = await response.text();
    let parsedBody = text;
    try {
      parsedBody = text ? JSON.parse(text) : null;
    } catch (_) {
      // Keep raw response body if it is not JSON.
    }

    return {
      status: response.status,
      statusText: response.statusText,
      headers: Object.fromEntries(response.headers.entries()),
      body: parsedBody,
    };
  } catch (error) {
    error.statusCode = 502;
    error.details = { url, method };
    if (error.name === 'AbortError') {
      error.message = 'CyberSource request timed out after 30 seconds.';
    }
    throw error;
  } finally {
    clearTimeout(timeout);
  }
}

const port = Number(process.env.PORT || 3000);
app.listen(port, () => {
  console.log(`CyberSource REST auth demo running at http://localhost:${port}`);
});
