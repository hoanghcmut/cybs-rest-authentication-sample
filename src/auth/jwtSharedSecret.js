const { buildJwtParts, hmacBase64Url, makeJwtHeaders } = require('./common');

const SUPPORTED_ALGS = new Set(['HS256', 'HS384', 'HS512']);
const HMAC_BY_JWT_ALG = {
  HS256: 'sha256',
  HS384: 'sha384',
  HS512: 'sha512',
};

function buildJwtWithSharedSecret(options) {
  const alg = String(options.jwtAlgorithm || 'HS256').toUpperCase();
  if (!SUPPORTED_ALGS.has(alg)) {
    throw new Error(`Unsupported shared-secret JWT algorithm: ${alg}`);
  }

  const parts = buildJwtParts({ ...options, alg });
  const signature = hmacBase64Url(parts.signingInput, options.sharedSecretBase64, HMAC_BY_JWT_ALG[alg]);
  const token = `${parts.signingInput}.${signature}`;
  const headers = makeJwtHeaders({ token, host: parts.normalizedHost });

  return {
    authType: 'jwt-shared-secret',
    headers,
    token,
    canonicalBody: parts.canonicalBody,
    debug: {
      jwtHeader: parts.header,
      jwtPayload: parts.payload,
      signingInputPreview: parts.signingInput,
    },
  };
}

module.exports = { buildJwtWithSharedSecret };
