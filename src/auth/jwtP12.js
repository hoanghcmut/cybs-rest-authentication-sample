const crypto = require('crypto');
const forge = require('node-forge');
const { base64url, buildJwtParts, makeJwtHeaders } = require('./common');

const SUPPORTED_ALGS = new Set(['RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512']);
const HASH_BY_JWT_ALG = {
  RS256: 'RSA-SHA256',
  RS384: 'RSA-SHA384',
  RS512: 'RSA-SHA512',
  PS256: 'RSA-SHA256',
  PS384: 'RSA-SHA384',
  PS512: 'RSA-SHA512',
};

function readP12(p12Buffer, passphrase = '') {
  if (!p12Buffer || !p12Buffer.length) {
    throw new Error('A .p12 file is required for JWT P12 authentication.');
  }

  try {
    const p12Asn1 = forge.asn1.fromDer(p12Buffer.toString('binary'));
    return forge.pkcs12.pkcs12FromAsn1(p12Asn1, false, passphrase || '');
  } catch (error) {
    throw new Error(`Unable to read P12 file. Check the file and passphrase. ${error.message}`);
  }
}

function normalizeFriendlyNameValue(value) {
  if (value === undefined || value === null) return '';
  if (typeof value === 'string') return value.trim();
  if (typeof value === 'number' || typeof value === 'boolean') return String(value).trim();

  // Some parsers can expose values as nested objects. Keep this defensive so the
  // extraction still works if friendlyName contains { serialNumber: '...' }.
  if (typeof value === 'object') {
    if (value.serialNumber) return String(value.serialNumber).trim();
    if (value.value) return String(value.value).trim();
  }

  return '';
}

function getFriendlyName(bag) {
  return normalizeFriendlyNameValue(bag?.attributes?.friendlyName?.[0]);
}

function extractSerialNumberFromFriendlyName(friendlyName) {
  const text = normalizeFriendlyNameValue(friendlyName);
  if (!text) return '';

  // Handles common formats such as:
  //   serialNumber=123456789
  //   friendlyName: serialNumber=123456789, CN=...
  //   /CN=.../serialNumber=123456789
  //   {"serialNumber":"123456789"}
  const patterns = [
    /"serialNumber"\s*:\s*"([^"\\]*(?:\\.[^"\\]*)*)"/i,
    /(?:^|[,/;\s])serialNumber\s*=\s*"?([^",/;\s]+)"?/i,
    /(?:^|[,/;\s])serialNumber\s*:\s*"?([^",/;\s]+)"?/i,
    /(?:^|[,/;\s])serialNumber\s+"?([^",/;\s]+)"?/i,
  ];

  for (const pattern of patterns) {
    const match = text.match(pattern);
    if (match?.[1]) {
      return match[1].replace(/\\"/g, '"').trim();
    }
  }

  return '';
}

function getAllP12Bags(p12) {
  return p12.safeContents.flatMap((safeContent) => safeContent.safeBags || []);
}

function getFriendlyNameCandidates(p12) {
  const allBags = getAllP12Bags(p12);
  const keyBags = allBags.filter((bag) => bag.key && getFriendlyName(bag));
  const certBags = allBags.filter((bag) => bag.cert && getFriendlyName(bag));
  const anyNamedBags = allBags.filter((bag) => getFriendlyName(bag));

  // Prefer private-key bags because the JWT signs with the private key. Fall back
  // to certificate bags / named bags because some P12 files store friendlyName on
  // the certificate bag only.
  return [...keyBags, ...certBags, ...anyNamedBags].map((bag) => ({
    bag,
    friendlyName: getFriendlyName(bag),
  }));
}

function inspectKeyIdFromP12(p12) {
  const candidates = getFriendlyNameCandidates(p12);

  for (const candidate of candidates) {
    const serialNumber = extractSerialNumberFromFriendlyName(candidate.friendlyName);
    if (serialNumber) {
      return {
        keyId: serialNumber,
        keyIdSource: 'friendlyName.serialNumber',
        friendlyName: candidate.friendlyName,
        obtainedFromSerialNumber: true,
      };
    }
  }

  // Backward-compatible fallback: if the P12 friendlyName is itself the Key ID,
  // use it, but mark the source clearly so you can validate whether serialNumber
  // was present.
  const firstFriendlyName = candidates.find((candidate) => candidate.friendlyName)?.friendlyName || '';
  if (firstFriendlyName) {
    return {
      keyId: firstFriendlyName,
      keyIdSource: 'friendlyName',
      friendlyName: firstFriendlyName,
      obtainedFromSerialNumber: false,
    };
  }

  throw new Error('Unable to extract Key ID from P12. Expected serialNumber inside the bag friendlyName.');
}

function extractKeyIdFromP12(p12) {
  return inspectKeyIdFromP12(p12).keyId;
}

function extractPrivateKeyPemFromP12(p12OrBuffer, passphrase = '') {
  const p12 = Buffer.isBuffer(p12OrBuffer) ? readP12(p12OrBuffer, passphrase) : p12OrBuffer;

  const keyBags = [
    ...(p12.getBags({ bagType: forge.pki.oids.pkcs8ShroudedKeyBag })[forge.pki.oids.pkcs8ShroudedKeyBag] || []),
    ...(p12.getBags({ bagType: forge.pki.oids.keyBag })[forge.pki.oids.keyBag] || []),
  ];

  const keyBag = keyBags.find((bag) => bag.key);
  if (!keyBag) {
    throw new Error('No private key was found in the P12 file.');
  }

  return forge.pki.privateKeyToPem(keyBag.key);
}

function inspectP12Credentials(p12Buffer, passphrase = '') {
  try {
    const p12 = readP12(p12Buffer, passphrase);
    return inspectKeyIdFromP12(p12);
  } catch (error) {
    throw new Error(`Unable to inspect P12. ${error.message}`);
  }
}

function extractP12Credentials(p12Buffer, passphrase = '') {
  try {
    const p12 = readP12(p12Buffer, passphrase);
    const keyIdDetails = inspectKeyIdFromP12(p12);
    return {
      ...keyIdDetails,
      privateKeyPem: extractPrivateKeyPemFromP12(p12),
    };
  } catch (error) {
    throw new Error(`Unable to extract credentials from P12. ${error.message}`);
  }
}

function buildJwtWithP12(options) {
  const alg = String(options.jwtAlgorithm || 'RS256').toUpperCase();
  if (!SUPPORTED_ALGS.has(alg)) {
    throw new Error(`Unsupported P12 JWT algorithm: ${alg}`);
  }

  const p12Credentials = extractP12Credentials(options.p12Buffer, options.p12Passphrase);
  const parts = buildJwtParts({
    ...options,
    alg,
    // For JWT P12, the JWT header kid is extracted from friendlyName.serialNumber
    // inside the P12 instead of being entered manually on the page.
    keyId: p12Credentials.keyId,
  });

  const signOptions = {
    key: p12Credentials.privateKeyPem,
  };

  if (alg.startsWith('PS')) {
    signOptions.padding = crypto.constants.RSA_PKCS1_PSS_PADDING;
    signOptions.saltLength = crypto.constants.RSA_PSS_SALTLEN_DIGEST;
  }

  const signature = crypto.sign(HASH_BY_JWT_ALG[alg], Buffer.from(parts.signingInput, 'utf8'), signOptions);
  const token = `${parts.signingInput}.${base64url(signature)}`;
  const headers = makeJwtHeaders({ token, host: parts.normalizedHost });

  return {
    authType: 'jwt-p12',
    headers,
    token,
    canonicalBody: parts.canonicalBody,
    debug: {
      jwtHeader: parts.header,
      jwtPayload: parts.payload,
      signingInputPreview: parts.signingInput,
      extractedKeyId: p12Credentials.keyId,
      extractedKeyIdSource: p12Credentials.keyIdSource,
      extractedFriendlyName: p12Credentials.friendlyName,
      obtainedFromFriendlyNameSerialNumber: p12Credentials.obtainedFromSerialNumber,
      privateKeyLoaded: true,
    },
  };
}

module.exports = {
  buildJwtWithP12,
  extractKeyIdFromP12,
  extractP12Credentials,
  extractPrivateKeyPemFromP12,
  extractSerialNumberFromFriendlyName,
  inspectKeyIdFromP12,
  inspectP12Credentials,
};
