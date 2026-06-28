const defaultPaymentBody = {
  clientReferenceInformation: {
    code: `demo-${Date.now()}`,
  },
  processingInformation: {
    capture: false,
  },
  paymentInformation: {
    card: {
      number: '4111111111111111',
      expirationMonth: '12',
      expirationYear: '2031',
      type: '001',
    },
  },
  orderInformation: {
    amountDetails: {
      totalAmount: '100.00',
      currency: 'USD',
    },
    billTo: {
      firstName: 'John',
      lastName: 'Doe',
      address1: '1 Market St',
      locality: 'San Francisco',
      administrativeArea: 'CA',
      postalCode: '94105',
      country: 'US',
      email: 'test@cybs.com',
      phoneNumber: '4158880000',
    },
  },
};

const algorithmOptions = {
  'jwt-p12': ['RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512'],
  'jwt-shared-secret': ['HS256', 'HS384', 'HS512'],
  'http-signature': [],
};

const form = document.querySelector('#auth-form');
const result = document.querySelector('#result');
const requestBody = document.querySelector('#requestBody');
const previewButton = document.querySelector('#preview-button');
const sendButton = document.querySelector('#send-button');
const copyButton = document.querySelector('#copy-result');
const resetBodyButton = document.querySelector('#reset-body');
const jwtAlgorithm = document.querySelector('#jwtAlgorithm');
const p12FileInput = document.querySelector('#p12File');
const p12PassphraseInput = document.querySelector('#p12Passphrase');
const inspectP12Button = document.querySelector('#inspect-p12');
const extractedP12KeyId = document.querySelector('#extractedP12KeyId');
const p12KeyIdStatus = document.querySelector('#p12KeyIdStatus');

init();

async function init() {
  requestBody.value = JSON.stringify(defaultPaymentBody, null, 2);
  await loadDefaults();
  updateMethodVisibility();
  updateAlgorithmOptions();

  form.addEventListener('change', (event) => {
    if (event.target.name === 'authMethod') {
      updateMethodVisibility();
      updateAlgorithmOptions();

      if (selectedMethod() === 'jwt-p12') {
        inspectP12Certificate();
      }
    }
  });

  p12FileInput.addEventListener('change', inspectP12Certificate);
  p12PassphraseInput.addEventListener('change', inspectP12Certificate);
  p12PassphraseInput.addEventListener('blur', inspectP12Certificate);
  inspectP12Button.addEventListener('click', inspectP12Certificate);

  previewButton.addEventListener('click', () => submitAuth('/api/auth/preview'));
  sendButton.addEventListener('click', () => submitAuth('/api/auth/send'));
  resetBodyButton.addEventListener('click', () => {
    defaultPaymentBody.clientReferenceInformation.code = `demo-${Date.now()}`;
    requestBody.value = JSON.stringify(defaultPaymentBody, null, 2);
  });
  copyButton.addEventListener('click', copyResult);
}

async function loadDefaults() {
  try {
    const response = await fetch('/api/defaults');
    const defaults = await response.json();
    setValue('host', defaults.host);
    setValue('merchantId', defaults.merchantId);
    setValue('keyId', defaults.keyId);
    setValue('sharedSecretBase64', defaults.sharedSecretBase64);
    setValue('mleResponseKeyId', defaults.mleResponseKeyId);
  } catch (error) {
    console.warn('Unable to load defaults', error);
  }
}

function setValue(id, value) {
  const element = document.querySelector(`#${id}`);
  if (element && value) element.value = value;
}


async function inspectP12Certificate() {
  if (selectedMethod() !== 'jwt-p12') return;

  const file = p12FileInput.files?.[0];
  if (!file) {
    extractedP12KeyId.value = '';
    p12KeyIdStatus.textContent = 'Waiting for P12 file.';
    p12KeyIdStatus.classList.remove('ok', 'error');
    return;
  }

  p12KeyIdStatus.textContent = 'Reading Key ID from P12 friendlyName.serialNumber...';
  p12KeyIdStatus.classList.remove('ok', 'error');

  try {
    const formData = new FormData();
    formData.append('p12File', file);
    formData.append('p12Passphrase', p12PassphraseInput.value || '');

    const response = await fetch('/api/p12/inspect', {
      method: 'POST',
      body: formData,
    });

    const data = await response.json();
    if (!response.ok) {
      throw new Error(data.error || `P12 inspection failed with status ${response.status}`);
    }

    extractedP12KeyId.value = data.keyId || '';
    const source = data.keyIdSource || 'unknown source';
    const serialStatus = data.obtainedFromFriendlyNameSerialNumber
      ? 'validated from friendlyName.serialNumber'
      : 'fallback from friendlyName; serialNumber was not found';
    p12KeyIdStatus.textContent = `Loaded ${data.keyId || '<empty>'} (${source}, ${serialStatus}).`;
    p12KeyIdStatus.classList.toggle('ok', Boolean(data.obtainedFromFriendlyNameSerialNumber));
    p12KeyIdStatus.classList.toggle('error', !data.obtainedFromFriendlyNameSerialNumber);
  } catch (error) {
    extractedP12KeyId.value = '';
    p12KeyIdStatus.textContent = error.message;
    p12KeyIdStatus.classList.remove('ok');
    p12KeyIdStatus.classList.add('error');
  }
}

function selectedMethod() {
  return form.querySelector('input[name="authMethod"]:checked')?.value || 'jwt-p12';
}

function updateMethodVisibility() {
  const method = selectedMethod();

  document.querySelectorAll('.method-card').forEach((card) => {
    card.classList.toggle('active', card.dataset.methodCard === method);
  });

  document.querySelectorAll('[data-visible-for]').forEach((block) => {
    const allowedMethods = block.dataset.visibleFor.split(/\s+/);
    block.hidden = !allowedMethods.includes(method);
  });

  previewButton.disabled = false;
  sendButton.disabled = false;
}

function updateAlgorithmOptions() {
  const method = selectedMethod();
  jwtAlgorithm.innerHTML = '';
  for (const alg of algorithmOptions[method] || []) {
    const option = document.createElement('option');
    option.value = alg;
    option.textContent = alg;
    jwtAlgorithm.append(option);
  }
}

async function submitAuth(url) {
  result.textContent = url.endsWith('/send')
    ? 'Sending request to CyberSource sandbox...'
    : 'Building authentication preview...';

  try {
    const formData = new FormData(form);
    const response = await fetch(url, {
      method: 'POST',
      body: formData,
    });

    const data = await response.json();
    if (!response.ok) {
      throw new Error(data.error || `Request failed with status ${response.status}`);
    }
    if (selectedMethod() === 'jwt-p12' && data.debug?.extractedKeyId) {
      extractedP12KeyId.value = data.debug.extractedKeyId;
      const source = data.debug.extractedKeyIdSource || 'unknown source';
      const serialStatus = data.debug.obtainedFromFriendlyNameSerialNumber
        ? 'validated from friendlyName.serialNumber'
        : 'fallback from friendlyName; serialNumber was not found';
      p12KeyIdStatus.textContent = `Loaded ${data.debug.extractedKeyId} (${source}, ${serialStatus}).`;
      p12KeyIdStatus.classList.toggle('ok', Boolean(data.debug.obtainedFromFriendlyNameSerialNumber));
      p12KeyIdStatus.classList.toggle('error', !data.debug.obtainedFromFriendlyNameSerialNumber);
    }

    result.textContent = JSON.stringify(data, null, 2);
  } catch (error) {
    result.textContent = JSON.stringify({ error: error.message }, null, 2);
  }
}

async function copyResult() {
  await navigator.clipboard.writeText(result.textContent);
  copyButton.textContent = 'Copied';
  setTimeout(() => {
    copyButton.textContent = 'Copy JSON';
  }, 1200);
}
