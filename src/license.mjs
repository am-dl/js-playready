import { elGamalDecrypt, aesEcbEncryptBlock } from './crypto.mjs';
import { aesCmac } from './cmac.mjs';
import {
  parseXMR, findLeaf, parseContentKey, parseECCDeviceKey, parseSignature, parseAuxKeys,
  XMR_TYPE_CONTENT_KEY, XMR_TYPE_SIGNATURE, XMR_TYPE_AUX_KEY, XMR_TYPE_ECC_DEVICE_KEY,
  CIPHER_ECC256, CIPHER_ECC256_WITH_KZ, CIPHER_ECC256_VIA_SYMMETRIC, MAGIC_CONSTANT_ZERO,
} from './xmr.mjs';

export function extractXMRFromXML(text) {
  const blobs = [];
  const re = /<(?:[A-Za-z0-9]+:)?License(?![A-Za-z0-9])[^>]*>([\s\S]*?)<\/(?:[A-Za-z0-9]+:)?License\s*>/g;
  let match;
  while ((match = re.exec(text)) !== null) {
    const inner = match[1].trim();
    try {
      const raw = Buffer.from(inner, 'base64');
      if (raw.length > 4) blobs.push(raw);
    } catch { /* skip */ }
  }
  return blobs;
}

export function parseLicenseResponse(device, licenseData) {
  const buf = Buffer.isBuffer(licenseData) ? licenseData : Buffer.from(licenseData);
  const trimmed = buf.toString('utf8').trim();

  let xmrBlobs = [];
  if (trimmed.startsWith('XMR\x00')) {
    xmrBlobs = [buf];
  } else if (trimmed.startsWith('<')) {
    xmrBlobs = extractXMRFromXML(trimmed);
    if (xmrBlobs.length === 0) throw new Error('license xml contains no XMR licenses');
  } else {
    const dec = Buffer.from(trimmed, 'base64');
    if (dec.length > 4 && dec.toString('ascii', 0, 4) === 'XMR\x00') xmrBlobs = [dec];
    else throw new Error('unrecognized license response format');
  }

  let lastErr = new Error('no licenses in response');
  for (const blob of xmrBlobs) {
    try {
      return extractContentKey(device, blob);
    } catch (err) {
      lastErr = err;
    }
  }
  throw lastErr;
}

export function extractContentKey(device, xmrRaw) {
  const license = parseXMR(xmrRaw);

  const eccLeaf = findLeaf(license, XMR_TYPE_ECC_DEVICE_KEY);
  if (!eccLeaf) throw new Error('xmr: no ECC public key in license');
  const eccDevKey = parseECCDeviceKey(eccLeaf);
  if (!eccDevKey.key.equals(device.encryptionKey.publicBytes())) {
    throw new Error('xmr: public encryption key does not match device');
  }

  const ckLeaf = findLeaf(license, XMR_TYPE_CONTENT_KEY);
  if (!ckLeaf) throw new Error('xmr: no content key object in license');
  const ck = parseContentKey(ckLeaf);

  if (![CIPHER_ECC256, CIPHER_ECC256_WITH_KZ, CIPHER_ECC256_VIA_SYMMETRIC].includes(ck.cipherType)) {
    throw new Error(`xmr: invalid cipher type 0x${ck.cipherType.toString(16)}`);
  }
  const viaSymmetric = ck.cipherType === CIPHER_ECC256_VIA_SYMMETRIC;

  let elGamalInput = ck.encryptedKey;
  if (viaSymmetric) {
    if (ck.encryptedKey.length < 144 + 32) throw new Error('xmr: via-symmetric encrypted key too short');
    elGamalInput = ck.encryptedKey.subarray(0, 128);
  } else if (ck.encryptedKey.length !== 128) {
    throw new Error(`xmr: unexpected encrypted key length ${ck.encryptedKey.length}`);
  }

  const decrypted = elGamalDecrypt(device.encryptionKey.scalar, elGamalInput);
  if (decrypted.length !== 32) throw new Error('xmr: elgamal decrypt result not 32 bytes');

  let integrityKey = Buffer.from(decrypted.subarray(0, 16));
  let contentKey = Buffer.from(decrypted.subarray(16));

  const scalable = findLeaf(license, XMR_TYPE_AUX_KEY) !== null;
  if (scalable) {
    integrityKey = Buffer.alloc(16);
    contentKey = Buffer.alloc(16);
    for (let i = 0; i < 16; i++) {
      integrityKey[i] = decrypted[2 * i];
      contentKey[i] = decrypted[2 * i + 1];
    }
    if (viaSymmetric) {
      const derived = deriveViaSymmetricKey(license, ck, contentKey);
      contentKey = derived.contentKey;
      integrityKey = derived.integrityKey;
    }
  }

  verifyXMRSignature(license, integrityKey);

  return {
    key: contentKey.toString('hex'),
    keyBytes: contentKey,
    kid: ck.keyId.toString('hex'),
    keyId: ck.keyId,
  };
}

function deriveViaSymmetricKey(license, ck, contentKey) {
  const encKey = ck.encryptedKey;
  if (encKey.length < 144 + 32) throw new Error('xmr: via-symmetric encrypted key too short');
  const embeddedRootLicense = encKey.subarray(0, 144);
  const embeddedLeafLicense = Buffer.from(encKey.subarray(144));

  const rgbKey = Buffer.alloc(16);
  for (let i = 0; i < 16; i++) rgbKey[i] = contentKey[i] ^ MAGIC_CONSTANT_ZERO[i];
  const contentKeyPrime = aesEcbEncryptBlock(contentKey, rgbKey);

  const auxLeaf = findLeaf(license, XMR_TYPE_AUX_KEY);
  if (!auxLeaf) throw new Error('xmr: scalable license without aux keys');
  const auxKeys = parseAuxKeys(auxLeaf);
  if (auxKeys.length === 0) throw new Error('xmr: no auxiliary keys');

  const uplinkXKey = aesEcbEncryptBlock(contentKeyPrime, auxKeys[0].key);
  const secondaryKey = aesEcbEncryptBlock(contentKey, embeddedRootLicense.subarray(128, 144));

  let leaf = aesEcbEncryptBlock(uplinkXKey, embeddedLeafLicense);
  leaf = aesEcbEncryptBlock(secondaryKey, leaf);
  if (leaf.length < 32) throw new Error('xmr: embedded leaf license too short');
  return { contentKey: Buffer.from(leaf.subarray(16)), integrityKey: Buffer.from(leaf.subarray(0, 16)) };
}

function verifyXMRSignature(license, integrityKey) {
  const sigLeaf = findLeaf(license, XMR_TYPE_SIGNATURE);
  if (!sigLeaf) throw new Error('xmr: no signature object in license');
  const sig = parseSignature(sigLeaf);

  const primary = aesCmac(integrityKey, license.raw.subarray(0, sigLeaf.start));
  if (primary.equals(sig.signatureData)) return;

  const tail = 12 + sig.signatureData.length;
  if (tail < license.raw.length) {
    const fallback = aesCmac(integrityKey, license.raw.subarray(0, license.raw.length - tail));
    if (fallback.equals(sig.signatureData)) return;
  }
  throw new Error('xmr: license integrity signature does not match');
}
