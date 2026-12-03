import crypto from 'node:crypto';
import {
  N, generator, scalarMult, pointAdd, pointNeg, pointToBytes,
  bytesToBigInt, bigIntToBytes, isInfinity,
} from './ecc.mjs';

export const randomBytes = (n) => crypto.randomBytes(n);

export function sha256(data) {
  return crypto.createHash('sha256').update(data).digest();
}

export function aesCbcEncryptPkcs7(key, iv, plaintext) {
  const cipher = crypto.createCipheriv(`aes-${key.length * 8}-cbc`, key, iv);
  cipher.setAutoPadding(true);
  return Buffer.concat([cipher.update(plaintext), cipher.final()]);
}

export function aesEcbEncryptBlock(key, block) {
  const cipher = crypto.createCipheriv(`aes-${key.length * 8}-ecb`, key, null);
  cipher.setAutoPadding(false);
  return Buffer.concat([cipher.update(block), cipher.final()]);
}

export function aesEcbDecryptBlock(key, block) {
  const decipher = crypto.createDecipheriv(`aes-${key.length * 8}-ecb`, key, null);
  decipher.setAutoPadding(false);
  return Buffer.concat([decipher.update(block), decipher.final()]);
}

function randomScalar() {
  while (true) {
    const value = bytesToBigInt(randomBytes(32));
    if (value > 0n && value < N) return value;
  }
}

export function elGamalEncrypt(publicPoint, messagePoint) {
  const k = randomScalar();
  const c1 = scalarMult(k, generator());
  const shared = scalarMult(k, publicPoint);
  const c2 = pointAdd(messagePoint, shared);
  return Buffer.concat([pointToBytes(c1), pointToBytes(c2)]);
}

export function elGamalDecrypt(privateScalar, ciphertext) {
  if (ciphertext.length !== 128) throw new Error('elgamal: ciphertext must be 128 bytes');
  const c1 = { x: bytesToBigInt(ciphertext.subarray(0, 32)), y: bytesToBigInt(ciphertext.subarray(32, 64)) };
  const c2 = { x: bytesToBigInt(ciphertext.subarray(64, 96)), y: bytesToBigInt(ciphertext.subarray(96, 128)) };
  const shared = scalarMult(privateScalar, c1);
  const message = pointAdd(c2, pointNeg(shared));
  if (isInfinity(message)) throw new Error('elgamal: decrypted to point at infinity');
  return bigIntToBytes(message.x, 32);
}

function base64url(buf) {
  return buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function privateKeyFromScalar(scalar, publicX, publicY) {
  const jwk = {
    kty: 'EC',
    crv: 'P-256',
    d: base64url(bigIntToBytes(scalar, 32)),
    x: base64url(bigIntToBytes(publicX, 32)),
    y: base64url(bigIntToBytes(publicY, 32)),
  };
  return crypto.createPrivateKey({ key: jwk, format: 'jwk' });
}

export function ecdsaSignRaw(privateKeyObject, data) {
  return crypto.sign('sha256', data, { key: privateKeyObject, dsaEncoding: 'ieee-p1363' });
}

export function ecdsaVerifyRaw(publicKeyObject, data, signature) {
  return crypto.verify('sha256', data, { key: publicKeyObject, dsaEncoding: 'ieee-p1363' }, signature);
}
