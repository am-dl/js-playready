import { aesEcbEncryptBlock } from './crypto.mjs';

function xor(a, b) {
  const out = Buffer.alloc(a.length);
  for (let i = 0; i < a.length; i++) out[i] = a[i] ^ b[i];
  return out;
}

function dbl(block) {
  const out = Buffer.alloc(16);
  let carry = 0;
  for (let i = 15; i >= 0; i--) {
    const v = (block[i] << 1) | carry;
    out[i] = v & 0xff;
    carry = (v >> 8) & 1;
  }
  if (block[0] & 0x80) out[15] ^= 0x87;
  return out;
}

export function aesCmac(key, message) {
  const zero = Buffer.alloc(16);
  const L = aesEcbEncryptBlock(key, zero);
  const K1 = dbl(L);
  const K2 = dbl(K1);

  const lastComplete = message.length > 0 && message.length % 16 === 0;
  const n = Math.max(Math.ceil(message.length / 16), 1);

  let lastBlock;
  if (lastComplete) {
    lastBlock = xor(message.subarray((n - 1) * 16, n * 16), K1);
  } else {
    const rest = message.subarray((n - 1) * 16);
    const padded = Buffer.alloc(16);
    rest.copy(padded);
    padded[rest.length] = 0x80;
    lastBlock = xor(padded, K2);
  }

  let x = zero;
  for (let i = 0; i < n - 1; i++) {
    x = aesEcbEncryptBlock(key, xor(x, message.subarray(i * 16, (i + 1) * 16)));
  }
  return aesEcbEncryptBlock(key, xor(x, lastBlock));
}
