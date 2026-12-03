export const P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;
export const A = P - 3n;
export const N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
export const GX = 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296n;
export const GY = 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5n;

export const INFINITY = { x: null, y: null };

export function isInfinity(point) {
  return !point || point.x === null || point.y === null;
}

function mod(value, m) {
  const r = value % m;
  return r < 0n ? r + m : r;
}

export function modP(value) {
  return mod(value, P);
}

function modInverse(value, m) {
  let [oldR, r] = [mod(value, m), m];
  let [oldS, s] = [1n, 0n];
  while (r !== 0n) {
    const q = oldR / r;
    [oldR, r] = [r, oldR - q * r];
    [oldS, s] = [s, oldS - q * s];
  }
  if (oldR !== 1n) throw new Error('value has no inverse');
  return mod(oldS, m);
}

export function pointDouble(point) {
  if (isInfinity(point)) return INFINITY;
  if (point.y === 0n) return INFINITY;
  const num = modP(3n * point.x * point.x + A);
  const den = modP(2n * point.y);
  const lam = modP(num * modInverse(den, P));
  const x3 = modP(lam * lam - 2n * point.x);
  const y3 = modP(lam * (point.x - x3) - point.y);
  return { x: x3, y: y3 };
}

export function pointAdd(p, q) {
  if (isInfinity(p)) return q;
  if (isInfinity(q)) return p;
  if (p.x === q.x) {
    if (modP(p.y + q.y) === 0n) return INFINITY;
    return pointDouble(p);
  }
  const num = modP(q.y - p.y);
  const den = modP(q.x - p.x);
  const lam = modP(num * modInverse(den, P));
  const x3 = modP(lam * lam - p.x - q.x);
  const y3 = modP(lam * (p.x - x3) - p.y);
  return { x: x3, y: y3 };
}

export function pointNeg(point) {
  if (isInfinity(point)) return INFINITY;
  return { x: point.x, y: modP(-point.y) };
}

export function scalarMult(k, point) {
  let scalar = mod(k, N);
  if (scalar === 0n || isInfinity(point)) return INFINITY;
  let result = INFINITY;
  let addend = { x: point.x, y: point.y };
  while (scalar > 0n) {
    if (scalar & 1n) result = pointAdd(result, addend);
    addend = pointDouble(addend);
    scalar >>= 1n;
  }
  return result;
}

export function generator() {
  return { x: GX, y: GY };
}

export function bytesToBigInt(buf) {
  let value = 0n;
  for (const b of buf) value = (value << 8n) | BigInt(b);
  return value;
}

export function bigIntToBytes(value, length) {
  const out = Buffer.alloc(length);
  let v = value;
  for (let i = length - 1; i >= 0; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

export function pointToBytes(point) {
  const out = Buffer.alloc(64);
  if (!isInfinity(point)) {
    bigIntToBytes(point.x, 32).copy(out, 0);
    bigIntToBytes(point.y, 32).copy(out, 32);
  }
  return out;
}
