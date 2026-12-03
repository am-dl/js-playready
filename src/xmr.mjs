export const XMR_TYPE_CONTENT_KEY = 0x000a;
export const XMR_TYPE_SIGNATURE = 0x000b;
export const XMR_TYPE_AUX_KEY = 0x0051;
export const XMR_TYPE_ECC_DEVICE_KEY = 0x002a;

export const CIPHER_ECC256 = 0x0003;
export const CIPHER_ECC256_WITH_KZ = 0x0004;
export const CIPHER_ECC256_VIA_SYMMETRIC = 0x0006;

export const MAGIC_CONSTANT_ZERO = Buffer.from([
  0x7e, 0xe9, 0xed, 0x4a, 0xf7, 0x73, 0x22, 0x4f,
  0x00, 0xb8, 0xea, 0x7e, 0xfb, 0x02, 0x7c, 0xbb,
]);

function parseLevel(raw, start, end, inclusive) {
  const objs = [];
  let pos = start;
  while (pos + 8 <= end) {
    const flags = raw.readUInt16BE(pos);
    const type = raw.readUInt16BE(pos + 2);
    const length = raw.readUInt32BE(pos + 4);
    if (flags > 3) return [objs, false];
    let dataEnd;
    if (inclusive) {
      if (length < 8) return [objs, false];
      dataEnd = pos + length;
    } else {
      dataEnd = pos + 8 + length;
    }
    if (dataEnd > end || dataEnd <= pos) return [objs, false];
    const obj = { flags, type, start: pos, dataStart: pos + 8, dataEnd, raw, children: [] };
    if (flags === 2 || flags === 3) {
      let [children, ok] = parseLevel(raw, pos + 8, dataEnd, false);
      if (!ok) [children, ok] = parseLevel(raw, pos + 8, dataEnd, true);
      if (!ok) return [objs, false];
      obj.children = children;
    }
    objs.push(obj);
    pos = dataEnd;
  }
  return [objs, pos === end];
}

function parseLevelPartial(raw, start, end) {
  const objs = [];
  let pos = start;
  while (pos + 8 <= end) {
    const flags = raw.readUInt16BE(pos);
    const type = raw.readUInt16BE(pos + 2);
    const length = raw.readUInt32BE(pos + 4);
    const dataEnd = pos + 8 + length;
    if (dataEnd > end || dataEnd <= pos) break;
    const obj = { flags, type, start: pos, dataStart: pos + 8, dataEnd, raw, children: [] };
    if (flags === 2 || flags === 3) obj.children = parseLevelPartial(raw, pos + 8, dataEnd)[0];
    objs.push(obj);
    pos = dataEnd;
  }
  return [objs, pos === end];
}

export function parseXMR(raw) {
  if (raw.length < 24 || raw.toString('ascii', 0, 4) !== 'XMR\x00') throw new Error('xmr: bad magic');
  const version = raw.readUInt32BE(4);
  const rightsId = Buffer.from(raw.subarray(8, 24));
  let [objects, ok] = parseLevel(raw, 24, raw.length, false);
  if (!ok) [objects, ok] = parseLevel(raw, 24, raw.length, true);
  if (!ok) objects = parseLevelPartial(raw, 24, raw.length)[0];
  return { raw, version, rightsId, objects };
}

export function leaves(license) {
  const out = [];
  const walk = (objs) => {
    for (const o of objs) {
      if (o.children && o.children.length > 0) walk(o.children);
      else out.push(o);
    }
  };
  walk(license.objects);
  return out;
}

export function findLeaf(license, type) {
  return leaves(license).find((leaf) => leaf.type === type) || null;
}

export function objectData(obj) {
  return obj.raw.subarray(obj.dataStart, obj.dataEnd);
}

export function parseContentKey(obj) {
  const d = objectData(obj);
  if (d.length < 22) throw new Error('content key object: too short');
  const keyLength = d.readUInt16BE(20);
  if (keyLength !== d.length - 22) throw new Error('content key object: length mismatch');
  return {
    keyId: Buffer.from(d.subarray(0, 16)),
    keyType: d.readUInt16BE(16),
    cipherType: d.readUInt16BE(18),
    keyLength,
    encryptedKey: Buffer.from(d.subarray(22)),
  };
}

export function parseECCDeviceKey(obj) {
  const d = objectData(obj);
  if (d.length < 4) throw new Error('ecc device key object: too short');
  const keyLen = d.readUInt16BE(2);
  if (keyLen !== d.length - 4) throw new Error('ecc device key object: length mismatch');
  return { curveType: d.readUInt16BE(0), key: Buffer.from(d.subarray(4)) };
}

export function parseSignature(obj) {
  const d = objectData(obj);
  if (d.length < 4) throw new Error('signature object: too short');
  const sigLen = d.readUInt16BE(2);
  if (sigLen !== d.length - 4) throw new Error('signature object: length mismatch');
  return { signatureType: d.readUInt16BE(0), signatureData: Buffer.from(d.subarray(4)) };
}

export function parseAuxKeys(obj) {
  const d = objectData(obj);
  if (d.length < 2) throw new Error('aux key object: too short');
  const count = d.readUInt16BE(0);
  let pos = 2;
  const keys = [];
  for (let i = 0; i < count; i++) {
    if (pos + 20 > d.length) throw new Error('aux key object: truncated');
    keys.push({ location: d.readUInt32BE(pos), key: Buffer.from(d.subarray(pos + 4, pos + 20)) });
    pos += 20;
  }
  return keys;
}
