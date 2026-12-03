export function guidSwap(kid) {
  const out = Buffer.from(kid);
  const swap = (a, b) => { const t = out[a]; out[a] = out[b]; out[b] = t; };
  swap(0, 3); swap(1, 2); swap(4, 5); swap(6, 7);
  return out;
}

export function extractKeyIdFromPSSH(pssh) {
  if (pssh.length === 16) return Buffer.from(pssh);
  if (pssh.length < 32 || pssh.toString('ascii', 4, 8) !== 'pssh') throw new Error('not a pssh box');
  const version = pssh[8];
  let data;
  if (version === 0) {
    let dataSize = pssh.readUInt32BE(28);
    if (32 + dataSize > pssh.length) dataSize = pssh.length - 32;
    data = pssh.subarray(32, 32 + dataSize);
  } else if (version === 1) {
    const kidCount = pssh.readUInt32BE(28);
    let pos = 32 + kidCount * 16;
    if (pos + 4 > pssh.length) throw new Error('pssh v1 malformed');
    let dataSize = pssh.readUInt32BE(pos);
    pos += 4;
    if (pos + dataSize > pssh.length) dataSize = pssh.length - pos;
    data = pssh.subarray(pos, pos + dataSize);
  } else {
    throw new Error('unsupported pssh version');
  }
  let pos = 0;
  while (pos + 2 <= data.length) {
    if (data[pos] === 0x12) {
      const length = data[pos + 1];
      if (pos + 2 + length <= data.length && length === 16) return Buffer.from(data.subarray(pos + 2, pos + 2 + length));
    }
    pos++;
  }
  throw new Error('no key id found in pssh data');
}

export function playReadyKidForURI(kidBase64) {
  const pssh = Buffer.from(kidBase64, 'base64');
  const kid = extractKeyIdFromPSSH(pssh);
  return guidSwap(kid).toString('base64');
}

export function decodePlayReadyObject(payload) {
  if (payload.length < 8) throw new Error('playready object too short');
  const count = payload.readUInt16LE(4);
  let pos = 6;
  for (let i = 0; i < count; i++) {
    if (pos + 4 > payload.length) break;
    const recType = payload.readUInt16LE(pos);
    const recLen = payload.readUInt16LE(pos + 2);
    pos += 4;
    if (pos + recLen > payload.length) throw new Error('playready record truncated');
    if (recType === 1) {
      const raw = payload.subarray(pos, pos + recLen);
      if (raw.length % 2 !== 0) throw new Error('utf16 payload has odd length');
      const wrm = raw.toString('utf16le');
      let kid = '';
      const attr = /<KID[^>]*VALUE="([^"]+)"/.exec(wrm);
      const textMatch = /<KID>([^<]+)<\/KID>/.exec(wrm);
      if (attr) kid = attr[1];
      else if (textMatch) kid = textMatch[1];
      return { wrmHeaderXML: wrm, kidBase64: kid };
    }
    pos += recLen;
  }
  throw new Error('no WRM header record in playready object');
}

export function decodeKeyURI(uri) {
  const comma = uri.indexOf(',');
  if (comma < 0) throw new Error('playready key URI has no payload');
  const payload = Buffer.from(uri.slice(comma + 1), 'base64');
  return decodePlayReadyObject(payload);
}
