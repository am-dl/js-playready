import { generator, scalarMult, bytesToBigInt, bigIntToBytes, N } from './ecc.mjs';
import { privateKeyFromScalar } from './crypto.mjs';

export class ECCKey {
  constructor(scalar, publicX, publicY) {
    this.scalar = scalar;
    this.publicX = publicX;
    this.publicY = publicY;
    this.privateKeyObject = privateKeyFromScalar(scalar, publicX, publicY);
  }

  static fromScalarBytes(blob) {
    if (blob.length < 32) throw new Error('ecc key: blob too short');
    const scalar = bytesToBigInt(blob.subarray(0, 32));
    if (scalar <= 0n || scalar >= N) throw new Error('ecc key: private scalar out of range');
    const point = scalarMult(scalar, generator());
    return new ECCKey(scalar, point.x, point.y);
  }

  publicBytes() {
    return Buffer.concat([bigIntToBytes(this.publicX, 32), bigIntToBytes(this.publicY, 32)]);
  }
}

export class Device {
  constructor({ groupCertificate, encryptionKey, signingKey, securityLevel }) {
    this.groupCertificate = groupCertificate;
    this.encryptionKey = encryptionKey;
    this.signingKey = signingKey;
    this.securityLevel = securityLevel;
  }

  static fromPRD(data) {
    const buf = Buffer.isBuffer(data) ? data : Buffer.from(data, 'base64');
    if (buf.length < 8 || buf.toString('ascii', 0, 3) !== 'PRD') throw new Error('prd: invalid magic');
    const version = buf[3];
    let pos = 4;
    let encKeyBlob;
    let signKeyBlob;
    let cert;

    if (version === 3) {
      pos += 96;
      encKeyBlob = buf.subarray(pos, pos + 96); pos += 96;
      signKeyBlob = buf.subarray(pos, pos + 96); pos += 96;
      const certLen = buf.readUInt32BE(pos); pos += 4;
      cert = buf.subarray(pos, pos + certLen);
    } else if (version === 2) {
      const certLen = buf.readUInt32BE(pos); pos += 4;
      cert = buf.subarray(pos, pos + certLen); pos += certLen;
      encKeyBlob = buf.subarray(pos, pos + 96); pos += 96;
      signKeyBlob = buf.subarray(pos, pos + 96);
    } else {
      throw new Error(`prd: unsupported version ${version}`);
    }

    if (cert.length < 8 || cert.toString('ascii', 0, 4) !== 'CHAI') throw new Error('prd: group certificate is not a CHAI blob');

    const device = new Device({
      groupCertificate: Buffer.from(cert),
      encryptionKey: ECCKey.fromScalarBytes(encKeyBlob),
      signingKey: ECCKey.fromScalarBytes(signKeyBlob),
      securityLevel: 0,
    });
    device.securityLevel = detectSecurityLevel(device.groupCertificate);
    return device;
  }
}

function detectSecurityLevel(cert) {
  if (cert.length < 20) return 0;
  let pos = 20;
  while (pos + 8 <= cert.length) {
    if (cert.toString('ascii', pos, pos + 4) !== 'CERT') break;
    if (pos + 16 > cert.length) return 0;
    const totalLen = cert.readUInt32BE(pos + 8);
    if (totalLen <= 0 || pos + totalLen > cert.length) return 0;
    let inner = pos + 16;
    const end = pos + totalLen;
    while (inner + 8 <= end) {
      const tag = cert.readUInt16BE(inner + 2);
      const length = cert.readUInt32BE(inner + 4);
      if (tag === 0x0001) {
        const body = inner + 8;
        if (body + 20 <= end) return cert.readInt32BE(body + 16);
      }
      inner += 8 + length;
    }
    pos += totalLen;
  }
  return 0;
}
