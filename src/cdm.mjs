import { randomBytes } from './crypto.mjs';
import { buildChallenge } from './challenge.mjs';
import { parseLicenseResponse } from './license.mjs';

export class Cdm {
  constructor(device) {
    this.device = device;
    this.sessions = new Map();
  }

  static fromDevice(device) {
    return new Cdm(device);
  }

  open() {
    const sessionId = randomBytes(16).toString('hex');
    this.sessions.set(sessionId, { id: sessionId, keys: [], opened: true });
    return sessionId;
  }

  close(sessionId) {
    this.sessions.delete(sessionId);
  }

  _session(sessionId) {
    const session = this.sessions.get(sessionId);
    if (!session) throw new Error('invalid or closed session');
    return session;
  }

  getLicenseChallenge(sessionId, options = {}) {
    this._session(sessionId);
    return buildChallenge(this.device, options);
  }

  parseLicense(sessionId, licenseMessage) {
    const session = this._session(sessionId);
    const key = parseLicenseResponse(this.device, licenseMessage);
    session.keys = [key];
    return session.keys;
  }

  getKeys(sessionId) {
    return this._session(sessionId).keys;
  }

  getContentKey(sessionId) {
    return this._session(sessionId).keys[0]?.key ?? null;
  }
}
