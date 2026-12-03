import { generator, scalarMult, bytesToBigInt, bigIntToBytes, N } from './ecc.mjs';
import {
  randomBytes, sha256, aesCbcEncryptPkcs7, elGamalEncrypt, ecdsaSignRaw,
} from './crypto.mjs';
import { buildWRMHeaderXML, protocolVersionForWRM, wrmVersionFromXML } from './wrmheader.mjs';

const WMRM_SERVER_PUBLIC_KEY = {
  x: 0xc8b6af16ee941aadaa5389b4af2c10e356be42af175ef3face93254e7b0b3d9bn,
  y: 0x982b27b5cb2341326e56aa857dbfd5c634ce2cf9ea74fca8f2af5957efeea562n,
};

const CLIENT_VERSION = '10.0.16384.10011';
const SOAP_DECLARATION = '<?xml version="1.0" encoding="utf-8"?>';

function escapeXMLText(s) {
  return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

function unescapeXMLText(s) {
  return s
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&#39;/g, "'")
    .replace(/&#34;/g, '"')
    .replace(/&amp;/g, '&');
}

function newSessionKey() {
  const scalar = (bytesToBigInt(randomBytes(32)) % (N - 1n)) + 1n;
  const point = scalarMult(scalar, generator());
  const xBytes = bigIntToBytes(point.x, 32);
  return {
    point,
    aesIV: Buffer.from(xBytes.subarray(0, 16)),
    aesKey: Buffer.from(xBytes.subarray(16, 32)),
  };
}

function buildClientDataXML(certChainB64) {
  return `<Data><CertificateChains><CertificateChain> ${certChainB64} </CertificateChain></CertificateChains>`
    + `<Features><Feature Name="AESCBC"></Feature><REE><AESCBCS></AESCBCS></REE></Features></Data>`;
}

function buildLAXML(wrmHeaderXML, wrmServerDataB64, clientDataB64, protocolVersion, unixTime, licenseNonceB64) {
  return `<LA xmlns="http://schemas.microsoft.com/DRM/2007/03/protocols" Id="SignedData" xml:space="preserve">`
    + `<Version>${protocolVersion}</Version>`
    + `<ContentHeader>${escapeXMLText(wrmHeaderXML)}</ContentHeader>`
    + `<CLIENTINFO><CLIENTVERSION>${CLIENT_VERSION}</CLIENTVERSION></CLIENTINFO>`
    + `<LicenseNonce>${licenseNonceB64}</LicenseNonce>`
    + `<ClientTime>${unixTime}</ClientTime>`
    + `<EncryptedData xmlns="http://www.w3.org/2001/04/xmlenc#" Type="http://www.w3.org/2001/04/xmlenc#Element">`
    + `<EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#aes128-cbc"></EncryptionMethod>`
    + `<KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#">`
    + `<EncryptedKey xmlns="http://www.w3.org/2001/04/xmlenc#">`
    + `<EncryptionMethod Algorithm="http://schemas.microsoft.com/DRM/2007/03/protocols#ecc256"></EncryptionMethod>`
    + `<KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><KeyName>WMRMServer</KeyName></KeyInfo>`
    + `<CipherData><CipherValue>${wrmServerDataB64}</CipherValue></CipherData>`
    + `</EncryptedKey></KeyInfo>`
    + `<CipherData><CipherValue>${clientDataB64}</CipherValue></CipherData>`
    + `</EncryptedData></LA>`;
}

function buildSignedInfoXML(digestB64) {
  return `<SignedInfo xmlns="http://www.w3.org/2000/09/xmldsig#">`
    + `<CanonicalizationMethod Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315"></CanonicalizationMethod>`
    + `<SignatureMethod Algorithm="http://schemas.microsoft.com/DRM/2007/03/protocols#ecdsa-sha256"></SignatureMethod>`
    + `<Reference URI="#SignedData">`
    + `<DigestMethod Algorithm="http://schemas.microsoft.com/DRM/2007/03/protocols#sha256"></DigestMethod>`
    + `<DigestValue>${digestB64}</DigestValue>`
    + `</Reference></SignedInfo>`;
}

export function buildChallenge(device, { kidBase64 = '', wrmHeaderXML = '', version = '4.0.0.0', algId = 'AESCTR', style = 'kid' } = {}) {
  const headerXML = wrmHeaderXML || buildWRMHeaderXML(kidBase64, { version, algId, style });
  const protocolVersion = wrmHeaderXML
    ? protocolVersionForWRM(wrmVersionFromXML(wrmHeaderXML))
    : protocolVersionForWRM(version);

  const session = newSessionKey();

  const clientDataXML = buildClientDataXML(device.groupCertificate.toString('base64'));
  const encClientData = aesCbcEncryptPkcs7(session.aesKey, session.aesIV, Buffer.from(clientDataXML));
  const clientDataB64 = Buffer.concat([session.aesIV, encClientData]).toString('base64');

  const wrmServerData = elGamalEncrypt(WMRM_SERVER_PUBLIC_KEY, session.point);
  const wrmServerDataB64 = wrmServerData.toString('base64');

  const nonce = randomBytes(16);
  const laXML = buildLAXML(headerXML, wrmServerDataB64, clientDataB64, protocolVersion, Math.floor(Date.now() / 1000), nonce.toString('base64'));

  const laDigest = sha256(Buffer.from(unescapeXMLText(laXML)));
  const digestB64 = laDigest.toString('base64');

  const signedInfoXML = buildSignedInfoXML(digestB64);
  const signature = ecdsaSignRaw(device.signingKey.privateKeyObject, Buffer.from(signedInfoXML));

  const signatureXML = `<Signature xmlns="http://www.w3.org/2000/09/xmldsig#">`
    + signedInfoXML
    + `<SignatureValue>${signature.toString('base64')}</SignatureValue>`
    + `<KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#">`
    + `<KeyValue><ECCKeyValue><PublicKey>${device.signingKey.publicBytes().toString('base64')}</PublicKey></ECCKeyValue></KeyValue></KeyInfo></Signature>`;

  const challengeXML = laXML + signatureXML;

  const envelope = `<soap:Envelope xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">`
    + `<soap:Body>`
    + `<AcquireLicense xmlns="http://schemas.microsoft.com/DRM/2007/03/protocols">`
    + `<challenge>`
    + `<Challenge xmlns="http://schemas.microsoft.com/DRM/2007/03/protocols/messages">`
    + challengeXML
    + `</Challenge>`
    + `</challenge>`
    + `</AcquireLicense>`
    + `</soap:Body></soap:Envelope>`;

  return SOAP_DECLARATION + unescapeXMLText(envelope);
}
