export const PLAYREADY_HEADER_NAMESPACE = 'http://schemas.microsoft.com/DRM/2007/03/PlayReadyHeader';

export function protocolVersionForWRM(version) {
  switch (version) {
    case '4.3.0.0': return 5;
    case '4.2.0.0': return 4;
    default: return 1;
  }
}

export function buildWRMHeaderXML(kidBase64, { version = '4.0.0.0', algId = 'AESCTR', style = 'kid' } = {}) {
  if (style === 'kids') {
    return `<WRMHEADER xmlns="${PLAYREADY_HEADER_NAMESPACE}" version="${version}">`
      + `<DATA><PROTECTINFO><KIDS><KID ALGID="${algId}" VALUE="${kidBase64}"></KID></KIDS></PROTECTINFO></DATA></WRMHEADER>`;
  }
  return `<WRMHEADER xmlns="${PLAYREADY_HEADER_NAMESPACE}" version="${version}">`
    + `<DATA><PROTECTINFO><KEYLEN>16</KEYLEN><ALGID>${algId}</ALGID></PROTECTINFO>`
    + `<KID>${kidBase64}</KID></DATA></WRMHEADER>`;
}

export function wrmVersionFromXML(xml) {
  const match = /version="([0-9.]+)"/.exec(xml);
  return match ? match[1] : '4.0.0.0';
}
