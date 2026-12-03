# js-playready

A PlayReady license challenge module for the web.

## Use

```js
import { readFile } from 'node:fs/promises';
import { Cdm, Device } from 'js-playready';

const device = Device.fromPRD(await readFile('device.prd'));
const cdm = Cdm.fromDevice(device);
const session = cdm.open();

const challenge = cdm.getLicenseChallenge(session, { wrmHeaderXML });
// send challenge to the license server, then pass the response back
cdm.parseLicense(session, licenseResponse);
console.log(cdm.getContentKey(session));
cdm.close(session);
```

A device file is not included.
