import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, test } from 'node:test';
import { SignedXml } from 'xml-crypto';
import { loadPem, loadPfx, signXml } from '../src/sign.js';

const ENVELOPE = `<?xml version="1.0" encoding="utf-8"?>
<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"
    xmlns:cer="http://certificates.vero.fi/2017/10/certificateservices">
    <soap:Header/>
    <soap:Body>
        <ser:RenewCertificateRequest xmlns:xs="http://www.w3.org/2001/XMLSchema"
            xmlns:ser="http://certificates.vero.fi/2017/10/certificateservices"
            xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
            <!-- Ääkköset kommentissa -->
            <Environment>TEST</Environment>
            <CustomerId>0123456-7</CustomerId>
            <CertificateRequest>MIIC9TCCAd0CAQ</CertificateRequest>
        </ser:RenewCertificateRequest>
    </soap:Body>
</soap:Envelope>
`;

let dir;
let credentials;

before(() => {
  dir = mkdtempSync(join(tmpdir(), 'ale-xml-signer-'));
  const run = (...args) => execFileSync('openssl', args, { cwd: dir, stdio: 'pipe' });
  run('genrsa', '-out', 'private.key', '2048');
  run('req', '-new', '-x509', '-key', 'private.key', '-out', 'cert.cer', '-days', '1', '-subj', '/C=FI/O=Test/CN=0123456-7');
  run('pkcs12', '-export', '-out', 'cert.pfx', '-inkey', 'private.key', '-in', 'cert.cer', '-passout', 'pass:secret');
  credentials = loadPem(readFileSync(join(dir, 'private.key')), [readFileSync(join(dir, 'cert.cer'))]);
});

after(() => rmSync(dir, { recursive: true, force: true }));

function verify(xml, certificate) {
  const sig = new SignedXml({ publicCert: certificate });
  const signature = xml.match(/<Signature xmlns="http:\/\/www\.w3\.org\/2000\/09\/xmldsig#">.*<\/Signature>/s)[0];
  sig.loadSignature(signature);
  return sig.checkSignature(xml);
}

test('loads the same credentials from PFX and PEM', () => {
  assert.deepEqual(loadPfx(readFileSync(join(dir, 'cert.pfx')), 'secret'), credentials);
});

test('signs the SOAP Body payload in Vero format', () => {
  const signed = signXml(ENVELOPE, credentials);
  const payload = signed.match(/<ser:RenewCertificateRequest.*<\/ser:RenewCertificateRequest>/s)[0];

  assert.ok(signed.startsWith('<?xml version="1.0" encoding="utf-8"?><soap:Envelope'));
  assert.doesNotMatch(signed, /\n|<!--/);
  assert.match(payload, /<\/CertificateRequest><Signature xmlns="http:\/\/www\.w3\.org\/2000\/09\/xmldsig#">/);
  assert.match(payload, /<\/Signature><\/ser:RenewCertificateRequest>$/);
  assert.match(payload, /<CanonicalizationMethod Algorithm="http:\/\/www\.w3\.org\/2001\/10\/xml-exc-c14n#"\/>/);
  assert.match(payload, /<SignatureMethod Algorithm="http:\/\/www\.w3\.org\/2001\/04\/xmldsig-more#rsa-sha256"\/>/);
  assert.match(payload, /<Reference URI=""><Transforms><Transform Algorithm="http:\/\/www\.w3\.org\/2000\/09\/xmldsig#enveloped-signature"\/><\/Transforms><DigestMethod Algorithm="http:\/\/www\.w3\.org\/2001\/04\/xmlenc#sha256"\/>/);
  assert.match(payload, /<KeyInfo><X509Data><X509Certificate>[A-Za-z0-9+/=]+<\/X509Certificate><\/X509Data><\/KeyInfo>/);
  assert.ok(verify(payload, credentials.certificate));
});

test('rejects a tampered payload', () => {
  const signed = signXml(ENVELOPE, credentials).replace('0123456-7', '7654321-0');
  const payload = signed.match(/<ser:RenewCertificateRequest.*<\/ser:RenewCertificateRequest>/s)[0];
  assert.equal(verify(payload, credentials.certificate), false);
});

test('signs a non-SOAP document at its root', () => {
  const signed = signXml('<root>\n  <a>1</a>\n</root>', credentials);
  assert.match(signed, /^<root><a>1<\/a><Signature /);
  assert.ok(verify(signed, credentials.certificate));
});
