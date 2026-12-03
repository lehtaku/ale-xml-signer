import { createPrivateKey, createPublicKey, X509Certificate } from 'node:crypto';
import { DOMParser, XMLSerializer } from '@xmldom/xmldom';
import forge from 'node-forge';
import { SignedXml } from 'xml-crypto';

const SOAP_NS = 'http://schemas.xmlsoap.org/soap/envelope/';
const SOAP12_NS = 'http://www.w3.org/2003/05/soap-envelope';
const ELEMENT_NODE = 1;
const TEXT_NODE = 3;
const COMMENT_NODE = 8;

/**
 * Loads the signing key and certificate from a PFX/P12 file.
 * @param {Buffer} pfx
 * @param {string} password
 * @returns {{ privateKey: string, certificate: string }} PEM strings
 */
export function loadPfx(pfx, password) {
  const p12 = forge.pkcs12.pkcs12FromAsn1(forge.asn1.fromDer(pfx.toString('binary')), password);
  const keyBags = [
    ...(p12.getBags({ bagType: forge.pki.oids.pkcs8ShroudedKeyBag })[forge.pki.oids.pkcs8ShroudedKeyBag] ?? []),
    ...(p12.getBags({ bagType: forge.pki.oids.keyBag })[forge.pki.oids.keyBag] ?? []),
  ];
  const certBags = p12.getBags({ bagType: forge.pki.oids.certBag })[forge.pki.oids.certBag] ?? [];
  if (!keyBags.length) throw new Error('No private key found in PFX');
  if (!certBags.length) throw new Error('No certificate found in PFX');

  const privateKey = forge.pki.privateKeyToPem(keyBags[0].key);
  return loadPem(privateKey, certBags.map((bag) => forge.pki.certificateToPem(bag.cert)));
}

/**
 * Normalizes a PEM private key and picks the certificate matching it.
 * @param {string|Buffer} key PEM private key
 * @param {Array<string|Buffer>} certs PEM or DER certificates
 * @returns {{ privateKey: string, certificate: string }} PEM strings
 */
export function loadPem(key, certs) {
  const keyObject = createPrivateKey(key);
  const publicDer = createPublicKey(keyObject).export({ type: 'spki', format: 'der' });
  const match = certs
    .map((cert) => new X509Certificate(cert))
    .find((cert) => cert.publicKey.export({ type: 'spki', format: 'der' }).equals(publicDer));
  if (!match) throw new Error('No certificate matches the private key');

  return {
    privateKey: keyObject.export({ type: 'pkcs8', format: 'pem' }),
    certificate: match.toString(),
  };
}

// Vero recommends signing a document without line breaks
function stripWhitespaceAndComments(node) {
  for (const child of Array.from(node.childNodes)) {
    if (child.nodeType === COMMENT_NODE || (child.nodeType === TEXT_NODE && !child.data.trim())) {
      node.removeChild(child);
    } else if (child.nodeType === ELEMENT_NODE) {
      stripWhitespaceAndComments(child);
    }
  }
}

function findSoapBodyPayload(doc) {
  const root = doc.documentElement;
  if (root.localName !== 'Envelope' || ![SOAP_NS, SOAP12_NS].includes(root.namespaceURI)) return null;

  const body = Array.from(root.childNodes).find(
    (n) => n.nodeType === ELEMENT_NODE && n.localName === 'Body' && n.namespaceURI === root.namespaceURI,
  );
  const payload = body && Array.from(body.childNodes).find((n) => n.nodeType === ELEMENT_NODE);
  if (!payload) throw new Error('SOAP Body has no payload element');
  return payload;
}

function signElementXml(xml, { privateKey, certificate }) {
  const sig = new SignedXml({
    privateKey,
    publicCert: certificate,
    canonicalizationAlgorithm: 'http://www.w3.org/2001/10/xml-exc-c14n#',
    signatureAlgorithm: 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256',
  });
  sig.addReference({
    xpath: '/*',
    isEmptyUri: true,
    transforms: ['http://www.w3.org/2000/09/xmldsig#enveloped-signature'],
    digestAlgorithm: 'http://www.w3.org/2001/04/xmlenc#sha256',
  });
  sig.computeSignature(xml, { location: { reference: '/*', action: 'append' } });
  return sig.getSignedXml();
}

/**
 * Adds an enveloped XMLDSig signature (Vero certificate service format).
 * A SOAP envelope gets its Body payload signed as a standalone document; any other input is signed at the root.
 * @param {string} xml
 * @param {{ privateKey: string, certificate: string }} credentials PEM strings
 * @returns {string} signed XML
 */
export function signXml(xml, credentials) {
  const doc = new DOMParser().parseFromString(xml, 'text/xml');
  stripWhitespaceAndComments(doc);

  const serializer = new XMLSerializer();
  const payload = findSoapBodyPayload(doc);
  if (!payload) return signElementXml(serializer.serializeToString(doc.documentElement), credentials);

  const signedPayload = signElementXml(serializer.serializeToString(payload), credentials);
  const signedNode = new DOMParser().parseFromString(signedPayload, 'text/xml').documentElement;
  payload.parentNode.replaceChild(doc.importNode(signedNode, true), payload);
  return serializer.serializeToString(doc);
}
