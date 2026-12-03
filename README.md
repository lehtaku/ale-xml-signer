# ale-xml-signer

Signs XML documents with an enveloped XMLDSig signature using a fixed profile. Built for and tested against the [Finnish Tax Administration (Vero) certificate service](#vero-certificate-service).

## Signature profile

- Canonicalization: `xml-exc-c14n`
- Signature: RSA-SHA256, digest SHA-256 (the signing key must be RSA)
- Reference `URI=""` with the `enveloped-signature` transform
- `KeyInfo/X509Data/X509Certificate` holds the signing certificate
- `Signature` is appended as the last child of the signed element

Comments and whitespace-only text are removed before signing, so the signed document differs from the input in those respects. Do not use it for documents where whitespace is significant.

A plain XML document is signed at its root element. When the input is a SOAP 1.1 or 1.2 envelope, only the first element in the Body is signed as a standalone document and then placed back in the envelope. This is not WS-Security: services that expect the signature in the SOAP Header will reject the output.

## Requirements

- Node.js 18.3 or later

## Install

```sh
git clone https://github.com/lehtaku/ale-xml-signer.git
cd ale-xml-signer
npm install

# optional: make the ale-xml-signer command available globally
npm link
```

## Usage

```sh
# PFX containing the signing certificate and its private key
PFX_PASSWORD=... ale-xml-signer input.xml --pfx signing.pfx

# or PEM private key + certificate
ale-xml-signer input.xml --key private.key --cert signing.cer
```

Without `npm link`, run `node bin/ale-xml-signer.js` instead of `ale-xml-signer`.

| Option | Description |
| --- | --- |
| `<input.xml>` | XML file to sign (required) |
| `--pfx <file>` | PFX/P12 file with the private key and certificate |
| `--password <pw>` | PFX password; falls back to the `PFX_PASSWORD` env var |
| `--key <file>` | PEM private key (use together with `--cert`) |
| `--cert <file>` | PEM or DER certificate matching `--key` |
| `--out <file>` | Output file; defaults to `<input>_signed.xml` next to the input |
| `-h`, `--help` | Show usage |

Use either `--pfx` or `--key` + `--cert`, not both.

Output goes to `input_signed.xml` (override with `--out`). Do not reformat the signed file, because that invalidates the signature.

Prefer `PFX_PASSWORD` over `--password` so the password does not end up in shell history.

## Vero certificate service

The signature profile and SOAP handling follow [step 4 of Vero's renewal example](https://www.vero.fi/en/About-us/it_developer/certificate-service/renewal-of-certificate/example-of-renewing-a-certificate/). The Body payload (e.g. `RenewCertificateRequest`) is signed, and comments and whitespace are removed as Vero recommends.

```sh
PFX_PASSWORD=... ale-xml-signer renew.xml --pfx current.pfx
```

- Sign with the **current** certificate's private key, not the new key used for the CSR.
- A reformatted signed file is rejected by Vero with `PKI010`.

## Test

```sh
npm test
```

Requires `openssl` on PATH to generate test credentials.
