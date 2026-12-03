# ale-xml-signer

Signs XML requests for the Finnish Tax Administration (Vero) certificate service with an enveloped XMLDSig signature, per [step 4 of Vero's renewal example](https://www.vero.fi/en/About-us/it_developer/certificate-service/renewal-of-certificate/example-of-renewing-a-certificate/).

- Canonicalization: `xml-exc-c14n`
- Signature: RSA-SHA256, digest SHA-256
- Reference `URI=""` with the `enveloped-signature` transform
- `KeyInfo/X509Data/X509Certificate` holds the signing certificate
- `Signature` is appended as the last child of the signed element

When the input is a SOAP envelope, only the Body payload (e.g. `RenewCertificateRequest`) is signed as a standalone document and then placed back in the envelope. Comments and whitespace-only text are removed before signing, as Vero recommends.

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
# PFX containing the current certificate and its private key
PFX_PASSWORD=... ale-xml-signer renew.xml --pfx current.pfx

# or PEM private key + certificate
ale-xml-signer renew.xml --key private.key --cert current.cer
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

Output goes to `renew_signed.xml` (override with `--out`). Do not reformat the signed file, or Vero returns `PKI010`.

Sign with the **current** certificate's private key, not the new key used for the CSR.

Prefer `PFX_PASSWORD` over `--password` so the password does not end up in shell history.

## Test

```sh
npm test
```

Requires `openssl` on PATH to generate test credentials.
