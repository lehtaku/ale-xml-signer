#!/usr/bin/env node
import { readFileSync, writeFileSync } from 'node:fs';
import { parse as parsePath, format as formatPath } from 'node:path';
import { parseArgs } from 'node:util';
import { loadPem, loadPfx, signXml } from '../src/sign.js';

const USAGE = `Usage:
  ale-xml-signer <input.xml> --pfx <file.pfx> [--password <pw>] [--out <file>]
  ale-xml-signer <input.xml> --key <key.pem> --cert <cert.pem> [--out <file>]

PFX password falls back to the PFX_PASSWORD env var.
Output defaults to <input>_signed.xml next to the input.`;

const { values, positionals } = parseArgs({
  allowPositionals: true,
  options: {
    pfx: { type: 'string' },
    password: { type: 'string' },
    key: { type: 'string' },
    cert: { type: 'string' },
    out: { type: 'string' },
    help: { type: 'boolean', short: 'h' },
  },
});

const [input] = positionals;
const usesPfx = Boolean(values.pfx);
const usesPem = Boolean(values.key && values.cert);
if (values.help || !input || usesPfx === usesPem) {
  console.log(USAGE);
  process.exit(values.help ? 0 : 1);
}

const credentials = usesPfx
  ? loadPfx(readFileSync(values.pfx), values.password ?? process.env.PFX_PASSWORD ?? '')
  : loadPem(readFileSync(values.key), [readFileSync(values.cert)]);

const { dir, name, ext } = parsePath(input);
const out = values.out ?? formatPath({ dir, name: `${name}_signed`, ext });

writeFileSync(out, signXml(readFileSync(input, 'utf8'), credentials));
console.log(`Signed: ${out}`);
