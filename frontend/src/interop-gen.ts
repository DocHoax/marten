import { serializeRegistrationPayload, serializeAuthPayload } from './crypto';
import * as ed from '@noble/ed25519';
import { sha512 } from '@noble/hashes/sha2.js';
import * as fs from 'fs';
import * as path from 'path';

ed.etc.sha512Sync = (...m: Uint8Array[]) => sha512(ed.etc.concatBytes(...m));
ed.etc.sha512Async = async (...m: Uint8Array[]) => ed.etc.sha512Sync!(...m);

function hexToBytes(hex: string): Uint8Array {
  return new Uint8Array(
    hex.match(/.{1,2}/g)!.map((byte) => parseInt(byte, 16))
  );
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

async function main() {
  const outPath = process.argv[2] || path.resolve(process.cwd(), '../tests/ts_interop_output.json');

  // Use deterministic test seed (32 bytes) matching Go producer
  const seedHex = '9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60';
  const seed = hexToBytes(seedHex);
  const pubKey = await ed.getPublicKeyAsync(seed);

  const nonceHex = '0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20';
  const nonce = hexToBytes(nonceHex);
  const displayName = 'Alice';

  const regPayload = serializeRegistrationPayload(nonce, pubKey, displayName);
  const authPayload = serializeAuthPayload(nonce, pubKey);

  const regSig = await ed.signAsync(regPayload, seed);
  const authSig = await ed.signAsync(authPayload, seed);

  const output = {
    pub_key_hex: bytesToHex(pubKey),
    nonce_hex: bytesToHex(nonce),
    display_name: displayName,
    reg_payload_hex: bytesToHex(regPayload),
    auth_payload_hex: bytesToHex(authPayload),
    reg_sig_hex: bytesToHex(regSig),
    auth_sig_hex: bytesToHex(authSig),
  };

  fs.writeFileSync(outPath, JSON.stringify(output, null, 2));
  console.log(`Successfully generated TypeScript interop artifact at ${outPath}`);
}

main().catch((err) => {
  console.error('Error generating TS interop artifact:', err);
  process.exit(1);
});
