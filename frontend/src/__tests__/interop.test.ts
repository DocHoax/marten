import { describe, it, expect } from 'vitest';
import * as ed from '@noble/ed25519';
import { sha512 } from '@noble/hashes/sha2.js';
import * as fs from 'fs';
import * as path from 'path';
import {
  serializeRegistrationPayload,
  serializeAuthPayload
} from '../crypto';

ed.etc.sha512Sync = (...m: Uint8Array[]) => sha512(ed.etc.concatBytes(...m));
ed.etc.sha512Async = async (...m: Uint8Array[]) => ed.etc.sha512Sync!(...m);

function hexToBytes(hex: string): Uint8Array {
  return new Uint8Array(
    hex.match(/.{1,2}/g)!.map((byte) => parseInt(byte, 16))
  );
}

describe('TypeScript Consumer of Go Interop Artifact', () => {
  it('consumes Go-generated exchange artifact and verifies Go signatures in TypeScript', async () => {
    const artifactPaths = [
      path.resolve(__dirname, '../../../tests/go_interop_output.json'),
      path.resolve(process.cwd(), '../tests/go_interop_output.json'),
      path.resolve(process.cwd(), 'tests/go_interop_output.json'),
    ];

    let rawData: string | undefined;
    for (const p of artifactPaths) {
      if (fs.existsSync(p)) {
        rawData = fs.readFileSync(p, 'utf8');
        break;
      }
    }

    if (!rawData) {
      throw new Error(`Go interop artifact not found at any expected path (run via ./scripts/run-interop-exchange.sh): ${artifactPaths.join(', ')}`);
    }

    const ex = JSON.parse(rawData);
    const pubKey = hexToBytes(ex.pub_key_hex);
    const nonce = hexToBytes(ex.nonce_hex);
    const regSig = hexToBytes(ex.reg_sig_hex);
    const authSig = hexToBytes(ex.auth_sig_hex);
    const regPayload = serializeRegistrationPayload(nonce, pubKey, ex.display_name);
    const authPayload = serializeAuthPayload(nonce, pubKey);

    // Verify Go-generated registration signature in TS
    const validReg = await ed.verifyAsync(regSig, regPayload, pubKey);
    expect(validReg).toBe(true);

    // Verify Go-generated authentication signature in TS
    const validAuth = await ed.verifyAsync(authSig, authPayload, pubKey);
    expect(validAuth).toBe(true);

    // Negative tests in TypeScript against Go-generated artifact
    const modReg = new Uint8Array(regSig);
    modReg[0] ^= 0xFF;
    expect(await ed.verifyAsync(modReg, regPayload, pubKey)).toBe(false);

    const modAuth = new Uint8Array(authSig);
    modAuth[0] ^= 0xFF;
    expect(await ed.verifyAsync(modAuth, authPayload, pubKey)).toBe(false);

    expect(await ed.verifyAsync(regSig, authPayload, pubKey)).toBe(false);
  });
});
