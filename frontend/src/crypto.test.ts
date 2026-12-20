import { describe, it, expect } from 'vitest';
import * as ed from '@noble/ed25519';
import { sha512 } from '@noble/hashes/sha2.js';
import {
  serializeRegistrationPayload,
  serializeAuthPayload,
  validateDisplayName,
  validatePublicKey,
  validateSignature,
  constantTimeCompareBytes,
  PublicKeySize,
  SignatureSize
} from './crypto';
import sharedVectorsData from '../../tests/shared_crypto_vectors.json';

// Configure @noble/ed25519 to use sha512 synchronously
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

describe('Client Cryptographic Foundation & Serialization', () => {
  const v = sharedVectorsData.shared_vectors;
  const fixedNonce = hexToBytes(v.fixed_nonce_hex);
  const fixedPubKey = hexToBytes(v.fixed_pub_key_hex);

  it('matches shared golden fixture for registration payload', () => {
    const payload = serializeRegistrationPayload(fixedNonce, fixedPubKey, v.display_name);
    expect(bytesToHex(payload)).toBe(v.expected_reg_hex);
  });

  it('matches shared golden fixture for Alice2 registration payload', () => {
    const payload = serializeRegistrationPayload(fixedNonce, fixedPubKey, v.display_name_alice2);
    expect(bytesToHex(payload)).toBe(v.expected_alice2_hex);
  });

  it('matches shared golden fixture for authentication payload', () => {
    const payload = serializeAuthPayload(fixedNonce, fixedPubKey);
    expect(bytesToHex(payload)).toBe(v.expected_auth_hex);
  });

  it('validates public key and signature lengths correctly', () => {
    expect(() => validatePublicKey(new Uint8Array(PublicKeySize))).not.toThrow();
    expect(() => validatePublicKey(new Uint8Array(10))).toThrow();

    expect(() => validateSignature(new Uint8Array(SignatureSize))).not.toThrow();
    expect(() => validateSignature(new Uint8Array(10))).toThrow();
  });

  it('performs constant-time byte comparisons correctly', () => {
    const a = new Uint8Array([1, 2, 3, 4]);
    const b = new Uint8Array([1, 2, 3, 4]);
    const c = new Uint8Array([1, 2, 3, 5]);
    const d = new Uint8Array([1, 2, 3]);

    expect(constantTimeCompareBytes(a, b)).toBe(true);
    expect(constantTimeCompareBytes(a, c)).toBe(false);
    expect(constantTimeCompareBytes(a, d)).toBe(false);
  });

  it('enforces display name NFC normalization and policy rules (adversarial cases)', () => {
    expect(validateDisplayName('Alice')).toBe(true);
    expect(validateDisplayName('Café')).toBe(true);

    // Non-NFC string vs NFC normalized
    const nonNfc = 'e\u0301'; // e + combining acute accent
    const nfc = 'é';
    expect(() => validateDisplayName(nonNfc)).toThrow();
    expect(validateDisplayName(nfc)).toBe(true);

    // Whitespace leading/trailing
    expect(() => validateDisplayName(' Alice')).toThrow();
    expect(() => validateDisplayName('Alice ')).toThrow();

    // Forbidden characters / zero width / directional
    expect(() => validateDisplayName('Alice\u200b')).toThrow();
    expect(() => validateDisplayName('Alice\u200e')).toThrow();

    // Lone surrogates (unpaired UTF-16 surrogates)
    expect(() => validateDisplayName('Alice\ud800')).toThrow();
    expect(() => validateDisplayName('\udc00Bob')).toThrow();

    // Supplementary plane characters (valid emoji)
    expect(validateDisplayName('Alice🚀')).toBe(true);
  });

  it('generates and verifies Ed25519 signatures successfully (interoperability)', async () => {
    const privKey = ed.utils.randomPrivateKey();
    const pubKey = await ed.getPublicKeyAsync(privKey);

    expect(pubKey.length).toBe(PublicKeySize);

    const payload = serializeRegistrationPayload(fixedNonce, pubKey, 'TestUser');
    const sig = await ed.signAsync(payload, privKey);

    expect(sig.length).toBe(SignatureSize);

    const isValid = await ed.verifyAsync(sig, payload, pubKey);
    expect(isValid).toBe(true);

    // Modify payload and verify failure
    const modifiedPayload = new Uint8Array(payload);
    modifiedPayload[0] ^= 0xFF;
    const isValidModified = await ed.verifyAsync(sig, modifiedPayload, pubKey);
    expect(isValidModified).toBe(false);
  });
});
