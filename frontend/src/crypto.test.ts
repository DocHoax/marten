import { describe, it, expect } from 'vitest';
import * as ed from '@noble/ed25519';
import { sha512 } from '@noble/hashes/sha2.js';
import {
  serializeRegistrationPayload,
  serializeAuthPayload,
  validateDisplayName,
  validatePublicKey,
  validateSignature,
  validatePrivateKey,
  compareBytes,
  generateKeyPair,
  getPublicKey,
  sign,
  verify,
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

  it('validates public key, private key, and signature lengths correctly', () => {
    expect(() => validatePublicKey(new Uint8Array(PublicKeySize))).not.toThrow();
    expect(() => validatePublicKey(new Uint8Array(10))).toThrow();

    expect(() => validatePrivateKey(new Uint8Array(PublicKeySize))).not.toThrow();
    expect(() => validatePrivateKey(new Uint8Array(15))).toThrow();

    expect(() => validateSignature(new Uint8Array(SignatureSize))).not.toThrow();
    expect(() => validateSignature(new Uint8Array(10))).toThrow();
  });

  it('performs byte comparisons correctly', () => {
    const a = new Uint8Array([1, 2, 3, 4]);
    const b = new Uint8Array([1, 2, 3, 4]);
    const c = new Uint8Array([1, 2, 3, 5]);
    const d = new Uint8Array([1, 2, 3]);

    expect(compareBytes(a, b)).toBe(true);
    expect(compareBytes(a, c)).toBe(false);
    expect(compareBytes(a, d)).toBe(false);
  });

  it('generates cryptographic keypairs securely and derives public keys', async () => {
    const kp = await generateKeyPair();
    expect(kp.privateKey.length).toBe(PublicKeySize);
    expect(kp.publicKey.length).toBe(PublicKeySize);

    const derivedPub = await getPublicKey(kp.privateKey);
    expect(compareBytes(derivedPub, kp.publicKey)).toBe(true);
  });

  it('signs and verifies payloads using high-level crypto API', async () => {
    const kp = await generateKeyPair();
    const payload = serializeRegistrationPayload(fixedNonce, kp.publicKey, 'Alice');
    const signature = await sign(payload, kp.privateKey);
    expect(signature.length).toBe(SignatureSize);

    const isValid = await verify(signature, payload, kp.publicKey);
    expect(isValid).toBe(true);

    // Tampered payload
    const tamperedPayload = new Uint8Array(payload);
    tamperedPayload[0] ^= 0xFF;
    const isValidTampered = await verify(signature, tamperedPayload, kp.publicKey);
    expect(isValidTampered).toBe(false);
  });

  it('enforces display name NFC normalization and policy rules against shared adversarial vectors', () => {
    const vectors = v.adversarial_unicode_vectors;
    for (const vector of vectors) {
      if (vector.valid) {
        expect(() => validateDisplayName(vector.input)).not.toThrow();
        expect(validateDisplayName(vector.input)).toBe(true);
      } else {
        expect(() => validateDisplayName(vector.input)).toThrow();
      }
    }
  });

  it('rejects unpaired UTF-16 surrogate code points in TypeScript runtime', () => {
    expect(() => validateDisplayName('Alice\ud800')).toThrow();
    expect(() => validateDisplayName('\udc00Bob')).toThrow();
  });
});
