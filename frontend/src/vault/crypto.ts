import { VaultError } from './types';

export const CURRENT_VAULT_VERSION = 1;
export const PBKDF2_ITERATIONS = 210000;
export const SALT_SIZE = 16;
export const IV_SIZE = 12;
export const PUBLIC_KEY_SIZE = 32;
export const PRIVATE_KEY_SIZE = 32;

/**
 * Serializes the 97-byte Additional Authenticated Data (AAD) for AES-GCM.
 * Layout:
 * - Version: uint32 big-endian (4 bytes)
 * - Algorithm: UTF-8 "aes-256-gcm" (11 bytes)
 * - KDF: UTF-8 "pbkdf2-hmac-sha256" (18 bytes)
 * - Iterations: uint32 big-endian (4 bytes)
 * - Salt: raw bytes (16 bytes)
 * - IV: raw bytes (12 bytes)
 * - Public key: raw bytes (32 bytes)
 * Total: 97 bytes.
 */
export function serializeAAD(
  salt: Uint8Array,
  iv: Uint8Array,
  publicKey: Uint8Array,
  version: number = CURRENT_VAULT_VERSION,
  iterations: number = PBKDF2_ITERATIONS
): Uint8Array {
  if (!(salt instanceof Uint8Array) || salt.length !== SALT_SIZE) {
    throw new VaultError(`Invalid salt length for AAD: got ${salt?.length}, expected ${SALT_SIZE}`, 'INVALID_SALT');
  }
  if (!(iv instanceof Uint8Array) || iv.length !== IV_SIZE) {
    throw new VaultError(`Invalid IV length for AAD: got ${iv?.length}, expected ${IV_SIZE}`, 'INVALID_IV');
  }
  if (!(publicKey instanceof Uint8Array) || publicKey.length !== PUBLIC_KEY_SIZE) {
    throw new VaultError(`Invalid public key length for AAD: got ${publicKey?.length}, expected ${PUBLIC_KEY_SIZE}`, 'INVALID_PUBLIC_KEY');
  }

  const encoder = new TextEncoder();
  const algBytes = encoder.encode('aes-256-gcm'); // 11 bytes
  const kdfBytes = encoder.encode('pbkdf2-hmac-sha256'); // 18 bytes

  if (algBytes.length !== 11 || kdfBytes.length !== 18) {
    throw new VaultError('Algorithm or KDF string byte length mismatch', 'AAD_ENCODING_ERROR');
  }

  const totalLength = 4 + 11 + 18 + 4 + SALT_SIZE + IV_SIZE + PUBLIC_KEY_SIZE; // 97 bytes
  if (totalLength !== 97) {
    throw new VaultError(`Expected AAD length to be 97 bytes, got ${totalLength}`, 'AAD_LENGTH_ERROR');
  }

  const aad = new Uint8Array(totalLength);
  const view = new DataView(aad.buffer, aad.byteOffset, aad.byteLength);
  let offset = 0;

  // 1. Version (uint32 big-endian)
  view.setUint32(offset, version, false);
  offset += 4;

  // 2. Algorithm (11 bytes)
  aad.set(algBytes, offset);
  offset += 11;

  // 3. KDF (18 bytes)
  aad.set(kdfBytes, offset);
  offset += 18;

  // 4. Iterations (uint32 big-endian)
  view.setUint32(offset, iterations, false);
  offset += 4;

  // 5. Salt (16 bytes)
  aad.set(salt, offset);
  offset += SALT_SIZE;

  // 6. IV (12 bytes)
  aad.set(iv, offset);
  offset += IV_SIZE;

  // 7. Public key (32 bytes)
  aad.set(publicKey, offset);

  return aad;
}

/**
 * Derives a 256-bit AES-GCM encryption key from a user passphrase using PBKDF2-HMAC-SHA256.
 */
export async function deriveKeyFromPassphrase(
  passphrase: string,
  salt: Uint8Array,
  iterations: number = PBKDF2_ITERATIONS
): Promise<CryptoKey> {
  if (typeof passphrase !== 'string' || passphrase.length === 0) {
    throw new VaultError('Passphrase must be a non-empty string', 'INVALID_PASSPHRASE');
  }
  if (!(salt instanceof Uint8Array) || salt.length !== SALT_SIZE) {
    throw new VaultError('Invalid salt for key derivation', 'INVALID_SALT');
  }

  const encoder = new TextEncoder();
  const passphraseBytes = encoder.encode(passphrase);

  try {
    const baseKey = await crypto.subtle.importKey(
      'raw',
      passphraseBytes,
      { name: 'PBKDF2' },
      false,
      ['deriveKey']
    );

    const saltCopy = new Uint8Array(salt);

    const derivedKey = await crypto.subtle.deriveKey(
      {
        name: 'PBKDF2',
        salt: saltCopy,
        iterations,
        hash: 'SHA-256',
      },
      baseKey,
      { name: 'AES-GCM', length: 256 },
      false, // non-extractable
      ['encrypt', 'decrypt']
    );

    return derivedKey;
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : String(err);
    throw new VaultError(`Key derivation failed: ${message}`, 'KEY_DERIVATION_FAILED');
  }
}

/**
 * Encrypts private key material using AES-256-GCM with AAD.
 */
export async function encryptPrivateKey(
  privateKey: Uint8Array,
  publicKey: Uint8Array,
  passphrase: string
): Promise<{ salt: Uint8Array; iv: Uint8Array; ciphertext: Uint8Array }> {
  if (!(privateKey instanceof Uint8Array) || privateKey.length !== PRIVATE_KEY_SIZE) {
    throw new VaultError('Invalid private key for encryption', 'INVALID_PRIVATE_KEY');
  }
  if (!(publicKey instanceof Uint8Array) || publicKey.length !== PUBLIC_KEY_SIZE) {
    throw new VaultError('Invalid public key for encryption', 'INVALID_PUBLIC_KEY');
  }
  if (typeof passphrase !== 'string' || passphrase.length === 0) {
    throw new VaultError('Passphrase cannot be empty', 'INVALID_PASSPHRASE');
  }

  const salt = new Uint8Array(SALT_SIZE);
  crypto.getRandomValues(salt);

  const iv = new Uint8Array(IV_SIZE);
  crypto.getRandomValues(iv);

  const aad = serializeAAD(salt, iv, publicKey);
  const encryptionKey = await deriveKeyFromPassphrase(passphrase, salt);

  try {
    const ivCopy = new Uint8Array(iv);
    const aadCopy = new Uint8Array(aad);

    const ciphertextBuf = await crypto.subtle.encrypt(
      {
        name: 'AES-GCM',
        iv: ivCopy,
        additionalData: aadCopy,
      },
      encryptionKey,
      privateKey as unknown as Uint8Array<ArrayBuffer>
    );

    return {
      salt,
      iv,
      ciphertext: new Uint8Array(ciphertextBuf),
    };
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : String(err);
    throw new VaultError(`Encryption failed: ${message}`, 'ENCRYPTION_FAILED');
  }
}

/**
 * Decrypts private key material using AES-256-GCM with AAD validation.
 */
export async function decryptPrivateKey(
  ciphertext: Uint8Array,
  salt: Uint8Array,
  iv: Uint8Array,
  publicKey: Uint8Array,
  passphrase: string,
  iterations: number = PBKDF2_ITERATIONS
): Promise<Uint8Array> {
  if (!(ciphertext instanceof Uint8Array) || ciphertext.length === 0) {
    throw new VaultError('Invalid ciphertext', 'INVALID_CIPHERTEXT');
  }
  if (!(salt instanceof Uint8Array) || salt.length !== SALT_SIZE) {
    throw new VaultError('Invalid salt', 'INVALID_SALT');
  }
  if (!(iv instanceof Uint8Array) || iv.length !== IV_SIZE) {
    throw new VaultError('Invalid IV', 'INVALID_IV');
  }
  if (!(publicKey instanceof Uint8Array) || publicKey.length !== PUBLIC_KEY_SIZE) {
    throw new VaultError('Invalid public key', 'INVALID_PUBLIC_KEY');
  }
  if (typeof passphrase !== 'string' || passphrase.length === 0) {
    throw new VaultError('Passphrase cannot be empty', 'INVALID_PASSPHRASE');
  }

  const aad = serializeAAD(salt, iv, publicKey, CURRENT_VAULT_VERSION, iterations);
  const decryptionKey = await deriveKeyFromPassphrase(passphrase, salt, iterations);

  try {
    const ivCopy = new Uint8Array(iv);
    const aadCopy = new Uint8Array(aad);

    const decryptedBuf = await crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: ivCopy,
        additionalData: aadCopy,
      },
      decryptionKey,
      ciphertext as unknown as Uint8Array<ArrayBuffer>
    );

    const privateKey = new Uint8Array(decryptedBuf);
    if (privateKey.length !== PRIVATE_KEY_SIZE) {
      throw new VaultError('Decrypted private key has invalid length', 'INVALID_DECRYPTED_KEY_LENGTH');
    }

    return privateKey;
  } catch {
    // Wrap low-level crypto errors to avoid leaking internal details
    throw new VaultError('Decryption failed: incorrect passphrase or corrupted vault record', 'DECRYPTION_FAILED');
  }
}
