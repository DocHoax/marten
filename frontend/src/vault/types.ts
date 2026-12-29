export interface VaultRecord {
  id: string; // usually 'default' or identity public key hex
  version: number; // 1
  algorithm: string; // 'aes-256-gcm'
  kdf: string; // 'pbkdf2-hmac-sha256'
  iterations: number; // 210000
  salt: Uint8Array; // 16 bytes
  iv: Uint8Array; // 12 bytes
  ciphertext: Uint8Array; // encrypted private key (32 bytes) + tag
  publicKey: Uint8Array; // 32 bytes
  createdAt: number; // timestamp
  updatedAt: number; // timestamp
}

export interface VaultExport {
  version: number;
  algorithm: string;
  kdf: string;
  iterations: number;
  salt: string; // base64
  iv: string; // base64
  ciphertext: string; // base64
  public_key: string; // base64url or hex
}

export type VaultState = 'locked' | 'unlocked' | 'uninitialized';

export class VaultError extends Error {
  code: string;
  constructor(message: string, code: string) {
    super(message);
    this.name = 'VaultError';
    this.code = code;
  }
}
