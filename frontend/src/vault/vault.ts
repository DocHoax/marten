import type { VaultRecord, VaultState } from './types';
import { VaultError } from './types';
import { generateKeyPair, validatePrivateKey, validatePublicKey, PublicKeySize } from '../crypto';
import { encryptPrivateKey, decryptPrivateKey, SALT_SIZE, IV_SIZE } from './crypto';
import { saveVaultRecord, getVaultRecord, deleteVaultRecord } from './storage';

class KeyVaultManager {
  private state: VaultState = 'uninitialized';
  private unlockedPrivateKey: Uint8Array | null = null;
  private cachedPublicKey: Uint8Array | null = null;

  constructor() {}

  /**
   * Checks whether a vault is initialized in storage.
   */
  async isVaultInitialized(id: string = 'default'): Promise<boolean> {
    try {
      const record = await getVaultRecord(id);
      return record !== null;
    } catch {
      return false;
    }
  }

  /**
   * Returns current vault state.
   */
  getState(): VaultState {
    return this.state;
  }

  /**
   * Returns cached public key if unlocked or known, else fetches from storage.
   */
  async getPublicKey(id: string = 'default'): Promise<Uint8Array | null> {
    if (this.cachedPublicKey) {
      return this.cachedPublicKey;
    }
    try {
      const record = await getVaultRecord(id);
      if (record && record.publicKey) {
        this.cachedPublicKey = record.publicKey instanceof Uint8Array ? record.publicKey : new Uint8Array(record.publicKey);
        return this.cachedPublicKey;
      }
    } catch {
      // ignore
    }
    return null;
  }

  /**
   * Creates a new vault with a fresh keypair and encrypts the private key with the user passphrase.
   */
  async createVault(passphrase: string, id: string = 'default'): Promise<Uint8Array> {
    if (typeof passphrase !== 'string' || passphrase.length === 0) {
      throw new VaultError('Passphrase cannot be empty', 'INVALID_PASSPHRASE');
    }

    const initialized = await this.isVaultInitialized(id);
    if (initialized) {
      throw new VaultError('Vault is already initialized. Cannot overwrite existing vault.', 'VAULT_ALREADY_EXISTS');
    }

    // Generate fresh Ed25519 keypair
    const { privateKey, publicKey } = await generateKeyPair();
    validatePrivateKey(privateKey);
    validatePublicKey(publicKey);

    // Encrypt private key
    const { salt, iv, ciphertext } = await encryptPrivateKey(privateKey, publicKey, passphrase);

    const now = Date.now();
    const record: VaultRecord = {
      id,
      version: 1,
      algorithm: 'aes-256-gcm',
      kdf: 'pbkdf2-hmac-sha256',
      iterations: 210000,
      salt,
      iv,
      ciphertext,
      publicKey,
      createdAt: now,
      updatedAt: now,
    };

    await saveVaultRecord(record);

    // Automatically unlock upon creation
    this.unlockedPrivateKey = privateKey;
    this.cachedPublicKey = publicKey;
    this.state = 'unlocked';

    return publicKey;
  }

  /**
   * Unlocks an existing vault using the user passphrase.
   */
  async unlockVault(passphrase: string, id: string = 'default'): Promise<Uint8Array> {
    if (typeof passphrase !== 'string' || passphrase.length === 0) {
      throw new VaultError('Passphrase cannot be empty', 'INVALID_PASSPHRASE');
    }

    const record = await getVaultRecord(id);
    if (!record) {
      throw new VaultError('Vault not found. Please create a vault first.', 'VAULT_NOT_FOUND');
    }

    const salt = record.salt instanceof Uint8Array ? record.salt : new Uint8Array(record.salt);
    const iv = record.iv instanceof Uint8Array ? record.iv : new Uint8Array(record.iv);
    const ciphertext = record.ciphertext instanceof Uint8Array ? record.ciphertext : new Uint8Array(record.ciphertext);
    const publicKey = record.publicKey instanceof Uint8Array ? record.publicKey : new Uint8Array(record.publicKey);

    // Validate record structure
    if (!salt || salt.length !== SALT_SIZE || !iv || iv.length !== IV_SIZE || !ciphertext || !publicKey || publicKey.length !== PublicKeySize) {
      throw new VaultError('Vault record is corrupted or malformed', 'CORRUPT_VAULT_RECORD');
    }

    // Decrypt private key
    const privateKey = await decryptPrivateKey(
      ciphertext,
      salt,
      iv,
      publicKey,
      passphrase,
      record.iterations
    );

    validatePrivateKey(privateKey);

    this.unlockedPrivateKey = privateKey;
    this.cachedPublicKey = publicKey;
    this.state = 'unlocked';

    return publicKey;
  }

  /**
   * Locks the vault by clearing sensitive keys from memory.
   */
  lockVault(): void {
    if (this.unlockedPrivateKey) {
      this.unlockedPrivateKey.fill(0); // zeroize buffer
      this.unlockedPrivateKey = null;
    }
    this.state = 'locked';
  }

  /**
   * Retrieves the unlocked private key. Throws if locked.
   */
  getPrivateKey(): Uint8Array {
    if (this.state !== 'unlocked' || !this.unlockedPrivateKey) {
      throw new VaultError('Vault is locked. Unlock vault before accessing private key.', 'VAULT_LOCKED');
    }
    return this.unlockedPrivateKey;
  }

  /**
   * Changes the passphrase of the existing vault.
   */
  async changePassphrase(oldPassphrase: string, newPassphrase: string, id: string = 'default'): Promise<void> {
    if (typeof oldPassphrase !== 'string' || oldPassphrase.length === 0 || typeof newPassphrase !== 'string' || newPassphrase.length === 0) {
      throw new VaultError('Passphrases cannot be empty', 'INVALID_PASSPHRASE');
    }

    // First unlock with old passphrase to retrieve private key securely
    await this.unlockVault(oldPassphrase, id);
    const privateKey = this.unlockedPrivateKey!;
    const pubKey = this.cachedPublicKey!;

    // Encrypt with new passphrase
    const { salt, iv, ciphertext } = await encryptPrivateKey(privateKey, pubKey, newPassphrase);

    const record = await getVaultRecord(id);
    if (!record) {
      throw new VaultError('Vault record not found during passphrase change', 'VAULT_NOT_FOUND');
    }

    record.salt = salt;
    record.iv = iv;
    record.ciphertext = ciphertext;
    record.updatedAt = Date.now();

    await saveVaultRecord(record);
  }

  /**
   * Deletes the vault from storage and locks it.
   */
  async deleteVault(id: string = 'default'): Promise<void> {
    this.lockVault();
    try {
      await deleteVaultRecord(id);
    } catch {
      // ignore if record didn't exist
    }
    this.cachedPublicKey = null;
    this.state = 'uninitialized';
  }
}

export const vault = new KeyVaultManager();
