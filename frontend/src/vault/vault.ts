import type { VaultRecord, VaultState } from './types';
import { VaultError } from './types';
import { generateKeyPair, validatePrivateKey, validatePublicKey, sign } from '../crypto';
import { encryptPrivateKey, decryptPrivateKey, PBKDF2_ITERATIONS } from './crypto';
import { insertVaultRecord, saveVaultRecord, getVaultRecord, deleteVaultRecord, validateVaultRecord } from './storage';

class KeyVaultManager {
  private state: VaultState = 'uninitialized';
  private unlockedPrivateKey: Uint8Array | null = null;
  private cachedPublicKey: Uint8Array | null = null;
  private activeVaultId: string = 'default';

  constructor() {}

  /**
   * Checks whether a vault is initialized in storage.
   * Rethrows real storage errors and corruption errors rather than swallowing them.
   */
  async isVaultInitialized(id: string = 'default'): Promise<boolean> {
    try {
      const record = await getVaultRecord(id);
      return record !== null;
    } catch (err: unknown) {
      if (err instanceof VaultError && err.code === 'INDEXEDDB_UNAVAILABLE') {
        return false;
      }
      if (err instanceof VaultError) {
        throw err;
      }
      throw err;
    }
  }

  /**
   * Returns current vault state.
   */
  getState(): VaultState {
    return this.state;
  }

  /**
   * Returns active vault ID.
   */
  getActiveVaultId(): string {
    return this.activeVaultId;
  }

  /**
   * Returns cached public key if known, else fetches from storage.
   * Propagates storage errors or validation errors rather than returning null.
   */
  async getPublicKey(id: string = 'default'): Promise<Uint8Array | null> {
    if (this.activeVaultId === id && this.cachedPublicKey) {
      return new Uint8Array(this.cachedPublicKey);
    }
    const record = await getVaultRecord(id);
    if (!record) {
      return null;
    }
    validateVaultRecord(record);
    const pubKey = record.publicKey instanceof Uint8Array ? record.publicKey : new Uint8Array(record.publicKey);
    validatePublicKey(pubKey);
    if (this.activeVaultId === id) {
      this.cachedPublicKey = pubKey;
    }
    return new Uint8Array(pubKey);
  }

  /**
   * Creates a new vault atomically using IndexedDB add() to prevent concurrent creation overwrites.
   * Ensures failed creation performs best-effort zeroization and leaves no partial state.
   */
  async createVault(passphrase: string, id: string = 'default'): Promise<Uint8Array> {
    if (typeof passphrase !== 'string' || passphrase.length === 0) {
      throw new VaultError('Passphrase cannot be empty', 'INVALID_PASSPHRASE');
    }

    let privateKey: Uint8Array | null = null;
    try {
      const kp = await generateKeyPair();
      privateKey = kp.privateKey;
      const publicKey = kp.publicKey;

      validatePrivateKey(privateKey);
      validatePublicKey(publicKey);

      const { salt, iv, ciphertext } = await encryptPrivateKey(privateKey, publicKey, passphrase);

      const now = Date.now();
      const record: VaultRecord = {
        id,
        version: 1,
        algorithm: 'aes-256-gcm',
        kdf: 'pbkdf2-hmac-sha256',
        iterations: PBKDF2_ITERATIONS,
        salt,
        iv,
        ciphertext,
        publicKey,
        createdAt: now,
        updatedAt: now,
      };

      validateVaultRecord(record);

      // Atomic insert using add()
      await insertVaultRecord(record);

      if (this.unlockedPrivateKey) {
        this.unlockedPrivateKey.fill(0);
      }
      this.unlockedPrivateKey = privateKey;
      this.cachedPublicKey = publicKey;
      this.activeVaultId = id;
      this.state = 'unlocked';

      return new Uint8Array(publicKey);
    } catch (err: unknown) {
      if (privateKey instanceof Uint8Array) {
        privateKey.fill(0);
      }
      this.lockVault();
      const message = err instanceof Error ? err.message : String(err);
      if (err instanceof VaultError) {
        throw err;
      }
      throw new VaultError(`Vault creation failed: ${message}`, 'VAULT_CREATION_FAILED');
    }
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

    validateVaultRecord(record);

    const salt = record.salt instanceof Uint8Array ? record.salt : new Uint8Array(record.salt);
    const iv = record.iv instanceof Uint8Array ? record.iv : new Uint8Array(record.iv);
    const ciphertext = record.ciphertext instanceof Uint8Array ? record.ciphertext : new Uint8Array(record.ciphertext);
    const publicKey = record.publicKey instanceof Uint8Array ? record.publicKey : new Uint8Array(record.publicKey);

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

    if (this.unlockedPrivateKey) {
      this.unlockedPrivateKey.fill(0);
    }
    this.unlockedPrivateKey = privateKey;
    this.cachedPublicKey = publicKey;
    this.activeVaultId = id;
    this.state = 'unlocked';

    return new Uint8Array(publicKey);
  }

  /**
   * Locks the vault by clearing sensitive keys from memory and zeroizing.
   */
  lockVault(): void {
    if (this.unlockedPrivateKey) {
      this.unlockedPrivateKey.fill(0);
      this.unlockedPrivateKey = null;
    }
    this.state = 'locked';
  }

  /**
   * Controlled signing operation that keeps private-key access inside the vault manager.
   */
  async signPayload(payload: Uint8Array): Promise<Uint8Array> {
    if (this.state !== 'unlocked' || !this.unlockedPrivateKey) {
      throw new VaultError('Vault is locked. Unlock vault before signing.', 'VAULT_LOCKED');
    }
    if (!(payload instanceof Uint8Array)) {
      throw new VaultError('Payload must be a Uint8Array', 'INVALID_PAYLOAD');
    }
    return await sign(payload, this.unlockedPrivateKey);
  }

  /**
   * Returns a cloned copy of the unlocked private key for legacy callers.
   */
  getPrivateKey(): Uint8Array {
    if (this.state !== 'unlocked' || !this.unlockedPrivateKey) {
      throw new VaultError('Vault is locked. Unlock vault before accessing private key.', 'VAULT_LOCKED');
    }
    return new Uint8Array(this.unlockedPrivateKey);
  }

  /**
   * Changes the passphrase of the existing vault.
   * Cryptographically verifies the old passphrase against the persisted record first,
   * generates fresh salt/IV, and updates atomically. Zeroizes temporary buffers on success and failure.
   */
  async changePassphrase(oldPassphrase: string, newPassphrase: string, id: string = 'default'): Promise<void> {
    if (typeof oldPassphrase !== 'string' || oldPassphrase.length === 0 || typeof newPassphrase !== 'string' || newPassphrase.length === 0) {
      throw new VaultError('Passphrases cannot be empty', 'INVALID_PASSPHRASE');
    }

    const record = await getVaultRecord(id);
    if (!record) {
      throw new VaultError('Vault record not found during passphrase change', 'VAULT_NOT_FOUND');
    }

    validateVaultRecord(record);

    const salt = record.salt instanceof Uint8Array ? record.salt : new Uint8Array(record.salt);
    const iv = record.iv instanceof Uint8Array ? record.iv : new Uint8Array(record.iv);
    const ciphertext = record.ciphertext instanceof Uint8Array ? record.ciphertext : new Uint8Array(record.ciphertext);
    const publicKey = record.publicKey instanceof Uint8Array ? record.publicKey : new Uint8Array(record.publicKey);

    // Always cryptographically verify oldPassphrase against persisted record first
    let privateKey: Uint8Array | null = null;
    try {
      privateKey = await decryptPrivateKey(
        ciphertext,
        salt,
        iv,
        publicKey,
        oldPassphrase,
        record.iterations
      );
      validatePrivateKey(privateKey);
    } catch (err: unknown) {
      if (privateKey instanceof Uint8Array) {
        privateKey.fill(0);
      }
      const message = err instanceof Error ? err.message : String(err);
      throw new VaultError(`Passphrase verification failed: ${message}`, 'DECRYPTION_FAILED');
    }

    try {
      // Encrypt with new passphrase using fresh salt and IV
      const encrypted = await encryptPrivateKey(privateKey, publicKey, newPassphrase);

      const updatedRecord: VaultRecord = {
        ...record,
        salt: encrypted.salt,
        iv: encrypted.iv,
        ciphertext: encrypted.ciphertext,
        updatedAt: Date.now(),
      };

      validateVaultRecord(updatedRecord);

      await saveVaultRecord(updatedRecord);

      if (this.state === 'unlocked' && this.activeVaultId === id) {
        if (this.unlockedPrivateKey) {
          this.unlockedPrivateKey.fill(0);
        }
        this.unlockedPrivateKey = privateKey;
        this.cachedPublicKey = publicKey;
      } else {
        privateKey.fill(0);
      }
    } catch (err: unknown) {
      if (privateKey instanceof Uint8Array) {
        privateKey.fill(0);
      }
      const message = err instanceof Error ? err.message : String(err);
      throw new VaultError(`Passphrase rotation failed: ${message}`, 'PASSPHRASE_ROTATION_FAILED');
    }
  }

  /**
   * Deletes the vault from storage and locks it. Propagates storage failures.
   */
  async deleteVault(id: string = 'default'): Promise<void> {
    try {
      await deleteVaultRecord(id);
      if (this.activeVaultId === id) {
        this.lockVault();
        this.cachedPublicKey = null;
        this.activeVaultId = 'default';
        this.state = 'uninitialized';
      }
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : String(err);
      throw new VaultError(`Failed to delete vault record: ${message}`, 'VAULT_DELETE_FAILED');
    }
  }
}

export const vault = new KeyVaultManager();
