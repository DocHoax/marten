import type { VaultRecord, VaultState } from './types';
import { VaultError } from './types';
import { generateKeyPair, validatePrivateKey, validatePublicKey, sign } from '../crypto';
import { encryptPrivateKey, decryptPrivateKey, PBKDF2_ITERATIONS } from './crypto';
import { getVaultRecord, deleteVaultRecord, validateVaultRecord, openVaultDatabase } from './storage';

class KeyVaultManager {
  private state: VaultState = 'uninitialized';
  private unlockedPrivateKey: Uint8Array | null = null;
  private cachedPublicKey: Uint8Array | null = null;
  private activeVaultId: string = 'default';

  constructor() {}

  /**
   * Checks whether a vault is initialized in storage.
   * Correctly propagates INDEXEDDB_UNAVAILABLE and genuine storage errors rather than returning false.
   */
  async isVaultInitialized(id: string = 'default'): Promise<boolean> {
    const record = await getVaultRecord(id);
    return record !== null;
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
   * Creates a new vault atomically using IndexedDB add().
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

      const db = await openVaultDatabase();
      await new Promise<void>((resolve, reject) => {
        let completed = false;
        const transaction = db.transaction('vault_store', 'readwrite');
        const store = transaction.objectStore('vault_store');
        const req = store.add(record);

        req.onerror = () => {
          if (!completed) {
            completed = true;
            transaction.abort();
            db.close();
            if (req.error && req.error.name === 'ConstraintError') {
              reject(new VaultError('Vault is already initialized. Cannot overwrite existing vault.', 'VAULT_ALREADY_EXISTS'));
            } else {
              reject(new VaultError(`Failed to insert vault record: ${req.error?.message || 'unknown'}`, 'DB_INSERT_FAILED'));
            }
          }
        };

        transaction.onerror = () => {
          if (!completed) {
            completed = true;
            db.close();
            reject(new VaultError(`Transaction error during insert: ${transaction.error?.message || 'unknown'}`, 'DB_TRANSACTION_ERROR'));
          }
        };

        transaction.onabort = () => {
          if (!completed) {
            completed = true;
            db.close();
            reject(new VaultError('Transaction aborted during insert', 'DB_TRANSACTION_ABORTED'));
          }
        };

        transaction.oncomplete = () => {
          if (!completed) {
            completed = true;
            db.close();
            resolve();
          }
        };
      });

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
   * Controlled signing operation.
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
   * Changes the passphrase of the existing vault using an atomic IndexedDB readwrite transaction.
   * Performs read, verification of old passphrase, re-encryption with fresh salt/IV, and put inside a single transaction.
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

    let decryptedPrivateKey: Uint8Array;
    try {
      decryptedPrivateKey = await decryptPrivateKey(
        ciphertext,
        salt,
        iv,
        publicKey,
        oldPassphrase,
        record.iterations
      );
      validatePrivateKey(decryptedPrivateKey);
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : String(err);
      throw new VaultError(`Passphrase verification failed: ${message}`, 'DECRYPTION_FAILED');
    }

    const encrypted = await encryptPrivateKey(decryptedPrivateKey, publicKey, newPassphrase);

    const db = await openVaultDatabase();
    try {
      await new Promise<void>((resolve, reject) => {
        let completed = false;
        const transaction = db.transaction('vault_store', 'readwrite');
        const store = transaction.objectStore('vault_store');
        const request = store.get(id);

        request.onerror = () => {
          if (!completed) {
            completed = true;
            transaction.abort();
            reject(new VaultError(`Failed to fetch record for passphrase rotation: ${request.error?.message || 'unknown'}`, 'DB_GET_FAILED'));
          }
        };

        request.onsuccess = () => {
          const currentRecord = request.result;
          if (!currentRecord) {
            if (!completed) {
              completed = true;
              transaction.abort();
              reject(new VaultError('Vault record not found during passphrase change', 'VAULT_NOT_FOUND'));
            }
            return;
          }

          const updatedRecord: VaultRecord = {
            ...currentRecord,
            salt: encrypted.salt,
            iv: encrypted.iv,
            ciphertext: encrypted.ciphertext,
            updatedAt: Date.now(),
          };

          try {
            validateVaultRecord(updatedRecord);
          } catch (err) {
            if (!completed) {
              completed = true;
              transaction.abort();
              reject(err);
            }
            return;
          }

          const putReq = store.put(updatedRecord);
          putReq.onerror = () => {
            if (!completed) {
              completed = true;
              transaction.abort();
              reject(new VaultError('Failed to save updated vault record', 'DB_SAVE_FAILED'));
            }
          };
        };

        transaction.onerror = () => {
          if (!completed) {
            completed = true;
            reject(new VaultError('Transaction error during passphrase rotation', 'DB_TRANSACTION_ERROR'));
          }
        };

        transaction.onabort = () => {
          if (!completed) {
            completed = true;
            reject(new VaultError('Transaction aborted during passphrase rotation', 'DB_TRANSACTION_ABORTED'));
          }
        };

        transaction.oncomplete = () => {
          if (!completed) {
            completed = true;
            resolve();
          }
        };
      });

      if (this.state === 'unlocked' && this.activeVaultId === id && decryptedPrivateKey) {
        if (this.unlockedPrivateKey) {
          this.unlockedPrivateKey.fill(0);
        }
        this.unlockedPrivateKey = decryptedPrivateKey;
        const pub = await this.getPublicKey(id);
        if (pub) {
          this.cachedPublicKey = pub;
        }
      } else {
        if (decryptedPrivateKey instanceof Uint8Array) {
          decryptedPrivateKey.fill(0);
        }
      }
    } catch (err: unknown) {
      if (decryptedPrivateKey instanceof Uint8Array) {
        decryptedPrivateKey.fill(0);
      }
      const message = err instanceof Error ? err.message : String(err);
      if (err instanceof VaultError) {
        throw err;
      }
      throw new VaultError(`Passphrase rotation failed: ${message}`, 'PASSPHRASE_ROTATION_FAILED');
    } finally {
      try {
        db.close();
      } catch {
        // ignore
      }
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
