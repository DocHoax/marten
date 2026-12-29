import type { VaultRecord } from './types';
import { VaultError } from './types';
import { CURRENT_VAULT_VERSION, PBKDF2_ITERATIONS, SALT_SIZE, IV_SIZE, PUBLIC_KEY_SIZE, PRIVATE_KEY_SIZE } from './crypto';

const DB_NAME = 'marten_vault_db';
const DB_VERSION = 1;
const STORE_NAME = 'vault_store';

export function openVaultDatabase(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    if (typeof indexedDB === 'undefined') {
      reject(new VaultError('IndexedDB is not available in this environment', 'INDEXEDDB_UNAVAILABLE'));
      return;
    }

    const request = indexedDB.open(DB_NAME, DB_VERSION);

    request.onerror = () => {
      reject(new VaultError(`Failed to open IndexedDB: ${request.error?.message || 'unknown error'}`, 'DB_OPEN_FAILED'));
    };

    request.onblocked = () => {
      reject(new VaultError('IndexedDB open blocked by another open connection', 'DB_OPEN_BLOCKED'));
    };

    request.onupgradeneeded = (event) => {
      const db = (event.target as IDBOpenDBRequest).result;
      if (!db.objectStoreNames.contains(STORE_NAME)) {
        db.createObjectStore(STORE_NAME, { keyPath: 'id' });
      }
    };

    request.onsuccess = () => {
      const db = request.result;
      db.onversionchange = () => {
        db.close();
      };
      resolve(db);
    };
  });
}

/**
 * Validates persisted vault record metadata and field lengths.
 */
export function validateVaultRecord(record: VaultRecord): void {
  if (!record || typeof record !== 'object') {
    throw new VaultError('Invalid vault record format', 'INVALID_RECORD_FORMAT');
  }
  if (record.version !== CURRENT_VAULT_VERSION) {
    throw new VaultError(`Unsupported vault record version: ${record.version}`, 'UNSUPPORTED_VERSION');
  }
  if (record.algorithm !== 'aes-256-gcm') {
    throw new VaultError(`Unsupported algorithm: ${record.algorithm}`, 'UNSUPPORTED_ALGORITHM');
  }
  if (record.kdf !== 'pbkdf2-hmac-sha256') {
    throw new VaultError(`Unsupported KDF: ${record.kdf}`, 'UNSUPPORTED_KDF');
  }
  if (typeof record.iterations !== 'number' || record.iterations !== PBKDF2_ITERATIONS) {
    throw new VaultError(`Invalid or unsupported iterations count: ${record.iterations}`, 'INVALID_ITERATIONS');
  }

  const salt = record.salt instanceof Uint8Array ? record.salt : new Uint8Array(record.salt || []);
  const iv = record.iv instanceof Uint8Array ? record.iv : new Uint8Array(record.iv || []);
  const publicKey = record.publicKey instanceof Uint8Array ? record.publicKey : new Uint8Array(record.publicKey || []);
  const ciphertext = record.ciphertext instanceof Uint8Array ? record.ciphertext : new Uint8Array(record.ciphertext || []);

  if (salt.length !== SALT_SIZE) {
    throw new VaultError(`Invalid salt length in record: got ${salt.length}, expected ${SALT_SIZE}`, 'INVALID_SALT_LENGTH');
  }
  if (iv.length !== IV_SIZE) {
    throw new VaultError(`Invalid IV length in record: got ${iv.length}, expected ${IV_SIZE}`, 'INVALID_IV_LENGTH');
  }
  if (publicKey.length !== PUBLIC_KEY_SIZE) {
    throw new VaultError(`Invalid public key length in record: got ${publicKey.length}, expected ${PUBLIC_KEY_SIZE}`, 'INVALID_PUBLIC_KEY_LENGTH');
  }
  if (ciphertext.length < PRIVATE_KEY_SIZE) {
    throw new VaultError('Invalid ciphertext length in record', 'INVALID_CIPHERTEXT_LENGTH');
  }
}

/**
 * Saves or updates a vault record using transaction completion guarantee.
 */
export async function saveVaultRecord(record: VaultRecord): Promise<void> {
  validateVaultRecord(record);
  const db = await openVaultDatabase();
  return new Promise((resolve, reject) => {
    let completed = false;
    const transaction = db.transaction(STORE_NAME, 'readwrite');
    const store = transaction.objectStore(STORE_NAME);
    const request = store.put(record);

    request.onerror = () => {
      if (!completed) {
        completed = true;
        db.close();
        reject(new VaultError(`Failed to save vault record: ${request.error?.message || 'unknown error'}`, 'DB_SAVE_FAILED'));
      }
    };

    transaction.onerror = () => {
      if (!completed) {
        completed = true;
        db.close();
        reject(new VaultError(`Transaction error during save: ${transaction.error?.message || 'unknown error'}`, 'DB_TRANSACTION_ERROR'));
      }
    };

    transaction.onabort = () => {
      if (!completed) {
        completed = true;
        db.close();
        reject(new VaultError('Transaction aborted during save', 'DB_TRANSACTION_ABORTED'));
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
}

/**
 * Inserts a new vault record using IDB objectStore.add() to guarantee atomicity and prevent overwrites.
 */
export async function insertVaultRecord(record: VaultRecord): Promise<void> {
  validateVaultRecord(record);
  const db = await openVaultDatabase();
  return new Promise((resolve, reject) => {
    let completed = false;
    const transaction = db.transaction(STORE_NAME, 'readwrite');
    const store = transaction.objectStore(STORE_NAME);
    const request = store.add(record);

    request.onerror = () => {
      if (!completed) {
        completed = true;
        db.close();
        if (request.error && request.error.name === 'ConstraintError') {
          reject(new VaultError('Vault is already initialized. Cannot overwrite existing vault.', 'VAULT_ALREADY_EXISTS'));
        } else {
          reject(new VaultError(`Failed to insert vault record: ${request.error?.message || 'unknown error'}`, 'DB_INSERT_FAILED'));
        }
      }
    };

    transaction.onerror = () => {
      if (!completed) {
        completed = true;
        db.close();
        reject(new VaultError(`Transaction error during insert: ${transaction.error?.message || 'unknown error'}`, 'DB_TRANSACTION_ERROR'));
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
}

/**
 * Retrieves a vault record by ID. Resolves ONLY upon transaction completion.
 * Correctly handles request success without premature settlement, ensuring validation errors reject on transaction complete/abort.
 */
export async function getVaultRecord(id: string = 'default'): Promise<VaultRecord | null> {
  const db = await openVaultDatabase();
  return new Promise((resolve, reject) => {
    let completed = false;
    let recordResult: VaultRecord | null = null;
    let validationError: Error | null = null;

    const transaction = db.transaction(STORE_NAME, 'readonly');
    const store = transaction.objectStore(STORE_NAME);
    const request = store.get(id);

    request.onerror = () => {
      if (!completed) {
        completed = true;
        db.close();
        reject(new VaultError(`Failed to retrieve vault record: ${request.error?.message || 'unknown error'}`, 'DB_GET_FAILED'));
      }
    };

    request.onsuccess = () => {
      recordResult = request.result || null;
      if (recordResult) {
        try {
          validateVaultRecord(recordResult);
        } catch (err) {
          validationError = err instanceof Error ? err : new Error(String(err));
        }
      }
    };

    transaction.onerror = () => {
      if (!completed) {
        completed = true;
        db.close();
        reject(new VaultError(`Transaction error during get: ${transaction.error?.message || 'unknown error'}`, 'DB_TRANSACTION_ERROR'));
      }
    };

    transaction.onabort = () => {
      if (!completed) {
        completed = true;
        db.close();
        reject(new VaultError('Transaction aborted during get', 'DB_TRANSACTION_ABORTED'));
      }
    };

    transaction.oncomplete = () => {
      if (!completed) {
        completed = true;
        db.close();
        if (validationError) {
          reject(validationError);
        } else {
          resolve(recordResult);
        }
      }
    };
  });
}

/**
 * Deletes a vault record by ID with transaction completion guarantee.
 */
export async function deleteVaultRecord(id: string = 'default'): Promise<void> {
  const db = await openVaultDatabase();
  return new Promise((resolve, reject) => {
    let completed = false;
    const transaction = db.transaction(STORE_NAME, 'readwrite');
    const store = transaction.objectStore(STORE_NAME);
    const request = store.delete(id);

    request.onerror = () => {
      if (!completed) {
        completed = true;
        db.close();
        reject(new VaultError(`Failed to delete vault record: ${request.error?.message || 'unknown error'}`, 'DB_DELETE_FAILED'));
      }
    };

    transaction.onerror = () => {
      if (!completed) {
        completed = true;
        db.close();
        reject(new VaultError(`Transaction error during delete: ${transaction.error?.message || 'unknown error'}`, 'DB_TRANSACTION_ERROR'));
      }
    };

    transaction.onabort = () => {
      if (!completed) {
        completed = true;
        db.close();
        reject(new VaultError('Transaction aborted during delete', 'DB_TRANSACTION_ABORTED'));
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
}
