import type { VaultRecord } from './types';
import { VaultError } from './types';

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

    request.onupgradeneeded = (event) => {
      const db = (event.target as IDBOpenDBRequest).result;
      if (!db.objectStoreNames.contains(STORE_NAME)) {
        db.createObjectStore(STORE_NAME, { keyPath: 'id' });
      }
    };

    request.onsuccess = () => {
      resolve(request.result);
    };
  });
}

export async function saveVaultRecord(record: VaultRecord): Promise<void> {
  const db = await openVaultDatabase();
  return new Promise((resolve, reject) => {
    const transaction = db.transaction(STORE_NAME, 'readwrite');
    const store = transaction.objectStore(STORE_NAME);
    const request = store.put(record);

    request.onerror = () => {
      reject(new VaultError(`Failed to save vault record: ${request.error?.message || 'unknown error'}`, 'DB_SAVE_FAILED'));
    };

    request.onsuccess = () => {
      resolve();
    };

    transaction.oncomplete = () => {
      db.close();
    };
  });
}

export async function getVaultRecord(id: string = 'default'): Promise<VaultRecord | null> {
  const db = await openVaultDatabase();
  return new Promise((resolve, reject) => {
    const transaction = db.transaction(STORE_NAME, 'readonly');
    const store = transaction.objectStore(STORE_NAME);
    const request = store.get(id);

    request.onerror = () => {
      reject(new VaultError(`Failed to retrieve vault record: ${request.error?.message || 'unknown error'}`, 'DB_GET_FAILED'));
    };

    request.onsuccess = () => {
      resolve(request.result || null);
    };

    transaction.oncomplete = () => {
      db.close();
    };
  });
}

export async function deleteVaultRecord(id: string = 'default'): Promise<void> {
  const db = await openVaultDatabase();
  return new Promise((resolve, reject) => {
    const transaction = db.transaction(STORE_NAME, 'readwrite');
    const store = transaction.objectStore(STORE_NAME);
    const request = store.delete(id);

    request.onerror = () => {
      reject(new VaultError(`Failed to delete vault record: ${request.error?.message || 'unknown error'}`, 'DB_DELETE_FAILED'));
    };

    request.onsuccess = () => {
      resolve();
    };

    transaction.oncomplete = () => {
      db.close();
    };
  });
}
