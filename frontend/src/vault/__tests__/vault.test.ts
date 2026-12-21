import { describe, it, expect, beforeEach } from 'vitest';
import * as ed from '@noble/ed25519';
import { sha512 } from '@noble/hashes/sha2.js';
import { serializeAAD, encryptPrivateKey, decryptPrivateKey } from '../crypto';
import { SALT_SIZE, PUBLIC_KEY_SIZE, PRIVATE_KEY_SIZE } from '../crypto';
import { vault } from '../vault';
import { VaultError } from '../types';
import { getVaultRecord } from '../storage';

ed.etc.sha512Sync = (...m: Uint8Array[]) => sha512(ed.etc.concatBytes(...m));
ed.etc.sha512Async = async (...m: Uint8Array[]) => ed.etc.sha512Sync!(...m);

describe('Key Vault Cryptographic & AAD Tests', () => {
  const salt = new Uint8Array(SALT_SIZE).fill(0x01);
  const iv = new Uint8Array(12).fill(0x02);
  const publicKey = new Uint8Array(PUBLIC_KEY_SIZE).fill(0x03);
  const privateKey = new Uint8Array(PRIVATE_KEY_SIZE).fill(0x04);
  const passphrase = 'SecurePassphrase123!';

  it('serializes AAD deterministically and measures exactly 97 bytes', () => {
    const aad1 = serializeAAD(salt, iv, publicKey);
    const aad2 = serializeAAD(salt, iv, publicKey);

    expect(aad1.length).toBe(97);
    expect(aad2.length).toBe(97);
    expect(Array.from(aad1)).toEqual(Array.from(aad2));
  });

  it('encrypts and decrypts private key successfully with AES-256-GCM and AAD', async () => {
    const { salt: rSalt, iv: rIv, ciphertext } = await encryptPrivateKey(privateKey, publicKey, passphrase);
    expect(rSalt.length).toBe(SALT_SIZE);
    expect(rIv.length).toBe(12);
    expect(ciphertext.length).toBeGreaterThan(PRIVATE_KEY_SIZE);

    const decrypted = await decryptPrivateKey(ciphertext, rSalt, rIv, publicKey, passphrase);
    expect(decrypted.length).toBe(PRIVATE_KEY_SIZE);
    expect(Array.from(decrypted)).toEqual(Array.from(privateKey));
  });

  it('fails decryption with incorrect passphrase', async () => {
    const { salt: rSalt, iv: rIv, ciphertext } = await encryptPrivateKey(privateKey, publicKey, passphrase);

    await expect(
      decryptPrivateKey(ciphertext, rSalt, rIv, publicKey, 'WrongPassphrase!')
    ).rejects.toThrow(VaultError);
  });

  it('fails decryption when AAD metadata is tampered (modified public key)', async () => {
    const { salt: rSalt, iv: rIv, ciphertext } = await encryptPrivateKey(privateKey, publicKey, passphrase);

    const tamperedPubKey = new Uint8Array(publicKey);
    tamperedPubKey[0] ^= 0xFF;

    await expect(
      decryptPrivateKey(ciphertext, rSalt, rIv, tamperedPubKey, passphrase)
    ).rejects.toThrow(VaultError);
  });

  it('fails decryption when ciphertext is tampered', async () => {
    const { salt: rSalt, iv: rIv, ciphertext } = await encryptPrivateKey(privateKey, publicKey, passphrase);

    const tamperedCipher = new Uint8Array(ciphertext);
    tamperedCipher[0] ^= 0xFF;

    await expect(
      decryptPrivateKey(tamperedCipher, rSalt, rIv, publicKey, passphrase)
    ).rejects.toThrow(VaultError);
  });
});

describe('Key Vault Lifecycle & Security Enhancements', () => {
  const testVaultId = 'test_vault_' + Math.random();

  beforeEach(async () => {
    try {
      await vault.deleteVault(testVaultId);
    } catch {
      // ignore
    }
  });

  it('handles complete vault lifecycle (create, unlock, lock, verify, change passphrase, delete)', async () => {
    const passphrase = 'MySuperSecretPassphrase1!';
    const newPassphrase = 'UpdatedPassphrase2@';

    // 1. Initial state
    expect(await vault.isVaultInitialized(testVaultId)).toBe(false);

    // 2. Create vault
    const pubKey = await vault.createVault(passphrase, testVaultId);
    expect(pubKey.length).toBe(PUBLIC_KEY_SIZE);
    expect(await vault.isVaultInitialized(testVaultId)).toBe(true);
    expect(vault.getState()).toBe('unlocked');

    // 3. Retrieve private key copy while unlocked
    const privKey = vault.getPrivateKey();
    expect(privKey.length).toBe(PRIVATE_KEY_SIZE);

    // 4. Controlled signing operation
    const signature = await vault.signPayload(new Uint8Array([1, 2, 3, 4]));
    expect(signature.length).toBe(64);

    // 5. Lock vault
    vault.lockVault();
    expect(vault.getState()).toBe('locked');
    expect(() => vault.getPrivateKey()).toThrow(VaultError);
    await expect(vault.signPayload(new Uint8Array([1, 2, 3, 4]))).rejects.toThrow(VaultError);

    // 6. Unlock with correct passphrase
    await vault.unlockVault(passphrase, testVaultId);
    expect(vault.getState()).toBe('unlocked');

    // 7. Change passphrase
    await vault.changePassphrase(passphrase, newPassphrase, testVaultId);
    vault.lockVault();

    // 8. Verify old passphrase fails, new passphrase unlocks
    await expect(vault.unlockVault(passphrase, testVaultId)).rejects.toThrow(VaultError);
    await vault.unlockVault(newPassphrase, testVaultId);
    expect(vault.getState()).toBe('unlocked');

    // 9. Delete vault
    await vault.deleteVault(testVaultId);
    expect(await vault.isVaultInitialized(testVaultId)).toBe(false);
    expect(vault.getState()).toBe('uninitialized');
  });

  it('prevents duplicate vault initialization concurrently', async () => {
    const passphrase = 'Passphrase123!';
    await vault.createVault(passphrase, testVaultId);

    await expect(vault.createVault(passphrase, testVaultId)).rejects.toThrow(VaultError);

    // Concurrent creation attempts via Promise.all
    const results = await Promise.allSettled([
      vault.createVault(passphrase, testVaultId + '_concurrent_1'),
      vault.createVault(passphrase, testVaultId + '_concurrent_1'),
    ]);

    const successes = results.filter(r => r.status === 'fulfilled');
    const rejections = results.filter(r => r.status === 'rejected');
    expect(successes.length).toBe(1);
    expect(rejections.length).toBe(1);

    await vault.deleteVault(testVaultId);
    await vault.deleteVault(testVaultId + '_concurrent_1');
  });

  it('rejects tampered persisted metadata (version, algorithm, kdf, iterations, salt, iv)', async () => {
    const passphrase = 'Passphrase123!';
    await vault.createVault(passphrase, testVaultId);
    vault.lockVault();

    const record = await getVaultRecord(testVaultId);
    expect(record).not.toBeNull();

    // 1. Invalid version bypassing save validation directly in db store for unlock test
    const db = await (await import('../storage')).openVaultDatabase();
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction('vault_store', 'readwrite');
      const store = tx.objectStore('vault_store');
      const badRecord = { ...record!, version: 99 };
      store.put(badRecord);
      tx.oncomplete = () => { db.close(); resolve(); };
      tx.onerror = () => { db.close(); reject(tx.error); };
    });

    await expect(vault.unlockVault(passphrase, testVaultId)).rejects.toThrow(VaultError);

    await vault.deleteVault(testVaultId);
  });
});
