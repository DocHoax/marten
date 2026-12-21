import { describe, it, expect, beforeEach } from 'vitest';
import * as ed from '@noble/ed25519';
import { sha512 } from '@noble/hashes/sha2.js';
import { serializeAAD, encryptPrivateKey, decryptPrivateKey } from '../crypto';
import { SALT_SIZE, PUBLIC_KEY_SIZE, PRIVATE_KEY_SIZE } from '../crypto';
import { vault } from '../vault';
import { VaultError, type VaultRecord } from '../types';
import { getVaultRecord, openVaultDatabase } from '../storage';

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

describe('Key Vault Security & Failure Mode Tests', () => {
  const testVaultId = 'test_vault_' + Math.random();

  beforeEach(async () => {
    try {
      await vault.deleteVault(testVaultId);
    } catch {
      // ignore
    }
  });

  it('handles complete vault lifecycle', async () => {
    const passphrase = 'MySuperSecretPassphrase1!';
    const newPassphrase = 'UpdatedPassphrase2@';

    expect(await vault.isVaultInitialized(testVaultId)).toBe(false);

    const pubKey = await vault.createVault(passphrase, testVaultId);
    expect(pubKey.length).toBe(PUBLIC_KEY_SIZE);
    expect(await vault.isVaultInitialized(testVaultId)).toBe(true);
    expect(vault.getState()).toBe('unlocked');

    const privKey = vault.getPrivateKey();
    expect(privKey.length).toBe(PRIVATE_KEY_SIZE);

    const signature = await vault.signPayload(new Uint8Array([1, 2, 3, 4]));
    expect(signature.length).toBe(64);

    vault.lockVault();
    expect(vault.getState()).toBe('locked');
    expect(() => vault.getPrivateKey()).toThrow(VaultError);
    await expect(vault.signPayload(new Uint8Array([1, 2, 3, 4]))).rejects.toThrow(VaultError);

    await vault.unlockVault(passphrase, testVaultId);
    expect(vault.getState()).toBe('unlocked');

    // Passphrase rotation test (verifies old passphrase correctly whether locked or unlocked)
    vault.lockVault();
    await vault.changePassphrase(passphrase, newPassphrase, testVaultId);

    await expect(vault.unlockVault(passphrase, testVaultId)).rejects.toThrow(VaultError);
    await vault.unlockVault(newPassphrase, testVaultId);
    expect(vault.getState()).toBe('unlocked');

    await vault.deleteVault(testVaultId);
    expect(await vault.isVaultInitialized(testVaultId)).toBe(false);
  });

  it('rejects incorrect old passphrase during rotation when unlocked or locked', async () => {
    const passphrase = 'Passphrase123!';
    await vault.createVault(passphrase, testVaultId);

    // Unlocked rotation with incorrect old passphrase
    await expect(
      vault.changePassphrase('WrongPass', 'NewPass123!', testVaultId)
    ).rejects.toThrow(VaultError);

    vault.lockVault();

    // Locked rotation with incorrect old passphrase
    await expect(
      vault.changePassphrase('WrongPass', 'NewPass123!', testVaultId)
    ).rejects.toThrow(VaultError);

    // Verify original passphrase still works
    await vault.unlockVault(passphrase, testVaultId);
    expect(vault.getState()).toBe('unlocked');

    await vault.deleteVault(testVaultId);
  });

  it('rejects tampered persisted metadata: version, algorithm, kdf, iterations, salt length, iv length, public key length', async () => {
    const passphrase = 'Passphrase123!';
    await vault.createVault(passphrase, testVaultId);
    vault.lockVault();

    const record = await getVaultRecord(testVaultId);
    expect(record).not.toBeNull();

    const db = await openVaultDatabase();

    const putRecordBad = async (bad: VaultRecord) => {
      await new Promise<void>((resolve, reject) => {
        const tx = db.transaction('vault_store', 'readwrite');
        const store = tx.objectStore('vault_store');
        store.put(bad);
        tx.oncomplete = () => resolve();
        tx.onerror = () => reject(tx.error);
      });
    };

    // 1. Version tampering
    await putRecordBad({ ...record!, version: 99 });
    await expect(vault.unlockVault(passphrase, testVaultId)).rejects.toThrow(VaultError);

    // 2. Algorithm tampering
    await putRecordBad({ ...record!, algorithm: 'aes-128-cbc' });
    await expect(vault.unlockVault(passphrase, testVaultId)).rejects.toThrow(VaultError);

    // 3. KDF tampering
    await putRecordBad({ ...record!, kdf: 'sha1' });
    await expect(vault.unlockVault(passphrase, testVaultId)).rejects.toThrow(VaultError);

    // 4. Iteration tampering
    await putRecordBad({ ...record!, iterations: 1000 });
    await expect(vault.unlockVault(passphrase, testVaultId)).rejects.toThrow(VaultError);

    // 5. Invalid salt length
    await putRecordBad({ ...record!, salt: new Uint8Array(8) });
    await expect(vault.unlockVault(passphrase, testVaultId)).rejects.toThrow(VaultError);

    // 6. Invalid IV length
    await putRecordBad({ ...record!, iv: new Uint8Array(8) });
    await expect(vault.unlockVault(passphrase, testVaultId)).rejects.toThrow(VaultError);

    // 7. Public key length tampering
    await putRecordBad({ ...record!, publicKey: new Uint8Array(16) });
    await expect(vault.unlockVault(passphrase, testVaultId)).rejects.toThrow(VaultError);

    db.close();
    await vault.deleteVault(testVaultId);
  });

  it('prevents duplicate vault creation concurrently', async () => {
    const passphrase = 'Passphrase123!';
    await vault.createVault(passphrase, testVaultId);

    const results = await Promise.allSettled([
      vault.createVault(passphrase, testVaultId),
      vault.createVault(passphrase, testVaultId),
    ]);

    expect(results.filter(r => r.status === 'rejected').length).toBe(2);

    await vault.deleteVault(testVaultId);
  });
});
