import { describe, it, expect, beforeEach, vi } from 'vitest';
import * as ed from '@noble/ed25519';
import { sha512 } from '@noble/hashes/sha2.js';
import { serializeAAD, encryptPrivateKey, decryptPrivateKey, PBKDF2_ITERATIONS } from '../crypto';
import { SALT_SIZE, IV_SIZE, PUBLIC_KEY_SIZE, PRIVATE_KEY_SIZE } from '../crypto';
import { vault } from '../vault';
import { VaultError, type VaultRecord } from '../types';
import { getVaultRecord, openVaultDatabase, validateVaultRecord } from '../storage';
import { generateKeyPair, compareBytes } from '../../crypto';
import * as storage from '../storage';
import * as cryptoModule from '../crypto';

ed.etc.sha512Sync = (...m: Uint8Array[]) => sha512(ed.etc.concatBytes(...m));
ed.etc.sha512Async = async (...m: Uint8Array[]) => ed.etc.sha512Sync!(...m);

describe('Key Vault Cryptographic & AAD Tests', () => {
  const salt = new Uint8Array(SALT_SIZE).fill(0x01);
  const iv = new Uint8Array(IV_SIZE).fill(0x02);
  const publicKey = new Uint8Array(PUBLIC_KEY_SIZE).fill(0x03);
  const privateKey = new Uint8Array(PRIVATE_KEY_SIZE).fill(0x04);
  const passphrase = 'SecurePassphrase123!';

  it('serializes AAD deterministically, measures exactly 97 bytes, and matches exact expected byte fixture', () => {
    const aad1 = serializeAAD(salt, iv, publicKey);
    const aad2 = serializeAAD(salt, iv, publicKey);

    expect(aad1.length).toBe(97);
    expect(aad2.length).toBe(97);
    expect(Array.from(aad1)).toEqual(Array.from(aad2));

    // Construct independent expected AAD byte fixture
    const expected = new Uint8Array(97);
    const view = new DataView(expected.buffer);
    let off = 0;

    // 1. Version: uint32 big-endian (4 bytes)
    view.setUint32(off, 1, false);
    off += 4;

    // 2. Algorithm: UTF-8 "aes-256-gcm" (11 bytes)
    const algBytes = new TextEncoder().encode('aes-256-gcm');
    expected.set(algBytes, off);
    off += 11;

    // 3. KDF: UTF-8 "pbkdf2-hmac-sha256" (18 bytes)
    const kdfBytes = new TextEncoder().encode('pbkdf2-hmac-sha256');
    expected.set(kdfBytes, off);
    off += 18;

    // 4. Iterations: uint32 big-endian (4 bytes)
    view.setUint32(off, PBKDF2_ITERATIONS, false);
    off += 4;

    // 5. Salt: 16 bytes
    expected.set(salt, off);
    off += SALT_SIZE;

    // 6. IV: 12 bytes
    expected.set(iv, off);
    off += IV_SIZE;

    // 7. Public key: 32 bytes
    expected.set(publicKey, off);

    expect(Array.from(aad1)).toEqual(Array.from(expected));
  });

  it('encrypts and decrypts private key successfully with AES-256-GCM and AAD', async () => {
    const { salt: rSalt, iv: rIv, ciphertext } = await encryptPrivateKey(privateKey, publicKey, passphrase);
    expect(rSalt.length).toBe(SALT_SIZE);
    expect(rIv.length).toBe(IV_SIZE);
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

  it('fails decryption with modified salt bytes', async () => {
    const { salt: rSalt, iv: rIv, ciphertext } = await encryptPrivateKey(privateKey, publicKey, passphrase);
    const badSalt = new Uint8Array(rSalt);
    badSalt[0] ^= 0xFF;

    await expect(
      decryptPrivateKey(ciphertext, badSalt, rIv, publicKey, passphrase)
    ).rejects.toThrow(VaultError);
  });

  it('fails decryption with modified IV bytes', async () => {
    const { salt: rSalt, iv: rIv, ciphertext } = await encryptPrivateKey(privateKey, publicKey, passphrase);
    const badIv = new Uint8Array(rIv);
    badIv[0] ^= 0xFF;

    await expect(
      decryptPrivateKey(ciphertext, rSalt, badIv, publicKey, passphrase)
    ).rejects.toThrow(VaultError);
  });

  it('fails decryption with modified iterations', async () => {
    const { salt: rSalt, iv: rIv, ciphertext } = await encryptPrivateKey(privateKey, publicKey, passphrase);

    await expect(
      decryptPrivateKey(ciphertext, rSalt, rIv, publicKey, passphrase, PBKDF2_ITERATIONS + 1000)
    ).rejects.toThrow(VaultError);
  });
});

describe('Key Vault Security & Failure Mode Tests', () => {
  let testVaultId: string;

  beforeEach(async () => {
    testVaultId = 'test_vault_' + Math.random() + '_' + Date.now();
    try {
      await vault.deleteVault(testVaultId);
    } catch {
      // ignore
    }
  });

  it('confirms production vault singleton and class expose no synchronization hooks or extension points', () => {
    expect('_testSyncCallback' in vault).toBe(false);
    expect('onBeforeAtomicReplace' in vault).toBe(false);
    expect(Object.getOwnPropertyNames(vault)).not.toContain('_testSyncCallback');
    expect(Object.getOwnPropertyNames(vault)).not.toContain('onBeforeAtomicReplace');
    const proto = Object.getPrototypeOf(vault);
    expect(proto.onBeforeAtomicReplace).toBeUndefined();
    expect(proto._testSyncCallback).toBeUndefined();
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

    vault.lockVault();
    await vault.changePassphrase(passphrase, newPassphrase, testVaultId);

    // After successful rotation, old passphrase fails to unlock, new passphrase succeeds
    await expect(vault.unlockVault(passphrase, testVaultId)).rejects.toThrow(VaultError);
    await vault.unlockVault(newPassphrase, testVaultId);
    expect(vault.getState()).toBe('unlocked');

    await vault.deleteVault(testVaultId);
    expect(await vault.isVaultInitialized(testVaultId)).toBe(false);
  });

  it('rejects incorrect old passphrase during rotation when unlocked or locked', async () => {
    const passphrase = 'Passphrase123!';
    await vault.createVault(passphrase, testVaultId);

    await expect(
      vault.changePassphrase('WrongPass', 'NewPass123!', testVaultId)
    ).rejects.toThrow(VaultError);

    vault.lockVault();

    await expect(
      vault.changePassphrase('WrongPass', 'NewPass123!', testVaultId)
    ).rejects.toThrow(VaultError);

    await vault.unlockVault(passphrase, testVaultId);
    expect(vault.getState()).toBe('unlocked');

    await vault.deleteVault(testVaultId);
  });

  it('detects concurrent modification during async KDF derivation, preserves concurrent record intact, and unlocks successfully with concurrent passphrase', async () => {
    const passphrase = 'Passphrase123!';
    await vault.createVault(passphrase, testVaultId);
    vault.lockVault();

    const originalRecord = await getVaultRecord(testVaultId);
    expect(originalRecord).not.toBeNull();

    const altPassphrase = 'ConcurrentPassphrase456!';
    const altKp = await generateKeyPair();
    const altEncrypted = await encryptPrivateKey(altKp.privateKey, altKp.publicKey, altPassphrase);
    const concurrentRecord: VaultRecord = {
      ...originalRecord!,
      ciphertext: altEncrypted.ciphertext,
      salt: altEncrypted.salt,
      iv: altEncrypted.iv,
      publicKey: altKp.publicKey,
      updatedAt: Date.now() + 1000,
    };

    const originalGetVaultRecord = storage.getVaultRecord;
    const getVaultRecordSpy = vi.spyOn(storage, 'getVaultRecord').mockImplementation(async (id) => {
      const record = await originalGetVaultRecord(id);
      if (id === testVaultId) {
        getVaultRecordSpy.mockRestore();
        await storage.saveVaultRecord(concurrentRecord);
      }
      return record;
    });

    try {
      await vault.changePassphrase(passphrase, 'NewPass123!', testVaultId);
      expect.fail('Expected CONCURRENT_MODIFICATION error');
    } catch (err: unknown) {
      expect(err).toBeInstanceOf(VaultError);
      expect((err as VaultError).code).toBe('CONCURRENT_MODIFICATION');
    } finally {
      getVaultRecordSpy.mockRestore();
    }

    // Verify byte-for-byte that the concurrently written record remains unchanged and intact
    const persistedAfter = await getVaultRecord(testVaultId);
    expect(persistedAfter).not.toBeNull();
    const persistedCipher = persistedAfter!.ciphertext instanceof Uint8Array ? persistedAfter!.ciphertext : new Uint8Array(persistedAfter!.ciphertext);
    const expectedCipher = concurrentRecord.ciphertext instanceof Uint8Array ? concurrentRecord.ciphertext : new Uint8Array(concurrentRecord.ciphertext);
    expect(Array.from(persistedCipher)).toEqual(Array.from(expectedCipher));
    expect(Array.from(persistedAfter!.salt)).toEqual(Array.from(concurrentRecord.salt));
    expect(Array.from(persistedAfter!.iv)).toEqual(Array.from(concurrentRecord.iv));

    // Verify that the concurrently written record can still be unlocked using its corresponding passphrase
    const unlockedPubKey = await vault.unlockVault(altPassphrase, testVaultId);
    expect(unlockedPubKey.length).toBe(PUBLIC_KEY_SIZE);
    expect(vault.getState()).toBe('unlocked');

    await vault.deleteVault(testVaultId);
  });

  it('zeroizes private key and propagates error when database initialization fails during passphrase rotation', async () => {
    const passphrase = 'Passphrase123!';
    await vault.createVault(passphrase, testVaultId);
    vault.lockVault();

    const recordBefore = await getVaultRecord(testVaultId);
    expect(recordBefore).not.toBeNull();

    let capturedPrivateKey: Uint8Array | null = null;
    const originalDecrypt = cryptoModule.decryptPrivateKey;
    const decryptSpy = vi.spyOn(cryptoModule, 'decryptPrivateKey').mockImplementation(async (ciphertext, salt, iv, pubKey, pass, iters) => {
      const pk = await originalDecrypt(ciphertext, salt, iv, pubKey, pass, iters);
      capturedPrivateKey = pk;
      return pk;
    });

    const openDbSpy = vi.spyOn(storage, 'openVaultDatabase').mockRejectedValueOnce(
      new VaultError('IndexedDB initialization failed', 'DB_OPEN_FAILED')
    );

    try {
      await vault.changePassphrase(passphrase, 'NewPass123!', testVaultId);
      expect.fail('Expected VaultError due to DB open failure');
    } catch (err: unknown) {
      expect(err).toBeInstanceOf(VaultError);
      expect((err as VaultError).code).toBe('DB_OPEN_FAILED');
    } finally {
      decryptSpy.mockRestore();
      openDbSpy.mockRestore();
    }

    expect(capturedPrivateKey).not.toBeNull();
    expect(Array.from(capturedPrivateKey!)).toEqual(new Array(capturedPrivateKey!.length).fill(0));

    // Verify original persisted record remains unchanged after DB_OPEN_FAILED
    const recordAfter = await getVaultRecord(testVaultId);
    expect(recordAfter).not.toBeNull();
    expect(recordAfter!.updatedAt).toBe(recordBefore!.updatedAt);
    expect(Array.from(recordAfter!.ciphertext)).toEqual(Array.from(recordBefore!.ciphertext));

    // Verify original passphrase still unlocks the vault
    await vault.unlockVault(passphrase, testVaultId);
    expect(vault.getState()).toBe('unlocked');

    await vault.deleteVault(testVaultId);
  });

  it('zeroizes temporary decrypted private key and keeps vault locked when rotation succeeds while vault is locked', async () => {
    const passphrase = 'Passphrase123!';
    const newPassphrase = 'NewPass123!';
    await vault.createVault(passphrase, testVaultId);
    vault.lockVault();
    expect(vault.getState()).toBe('locked');

    let capturedPrivateKey: Uint8Array | null = null;
    const originalDecrypt = cryptoModule.decryptPrivateKey;
    const decryptSpy = vi.spyOn(cryptoModule, 'decryptPrivateKey').mockImplementation(async (ciphertext, salt, iv, pubKey, pass, iters) => {
      const pk = await originalDecrypt(ciphertext, salt, iv, pubKey, pass, iters);
      capturedPrivateKey = pk;
      return pk;
    });

    try {
      await vault.changePassphrase(passphrase, newPassphrase, testVaultId);
    } finally {
      decryptSpy.mockRestore();
    }

    expect(vault.getState()).toBe('locked');
    expect(() => vault.getPrivateKey()).toThrow(VaultError);

    expect(capturedPrivateKey).not.toBeNull();
    expect(Array.from(capturedPrivateKey!)).toEqual(new Array(capturedPrivateKey!.length).fill(0));

    // Verify new passphrase successfully unlocks the vault
    await vault.unlockVault(newPassphrase, testVaultId);
    expect(vault.getState()).toBe('unlocked');

    await vault.deleteVault(testVaultId);
  });

  it('preserves and retains decrypted private key in memory when rotation succeeds while vault is unlocked', async () => {
    const passphrase = 'Passphrase123!';
    const newPassphrase = 'NewPass123!';
    await vault.createVault(passphrase, testVaultId);
    expect(vault.getState()).toBe('unlocked');

    await vault.changePassphrase(passphrase, newPassphrase, testVaultId);

    expect(vault.getState()).toBe('unlocked');
    const privKey = vault.getPrivateKey();
    expect(privKey.length).toBe(PRIVATE_KEY_SIZE);

    const signature = await vault.signPayload(new Uint8Array([5, 6, 7, 8]));
    expect(signature.length).toBe(64);

    await vault.deleteVault(testVaultId);
  });

  it('tests genuine simultaneous concurrent passphrase rotation attempts with full invariant verification', async () => {
    const passphrase = 'Passphrase123!';
    const originalPubKey = await vault.createVault(passphrase, testVaultId);
    vault.lockVault();

    const p1 = vault.changePassphrase(passphrase, 'PassA123!', testVaultId);
    const p2 = vault.changePassphrase(passphrase, 'PassB456!', testVaultId);

    const results = await Promise.allSettled([p1, p2]);

    const successes = results.filter(r => r.status === 'fulfilled');
    const rejections = results.filter(r => r.status === 'rejected');

    expect(successes.length).toBe(1);
    expect(rejections.length).toBe(1);
    expect((rejections[0] as PromiseRejectedResult).reason.code).toBe('CONCURRENT_MODIFICATION');

    let winningPass = 'PassA123!';
    let losingPass = 'PassB456!';

    try {
      await vault.unlockVault(winningPass, testVaultId);
    } catch {
      winningPass = 'PassB456!';
      losingPass = 'PassA123!';
      await vault.unlockVault(winningPass, testVaultId);
    }

    expect(vault.getState()).toBe('unlocked');
    expect(winningPass).toBeTruthy();

    // Verify losing passphrase cannot unlock
    vault.lockVault();
    await expect(vault.unlockVault(losingPass, testVaultId)).rejects.toThrow(VaultError);

    // Verify original passphrase cannot unlock
    await expect(vault.unlockVault(passphrase, testVaultId)).rejects.toThrow(VaultError);

    // Verify public key remains identical to original identity public key
    const finalPubKey = await vault.getPublicKey(testVaultId);
    expect(finalPubKey).not.toBeNull();
    expect(Array.from(finalPubKey!)).toEqual(Array.from(originalPubKey));

    // Verify final persisted record passes metadata validation
    const finalRecord = await getVaultRecord(testVaultId);
    expect(finalRecord).not.toBeNull();
    expect(() => validateVaultRecord(finalRecord!)).not.toThrow();

    await vault.deleteVault(testVaultId);
  });

  it('tests genuine simultaneous concurrent vault creation', async () => {
    const passphrase = 'Passphrase123!';
    const results = await Promise.allSettled([
      vault.createVault(passphrase, testVaultId),
      vault.createVault(passphrase, testVaultId),
    ]);

    const successes = results.filter(r => r.status === 'fulfilled');
    const rejections = results.filter(r => r.status === 'rejected');

    expect(successes.length).toBe(1);
    expect(rejections.length).toBe(1);
    expect(rejections[0].status === 'rejected' && (rejections[0].reason as VaultError).code).toBe('VAULT_ALREADY_EXISTS');

    expect(await vault.isVaultInitialized(testVaultId)).toBe(true);
    await vault.unlockVault(passphrase, testVaultId);
    expect(vault.getState()).toBe('unlocked');

    await vault.deleteVault(testVaultId);
  });

  it('asserts persistence confidentiality: contains only encrypted private key and metadata, no plaintext secrets or passphrases', async () => {
    const passphrase = 'SecretPassphrase999!';
    await vault.createVault(passphrase, testVaultId);
    vault.lockVault();

    const record = await getVaultRecord(testVaultId);
    expect(record).not.toBeNull();

    // Verify required cryptographic metadata and encrypted ciphertext are present
    expect(record!.version).toBe(1);
    expect(record!.algorithm).toBe('aes-256-gcm');
    expect(record!.kdf).toBe('pbkdf2-hmac-sha256');
    expect(record!.iterations).toBe(PBKDF2_ITERATIONS);
    expect(record!.salt.length).toBe(SALT_SIZE);
    expect(record!.iv.length).toBe(IV_SIZE);
    expect(record!.publicKey.length).toBe(PUBLIC_KEY_SIZE);
    expect(record!.ciphertext.length).toBeGreaterThan(0);

    // Verify record does NOT contain plaintext private key, passphrase, derived key, or any plaintext secret
    const recordJson = JSON.stringify(record, (_, value) => {
      if (value instanceof Uint8Array) {
        return Array.from(value);
      }
      return value;
    });

    expect(recordJson).not.toContain(passphrase);

    const ciphertext = record!.ciphertext instanceof Uint8Array ? record!.ciphertext : new Uint8Array(record!.ciphertext);
    const saltBytes = record!.salt instanceof Uint8Array ? record!.salt : new Uint8Array(record!.salt);
    const ivBytes = record!.iv instanceof Uint8Array ? record!.iv : new Uint8Array(record!.iv);
    const pubKeyBytes = record!.publicKey instanceof Uint8Array ? record!.publicKey : new Uint8Array(record!.publicKey);

    const decrypted = await decryptPrivateKey(
      ciphertext,
      saltBytes,
      ivBytes,
      pubKeyBytes,
      passphrase,
      record!.iterations
    );
    expect(compareBytes(ciphertext, decrypted)).toBe(false);
    expect(recordJson).not.toContain(Array.from(decrypted).join(','));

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
    await putRecordBad({ ...record!, version: 99 as number });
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

  it('propagates IndexedDB unavailability error on isVaultInitialized when storage is closed or unavailable', async () => {
    const originalIndexedDB = globalThis.indexedDB;
    // @ts-expect-error overriding for test
    delete globalThis.indexedDB;

    try {
      await expect(vault.isVaultInitialized(testVaultId)).rejects.toThrow(VaultError);
    } finally {
      globalThis.indexedDB = originalIndexedDB;
    }
  });
});
