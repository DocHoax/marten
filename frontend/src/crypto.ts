export const PublicKeySize = 32;
export const SignatureSize = 64;
export const NonceSize = 32;
export const RegisterDomainSeparator = "marten-register-v1";
export const AuthDomainSeparator = "marten-auth-v1";

/**
 * Validates that the provided Ed25519 public key is exactly 32 bytes.
 */
export function validatePublicKey(pubKey: Uint8Array): void {
  if (!(pubKey instanceof Uint8Array) || pubKey.length !== PublicKeySize) {
    throw new Error(`Invalid public key length: got ${pubKey?.length}, expected ${PublicKeySize}`);
  }
}

/**
 * Validates that the provided Ed25519 private key/seed is exactly 32 bytes.
 * NOTE: Secret key material must never be logged, persisted, or transmitted.
 */
export function validatePrivateKey(privateKey: Uint8Array): void {
  if (!(privateKey instanceof Uint8Array) || privateKey.length !== PublicKeySize) {
    throw new Error(`Invalid private key length: got ${privateKey?.length}, expected ${PublicKeySize}`);
  }
}

/**
 * Validates that the provided Ed25519 signature is exactly 64 bytes.
 */
export function validateSignature(sig: Uint8Array): void {
  if (!(sig instanceof Uint8Array) || sig.length !== SignatureSize) {
    throw new Error(`Invalid signature length: got ${sig?.length}, expected ${SignatureSize}`);
  }
}

/**
 * Compares two byte slices for equality.
 * NOTE: JavaScript and V8 runtimes cannot guarantee strict constant-time execution across
 * all optimization passes and CPU architectures. This is an ordinary equality comparison
 * and should not be relied upon as a strict cryptographic constant-time primitive against side-channel analysis.
 */
export function compareBytes(x: Uint8Array, y: Uint8Array): boolean {
  if (!(x instanceof Uint8Array) || !(y instanceof Uint8Array) || x.length !== y.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < x.length; i++) {
    diff |= x[i] ^ y[i];
  }
  return diff === 0;
}

/**
 * Generates a secure Ed25519 keypair using crypto.getRandomValues (never Math.random).
 * Returns secret private key (32 bytes) and public key (32 bytes).
 */
export async function generateKeyPair(): Promise<{ privateKey: Uint8Array; publicKey: Uint8Array }> {
  // Use @noble/ed25519 utils.randomPrivateKey which calls crypto.getRandomValues under the hood
  const ed = await import('@noble/ed25519');
  const privateKey = ed.utils.randomPrivateKey();
  validatePrivateKey(privateKey);
  const publicKey = await ed.getPublicKeyAsync(privateKey);
  validatePublicKey(publicKey);
  return { privateKey, publicKey };
}

/**
 * Derives the Ed25519 public key (32 bytes) from a private key (32 bytes).
 */
export async function getPublicKey(privateKey: Uint8Array): Promise<Uint8Array> {
  validatePrivateKey(privateKey);
  const ed = await import('@noble/ed25519');
  const publicKey = await ed.getPublicKeyAsync(privateKey);
  validatePublicKey(publicKey);
  return publicKey;
}

/**
 * Signs a message/payload with an Ed25519 private key.
 */
export async function sign(payload: Uint8Array, privateKey: Uint8Array): Promise<Uint8Array> {
  validatePrivateKey(privateKey);
  if (!(payload instanceof Uint8Array)) {
    throw new Error('Payload must be a Uint8Array');
  }
  const ed = await import('@noble/ed25519');
  const signature = await ed.signAsync(payload, privateKey);
  validateSignature(signature);
  return signature;
}

/**
 * Verifies an Ed25519 signature against a payload and public key.
 */
export async function verify(signature: Uint8Array, payload: Uint8Array, publicKey: Uint8Array): Promise<boolean> {
  validateSignature(signature);
  validatePublicKey(publicKey);
  if (!(payload instanceof Uint8Array)) {
    throw new Error('Payload must be a Uint8Array');
  }
  const ed = await import('@noble/ed25519');
  return await ed.verifyAsync(signature, payload, publicKey);
}

export function validateDisplayName(displayName: string): boolean {
  if (typeof displayName !== 'string') {
    throw new Error('Display name must be a string');
  }

  // Check for unpaired surrogate code points (invalid UTF-16 / UTF-8 representability)
  for (let i = 0; i < displayName.length; i++) {
    const code = displayName.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      // High surrogate - must be followed by low surrogate
      if (i + 1 >= displayName.length) {
        throw new Error('Display name contains unpaired surrogate code point');
      }
      const nextCode = displayName.charCodeAt(i + 1);
      if (nextCode < 0xdc00 || nextCode > 0xdfff) {
        throw new Error('Display name contains unpaired surrogate code point');
      }
      i++;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      throw new Error('Display name contains unpaired surrogate code point');
    }
  }

  // NFC normalization check: must match backend exactly (no silent auto-normalization)
  const normalized = displayName.normalize('NFC');
  if (normalized !== displayName) {
    throw new Error('Display name must be NFC normalized');
  }

  const encoder = new TextEncoder();
  const nameBytes = encoder.encode(displayName);
  const runes = Array.from(displayName);
  const runeCount = runes.length;

  if (runeCount > 64 || nameBytes.length > 64) {
    throw new Error('Display name exceeds 64 characters or bytes');
  }

  if (runeCount > 0) {
    const first = runes[0];
    const last = runes[runes.length - 1];
    if (isWhitespaceOrControlChar(first) || isZsChar(first) || isControlChar(first)) {
      throw new Error('Display name cannot begin with whitespace or control characters');
    }
    if (isWhitespaceOrControlChar(last) || isZsChar(last) || isControlChar(last)) {
      throw new Error('Display name cannot end with whitespace or control characters');
    }
  }

  for (const char of runes) {
    const code = char.codePointAt(0)!;
    if (code >= 0xd800 && code <= 0xdfff) {
      throw new Error('Display name contains invalid surrogate code point');
    }
    if (isControlChar(code) || isCcChar(code) || isCfChar(code)) {
      throw new Error('Display name contains forbidden control or format characters');
    }
    if (isZsChar(code) && code !== 0x0020) {
      throw new Error('Display name contains forbidden non-ASCII separator whitespace');
    }
    if (isForbiddenZeroWidthOrDirectional(code)) {
      throw new Error('Display name contains forbidden zero-width or directional formatting characters');
    }
    if (code === 0x09 || code === 0x0a || code === 0x0b || code === 0x0c || code === 0x0d) {
      throw new Error('Display name contains forbidden whitespace characters');
    }
  }

  return true;
}

function isWhitespaceOrControlChar(charOrCode: string | number): boolean {
  const code = typeof charOrCode === 'string' ? charOrCode.codePointAt(0)! : charOrCode;
  return code === 0x0020 ||
    code === 0x09 || code === 0x0a || code === 0x0b || code === 0x0c || code === 0x0d ||
    code === 0x0085 || code === 0x00a0 || code === 0x1680 ||
    (code >= 0x2000 && code <= 0x200a) ||
    code === 0x2028 || code === 0x2029 ||
    code === 0x202f || code === 0x205f || code === 0x3000;
}

function isZsChar(charOrCode: string | number): boolean {
  const code = typeof charOrCode === 'string' ? charOrCode.codePointAt(0)! : charOrCode;
  return code === 0x0020 || code === 0x00a0 || code === 0x1680 ||
    (code >= 0x2000 && code <= 0x200a) ||
    code === 0x202f || code === 0x205f || code === 0x3000;
}

function isControlChar(charOrCode: string | number): boolean {
  const code = typeof charOrCode === 'string' ? charOrCode.codePointAt(0)! : charOrCode;
  return (code >= 0x00 && code <= 0x1f) || (code >= 0x7f && code <= 0x9f);
}

function isCcChar(charOrCode: string | number): boolean {
  const code = typeof charOrCode === 'string' ? charOrCode.codePointAt(0)! : charOrCode;
  return code <= 0x1f || (code >= 0x7f && code <= 0x9f);
}

function isCfChar(charOrCode: string | number): boolean {
  const code = typeof charOrCode === 'string' ? charOrCode.codePointAt(0)! : charOrCode;
  return code === 0x00ad ||
    (code >= 0x0600 && code <= 0x0605) || code === 0x061c || code === 0x06dd || code === 0x070f ||
    (code >= 0x0890 && code <= 0x0891) ||
    code === 0x08e2 ||
    code === 0x180e ||
    code === 0x110bd ||
    code === 0x110cd ||
    (code >= 0x200b && code <= 0x200f) ||
    (code >= 0x202a && code <= 0x202e) ||
    (code >= 0x2060 && code <= 0x2064) ||
    code === 0x2066 || code === 0x2067 || code === 0x2068 || code === 0x2069 ||
    (code >= 0x206a && code <= 0x206f) ||
    code === 0xfeff ||
    (code >= 0xfff9 && code <= 0xfffb) ||
    (code >= 0x13430 && code <= 0x1343f) ||
    (code >= 0x1bca0 && code <= 0x1bca3) ||
    (code >= 0x1d173 && code <= 0x1d17a) ||
    code === 0xe0001 ||
    (code >= 0xe0020 && code <= 0xe007f);
}

function isForbiddenZeroWidthOrDirectional(code: number): boolean {
  return code === 0x200b ||
    code === 0x200c ||
    code === 0x200d ||
    code === 0xfeff ||
    code === 0x200e ||
    code === 0x200f ||
    code === 0x202a ||
    code === 0x202b ||
    code === 0x202c ||
    code === 0x202d ||
    code === 0x202e ||
    code === 0x2066 ||
    code === 0x2067 ||
    code === 0x2068 ||
    code === 0x2069;
}

export function serializeRegistrationPayload(nonce: Uint8Array, pubKey: Uint8Array, displayName: string): Uint8Array {
  if (!(nonce instanceof Uint8Array) || nonce.length !== NonceSize) {
    throw new Error(`Invalid nonce length: got ${nonce?.length}, expected ${NonceSize}`);
  }
  validatePublicKey(pubKey);
  validateDisplayName(displayName);

  const encoder = new TextEncoder();
  const domainBytes = encoder.encode(RegisterDomainSeparator);
  const nameBytes = encoder.encode(displayName);

  if (nameBytes.length > 64) {
    throw new Error('Display name exceeds 64 bytes');
  }

  const totalLength = 1 + domainBytes.length + NonceSize + PublicKeySize + 2 + nameBytes.length;
  const buf = new Uint8Array(totalLength);
  let offset = 0;

  buf[offset++] = domainBytes.length;
  buf.set(domainBytes, offset);
  offset += domainBytes.length;

  buf.set(nonce, offset);
  offset += NonceSize;

  buf.set(pubKey, offset);
  offset += PublicKeySize;

  buf[offset++] = (nameBytes.length >> 8) & 0xff;
  buf[offset++] = nameBytes.length & 0xff;

  buf.set(nameBytes, offset);
  return buf;
}

export function serializeAuthPayload(challenge: Uint8Array, pubKey: Uint8Array): Uint8Array {
  if (!(challenge instanceof Uint8Array) || challenge.length !== NonceSize) {
    throw new Error(`Invalid challenge length: got ${challenge?.length}, expected ${NonceSize}`);
  }
  validatePublicKey(pubKey);

  const encoder = new TextEncoder();
  const domainBytes = encoder.encode(AuthDomainSeparator);

  const totalLength = NonceSize + domainBytes.length + PublicKeySize;
  const buf = new Uint8Array(totalLength);
  let offset = 0;

  buf.set(challenge, offset);
  offset += NonceSize;

  buf.set(domainBytes, offset);
  offset += domainBytes.length;

  buf.set(pubKey, offset);
  return buf;
}
