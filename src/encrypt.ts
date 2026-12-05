/**
 * @file Key generation and encryption/decryption of strings and bytes with AES-256-GCM,
 * using only the Web Crypto API. All functions are asynchronous; the cipher runs off the
 * calling thread, while the string API's UTF-8 and base64 conversion stay on it (roughly
 * 0.1–0.3 s per 50 MB). The bytes API does neither.
 *
 * Ciphertext format (version 1, written since 2.0.0):
 *
 *   bytes:   "TJSE" ‖ 0x01 ‖ IV (12 bytes) ‖ AES-GCM ciphertext ‖ tag (16 bytes)
 *   strings: base64 of the bytes form, whose plaintext is the string's UTF-8 encoding
 *
 * So a stored value can move between the two encodings without being re-encrypted, and
 * there is one format to version, not two. The string functions are built on the byte ones
 * to keep it that way.
 *
 * The 5-byte header (magic + format version) is authenticated as AES-GCM associated data, so
 * it can't be stripped or swapped without decryption failing. Every ciphertext starts with
 * the base64 text "VEpTRQ". Input without the header, including all data written by 1.x
 * (unversioned, version 0), is refused with an "Unsupported format" error; it is not decrypted.
 *
 * AES-256 is considered safe against known quantum attacks: Grover's algorithm halves its
 * effective strength to about 128 bits. The quantum risk lies in how keys are exchanged
 * (RSA/ECDH key wrapping), which is outside what this library does today.
 */

/**
 * An interface representing an encryption key.
 */
export interface EncryptionKey {
  /** The base64-encoded AES-256 key (32 bytes once decoded). */
  key: string
}

/**
 * @deprecated Use EncryptionKey instead. This alias exists for backward compatibility.
 */
export type CryptoKey = EncryptionKey

/** AES-256 key length in bytes. Nothing else is accepted. */
const KEY_BYTES = 32

/** AES-GCM IV length in bytes. */
const IV_BYTES = 12

/** Marks a tosijs-encrypt ciphertext: ASCII "TJSE". */
const MAGIC = [0x54, 0x4a, 0x53, 0x45] as const

/** The format this version writes and reads. Version 0 is 1.x's unversioned format. */
const FORMAT_VERSION = 1

/** MAGIC ‖ FORMAT_VERSION: prefixed to every ciphertext and authenticated as associated data. */
const HEADER = Uint8Array.of(...MAGIC, FORMAT_VERSION)

/** AES-GCM authentication tag length in bytes: ciphertext is always plaintext + this. */
const TAG_BYTES = 16

const UNSUPPORTED_FORMAT =
  "Unsupported format: no tosijs-encrypt header (data written by 1.x has none and can't be read)."

const DETACHED_DATA = 'Invalid data: its buffer is detached.'

/**
 * Bytes per chunk when base64-encoding: large enough to be fast, small enough for
 * String.fromCharCode's argument limit on any stack, and a multiple of 3, so each chunk
 * encodes on its own with no padding and the chunks simply concatenate.
 */
const BASE64_CHUNK = 0x7ffe

/**
 * %TypedArray%.prototype[Symbol.toStringTag]'s getter: reads a typed array's internal name.
 * Unlike `instanceof` it works across realms (jsdom, iframes, node:vm), and unlike
 * Object.prototype.toString it can't be fooled by an own Symbol.toStringTag or a Proxy.
 */
const typedArrayName = Object.getOwnPropertyDescriptor(
  Object.getPrototypeOf(Uint8Array.prototype),
  Symbol.toStringTag
)!.get!

const tagOf = (value: unknown) => Object.prototype.toString.call(value)

/**
 * Whether a buffer is detached. ArrayBuffer.prototype.detached is recent (Safari 17.4,
 * Chrome 114, Firefox 122), but constructing a view over a detached buffer has thrown a
 * TypeError since ES2015, on every engine.
 */
function isDetached(buffer: ArrayBufferLike): boolean {
  try {
    new Uint8Array(buffer, 0, 0)
    return false
  } catch {
    return true
  }
}

/**
 * Converts a Base64 string to bytes.
 * @param base64String The Base64 encoded string.
 * @returns The decoded bytes.
 */
function base64ToBytes(base64String: string): Uint8Array<ArrayBuffer> {
  const binaryString = atob(base64String)
  const bytes = new Uint8Array(binaryString.length)
  for (let i = 0; i < binaryString.length; i++) {
    bytes[i] = binaryString.charCodeAt(i)
  }
  return bytes
}

/**
 * Converts bytes to a Base64 string.
 * @param buffer The bytes to encode.
 * @returns The resulting Base64 string.
 */
function bytesToBase64(buffer: ArrayBuffer | Uint8Array): string {
  const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer)
  // Chunked: one string append per byte is 13–16x slower on large payloads. Each chunk is
  // base64'd separately, so no binary string the size of the payload is ever built: past
  // about 400 MB, Node's btoa aborts the process instead of throwing, while join() throws
  // a catchable RangeError.
  const parts: string[] = []
  for (let i = 0; i < bytes.length; i += BASE64_CHUNK) {
    // apply, not spread: spreading a typed array iterates it, 4–5x slower
    const chunk = bytes.subarray(i, i + BASE64_CHUNK) as unknown as number[]
    parts.push(btoa(String.fromCharCode.apply(null, chunk)))
  }
  return parts.join('')
}

/**
 * Decodes and validates an EncryptionKey's raw bytes.
 * Throws a descriptive error (it reveals nothing secret) rather than the generic one, so a
 * caller passing the wrong kind of key can tell why it failed.
 */
function keyBytes(encryptionKey: EncryptionKey): Uint8Array<ArrayBuffer> {
  if (typeof encryptionKey?.key !== 'string') {
    throw new Error('Invalid key: expected { key: string }.')
  }
  let bytes: Uint8Array<ArrayBuffer>
  try {
    bytes = base64ToBytes(encryptionKey.key)
  } catch {
    throw new Error('Invalid key: not valid base64.')
  }
  if (bytes.length !== KEY_BYTES) {
    throw new Error(
      `Invalid key: expected ${KEY_BYTES} bytes (AES-256), got ${bytes.length}.`
    )
  }
  return bytes
}

/**
 * Checks a byte argument and returns bytes Web Crypto accepts.
 * Any Uint8Array from any realm passes, including Node's Buffer (a Uint8Array subclass).
 */
function byteData(data: Uint8Array): Uint8Array<ArrayBuffer> {
  if (typedArrayName.call(data) !== 'Uint8Array') {
    throw new Error('Invalid data: expected a Uint8Array.')
  }
  const buffer = data.buffer
  // A detached view reads as empty (byteLength 0): refuse it rather than encrypt nothing.
  if (data.byteLength === 0 && isDetached(buffer)) throw new Error(DETACHED_DATA)
  // Web Crypto refuses views of a SharedArrayBuffer (WebAssembly threads) or a resizable
  // ArrayBuffer, so copy those. `new Uint8Array(view)` always copies into a fresh, plain,
  // fixed-length buffer; `slice()` doesn't on a Buffer, where it shares memory.
  const plain = tagOf(buffer) === '[object ArrayBuffer]' && !(buffer as ArrayBuffer).resizable
  return plain ? (data as Uint8Array<ArrayBuffer>) : new Uint8Array(data)
}

/**
 * Catches bytes passed to a string function. encrypt() would otherwise coerce them to text
 * ("255,216,255", "[object Blob]") and lose them, and decrypt() would blame 1.x.
 * Other values keep 2.0's behavior.
 */
function checkText(value: unknown): void {
  if (typeof value === 'string') return
  const tag = tagOf(value)
  if (
    ArrayBuffer.isView(value) ||
    tag === '[object ArrayBuffer]' ||
    tag === '[object SharedArrayBuffer]' ||
    tag === '[object Blob]' ||
    tag === '[object File]'
  ) {
    throw new Error('Invalid data: expected a string (use encryptBytes/decryptBytes for bytes).')
  }
}

/**
 * Base64-decodes a string ciphertext. Input that isn't base64 can't be a ciphertext.
 */
function base64Ciphertext(ciphertextBase64: string): Uint8Array<ArrayBuffer> {
  try {
    return base64ToBytes(ciphertextBase64)
  } catch {
    throw new Error(UNSUPPORTED_FORMAT)
  }
}

/**
 * Checks a byte ciphertext's header. Throws "Unsupported format" for anything that isn't a
 * version this library reads: 1.x data, another format version, or not ours at all.
 * The header is public structure, so naming the problem reveals nothing about key or content.
 */
function checkHeader(bytes: Uint8Array): void {
  if (bytes.length < HEADER.length || MAGIC.some((byte, i) => bytes[i] !== byte)) {
    throw new Error(UNSUPPORTED_FORMAT)
  }
  const version = bytes[MAGIC.length]
  if (version !== FORMAT_VERSION) {
    throw new Error(
      `Unsupported format: version ${version} (this tosijs-encrypt reads version ${FORMAT_VERSION}).`
    )
  }
}

/**
 * Imports raw key bytes as a non-extractable AES-GCM key for a single usage.
 */
function importKey(
  bytes: Uint8Array<ArrayBuffer>,
  usage: 'encrypt' | 'decrypt'
): Promise<globalThis.CryptoKey> {
  return crypto.subtle.importKey('raw', bytes, { name: 'AES-GCM' }, false, [usage])
}

/**
 * Generates a new cryptographically secure AES-256-GCM key.
 * @returns A promise that resolves to an EncryptionKey object containing the base64-encoded key.
 */
export async function generateKey(): Promise<EncryptionKey> {
  try {
    const key = await crypto.subtle.generateKey(
      { name: 'AES-GCM', length: KEY_BYTES * 8 },
      true, // exportable: the caller stores the key as base64
      ['encrypt', 'decrypt']
    )
    const exportedKey = await crypto.subtle.exportKey('raw', key)
    return { key: bytesToBase64(exportedKey) }
  } catch {
    throw new Error('Failed to generate cryptographic key.')
  }
}

/**
 * Encrypts bytes under an already-validated key.
 * Returns header ‖ IV ‖ ciphertext (GCM's 16-byte auth tag is at the ciphertext's end), in a
 * buffer of exactly that size.
 */
async function seal(
  plaintext: Uint8Array<ArrayBuffer>,
  rawKey: Uint8Array<ArrayBuffer>
): Promise<Uint8Array<ArrayBuffer>> {
  const length = plaintext.byteLength
  const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES))
  let ciphertext: ArrayBuffer
  try {
    const key = await importKey(rawKey, 'encrypt')
    ciphertext = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData: HEADER },
      key,
      plaintext
    )
  } catch {
    throw new Error('Failed to encrypt the message.')
  }
  // Web Crypto reads the plaintext only now, after the key import. A buffer detached in the
  // meantime (transfer(), postMessage) reads as empty: refuse rather than seal nothing.
  if (ciphertext.byteLength !== length + TAG_BYTES) throw new Error(DETACHED_DATA)

  const combined = new Uint8Array(HEADER.length + IV_BYTES + ciphertext.byteLength)
  combined.set(HEADER, 0)
  combined.set(iv, HEADER.length)
  combined.set(new Uint8Array(ciphertext), HEADER.length + IV_BYTES)
  return combined
}

/**
 * Checks the header, then decrypts header ‖ IV ‖ ciphertext under an already-validated key.
 */
async function open(
  combined: Uint8Array<ArrayBuffer>,
  rawKey: Uint8Array<ArrayBuffer>
): Promise<ArrayBuffer> {
  checkHeader(combined)
  try {
    const iv = combined.subarray(HEADER.length, HEADER.length + IV_BYTES)
    const ciphertext = combined.subarray(HEADER.length + IV_BYTES)

    const key = await importKey(rawKey, 'decrypt')
    return await crypto.subtle.decrypt(
      // HEADER, not the caller's bytes: checkHeader proved they're equal, and the caller's
      // memory could change during the await, swapping in another version's header.
      { name: 'AES-GCM', iv, additionalData: HEADER },
      key,
      ciphertext
    )
  } catch {
    throw new Error('Failed to decrypt the message. Check the key.')
  }
}

/**
 * Encrypts a plaintext string using a provided EncryptionKey.
 * A fresh random IV is generated for each encryption.
 * @param plaintext The string to encrypt (as UTF-8).
 * @param encryptionKey The EncryptionKey object containing the base64-encoded key.
 * @returns A promise that resolves to the base64-encoded ciphertext: exactly base64 of what
 *   encryptBytes() returns for the string's UTF-8 bytes.
 * @throws "Invalid key: …" if the key is malformed; "Invalid data: …" if plaintext is bytes
 *   (a typed array, ArrayBuffer or Blob: use encryptBytes); otherwise a generic error.
 */
export async function encrypt(
  plaintext: string,
  encryptionKey: EncryptionKey
): Promise<string> {
  const rawKey = keyBytes(encryptionKey)
  checkText(plaintext)
  return bytesToBase64(await seal(new TextEncoder().encode(plaintext), rawKey))
}

/**
 * Decrypts a base64-encoded ciphertext string using a provided EncryptionKey.
 * @param ciphertextBase64 The base64-encoded ciphertext, as returned by encrypt() (or base64
 *   of what encryptBytes() returned).
 * @param encryptionKey The EncryptionKey object containing the base64-encoded key.
 * @returns A promise that resolves to the decrypted plaintext string.
 * @throws "Invalid key: …" if the key is malformed; "Invalid data: …" if the input is bytes
 *   (use decryptBytes); "Unsupported format: …" if the input
 *   isn't a ciphertext this version reads (including data written by 1.x); otherwise a
 *   generic error if it is truncated, tampered with, or was encrypted with a different key.
 */
export async function decrypt(
  ciphertextBase64: string,
  encryptionKey: EncryptionKey
): Promise<string> {
  const rawKey = keyBytes(encryptionKey)
  checkText(ciphertextBase64)
  return new TextDecoder().decode(await open(base64Ciphertext(ciphertextBase64), rawKey))
}

/**
 * Encrypts bytes using a provided EncryptionKey, without base64: for files, images and
 * archives. A fresh random IV is generated for each encryption.
 * @param data The bytes to encrypt. Any Uint8Array, including a view into a larger buffer
 *   and a Node Buffer; only the view's bytes are encrypted. Don't modify or transfer it
 *   until the promise settles: it is read after the key import.
 * @param encryptionKey The EncryptionKey object containing the base64-encoded key.
 * @returns A promise that resolves to header ‖ IV ‖ ciphertext, 33 bytes longer than the
 *   input, in a buffer of exactly that size (so storing it doesn't store anything else).
 * @throws "Invalid key: …" if the key is malformed; "Invalid data: …" if data isn't a
 *   Uint8Array or its buffer is (or becomes) detached; otherwise a generic error.
 */
export async function encryptBytes(
  data: Uint8Array,
  encryptionKey: EncryptionKey
): Promise<Uint8Array<ArrayBuffer>> {
  const rawKey = keyBytes(encryptionKey)
  return seal(byteData(data), rawKey)
}

/**
 * Decrypts bytes returned by encryptBytes() (or base64-decoded from encrypt()).
 * @param data The byte ciphertext. Any Uint8Array, including a view into a larger buffer.
 *   Don't modify or transfer it until the promise settles.
 * @param encryptionKey The EncryptionKey object containing the base64-encoded key.
 * @returns A promise that resolves to the original bytes, in a buffer of exactly that size.
 * @throws "Invalid key: …" if the key is malformed; "Invalid data: …" if data isn't a
 *   Uint8Array; "Unsupported format: …" if it isn't a ciphertext this version reads;
 *   otherwise a generic error if it is truncated, tampered with, or was encrypted with a
 *   different key.
 */
export async function decryptBytes(
  data: Uint8Array,
  encryptionKey: EncryptionKey
): Promise<Uint8Array<ArrayBuffer>> {
  const rawKey = keyBytes(encryptionKey)
  return new Uint8Array(await open(byteData(data), rawKey))
}
