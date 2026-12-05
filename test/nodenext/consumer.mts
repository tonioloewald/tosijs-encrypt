// Every public export must resolve for a `moduleResolution: "nodenext"` consumer (GitHub #1).
// The value exports are pinned by src/encrypt.test.ts ('exports exactly the documented API').
import {
  generateKey,
  encrypt,
  decrypt,
  encryptBytes,
  decryptBytes,
  type EncryptionKey,
  type CryptoKey,
} from 'tosijs-encrypt'

const legacy: CryptoKey = { key: '' } satisfies EncryptionKey
void legacy

const key: EncryptionKey = await generateKey()
const ciphertext: string = await encrypt('x', key)
const plaintext: string = await decrypt(ciphertext, key)

// Byte results are Uint8Array<ArrayBuffer>, so they go straight into a Blob or Web Crypto
// (a Uint8Array<ArrayBufferLike> doesn't, under TypeScript 5.9+'s DOM types).
const sealed = await encryptBytes(new Uint8Array(4), key)
const opened = await decryptBytes(sealed, key)
const blob = new Blob([sealed, opened], { type: 'application/octet-stream' })
const digest = await crypto.subtle.digest('SHA-256', opened)
export { plaintext, blob, digest }
