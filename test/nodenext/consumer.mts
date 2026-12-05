// Every public export must resolve for a `moduleResolution: "nodenext"` consumer (GitHub #1).
// The value exports are pinned by src/encrypt.test.ts ('exports exactly the documented API').
import {
  generateKey,
  encrypt,
  decrypt,
  type EncryptionKey,
  type CryptoKey,
} from 'tosijs-encrypt'

const legacy: CryptoKey = { key: '' } satisfies EncryptionKey
void legacy

const key: EncryptionKey = await generateKey()
const ciphertext: string = await encrypt('x', key)
const plaintext: string = await decrypt(ciphertext, key)
export { plaintext }
