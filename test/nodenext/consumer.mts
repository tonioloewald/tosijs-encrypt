// Every public export must resolve for a `moduleResolution: "nodenext"` consumer (GitHub #1).
import { generateKey, encrypt, decrypt, type EncryptionKey } from 'tosijs-encrypt'

const key: EncryptionKey = await generateKey()
const ciphertext: string = await encrypt('x', key)
const plaintext: string = await decrypt(ciphertext, key)
export { plaintext }
