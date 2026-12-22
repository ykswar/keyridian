import { createCipheriv, createDecipheriv, createHash, createHmac, hkdfSync, randomBytes, randomInt, scrypt, timingSafeEqual } from 'node:crypto';

const VERSION = 1;
const WRAPPED = 12 + 32 + 16;

export function seal(key: Buffer, plain: Buffer, aad: string): Buffer {
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(Buffer.from(aad));
  return Buffer.concat([iv, cipher.update(plain), cipher.final(), cipher.getAuthTag()]);
}

export function open(key: Buffer, box: Buffer, aad: string): Buffer {
  const decipher = createDecipheriv('aes-256-gcm', key, box.subarray(0, 12), { authTagLength: 16 });
  decipher.setAAD(Buffer.from(aad));
  decipher.setAuthTag(box.subarray(box.length - 16));
  return Buffer.concat([decipher.update(box.subarray(12, box.length - 16)), decipher.final()]);
}

/**
 * Envelope encryption. Every secret gets its own random data key, and only that
 * key is encrypted with the master key. The context string ties a stored value
 * to its row, so a value copied to another row does not decrypt.
 */
export class Vault {
  #wrapKey: Buffer;
  auditKey: Buffer;

  constructor(masterKey: Buffer) {
    const derive = (label: string) => Buffer.from(hkdfSync('sha256', masterKey, Buffer.alloc(0), `keyridian/${label}`, 32));
    this.#wrapKey = derive('wrap');
    this.auditKey = derive('audit');
  }

  encrypt(plain: string | Buffer, context: string): Buffer {
    const dataKey = randomBytes(32);
    return Buffer.concat([Buffer.from([VERSION]), seal(this.#wrapKey, dataKey, `key:${context}`), seal(dataKey, Buffer.from(plain), context)]);
  }

  decrypt(stored: Buffer, context: string): Buffer {
    if (stored[0] !== VERSION) throw new Error('Unknown vault format.');
    const dataKey = open(this.#wrapKey, stored.subarray(1, 1 + WRAPPED), `key:${context}`);
    return open(dataKey, stored.subarray(1 + WRAPPED), context);
  }
}

export const sha256 = (data: string | Buffer) => createHash('sha256').update(data).digest();
export const hmacHex = (key: Buffer, data: string) => createHmac('sha256', key).update(data).digest('hex');
export const newToken = () => randomBytes(32).toString('base64url');

export function safeEqual(a: string, b: string): boolean {
  return timingSafeEqual(sha256(a), sha256(b));
}

const SCRYPT = { N: 1 << 16, r: 8, p: 1, maxmem: 128 * 1024 * 1024 };

function derivePassword(password: string, salt: Buffer): Promise<Buffer> {
  return new Promise((resolve, reject) =>
    scrypt(password.normalize('NFKC'), salt, 32, SCRYPT, (error, key) => (error ? reject(error) : resolve(key))),
  );
}

export async function hashPassword(password: string): Promise<string> {
  const salt = randomBytes(16);
  return `scrypt$${salt.toString('base64')}$${(await derivePassword(password, salt)).toString('base64')}`;
}

export async function verifyPassword(password: string, stored: string): Promise<boolean> {
  const [, salt, key] = stored.split('$');
  return timingSafeEqual(await derivePassword(password, Buffer.from(salt, 'base64')), Buffer.from(key, 'base64'));
}

const CLASSES = ['ABCDEFGHJKLMNPQRSTUVWXYZ', 'abcdefghijkmnpqrstuvwxyz', '23456789', '-_.+=@%^,'];

/** Random password with every character class. It never contains ':' or a quote, which chpasswd and shells treat specially. */
export function generatePassword(length: number): string {
  const all = CLASSES.join('');
  for (;;) {
    const password = Array.from({ length }, () => all[randomInt(all.length)]).join('');
    // A leading '-' can be read as a command line option.
    if (password[0] !== '-' && CLASSES.every((set) => [...password].some((c) => set.includes(c)))) return password;
  }
}
