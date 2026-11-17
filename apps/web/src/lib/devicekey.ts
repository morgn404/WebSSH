// "Keep me unlocked on this device": the vault key is kept in this browser's
// IndexedDB so a reload doesn't ask for the master password. It's stored as a
// non-extractable WebCrypto key: pages on this origin can use it to decrypt,
// but nothing (no script, no export) can read the key bytes out. Locking,
// signing out, or turning the option off deletes it.

const DB = 'webssh'
const STORE = 'device-keys'

function db(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB, 1)
    req.onupgradeneeded = () => req.result.createObjectStore(STORE)
    req.onsuccess = () => resolve(req.result)
    req.onerror = () => reject(req.error)
  })
}

async function tx<T>(mode: IDBTransactionMode, f: (s: IDBObjectStore) => IDBRequest<T>): Promise<T> {
  const d = await db()
  try {
    return await new Promise<T>((resolve, reject) => {
      const r = f(d.transaction(STORE, mode).objectStore(STORE))
      r.onsuccess = () => resolve(r.result)
      r.onerror = () => reject(r.error)
    })
  } finally {
    d.close()
  }
}

export async function saveDeviceKey(userId: string, key: CryptoKey) {
  if (key.extractable) return // never store a key whose bytes could be read back
  await tx('readwrite', (s) => s.put(key, userId)).catch(() => {})
}

export async function loadDeviceKey(userId: string): Promise<CryptoKey | null> {
  try {
    const k = await tx<CryptoKey | undefined>('readonly', (s) => s.get(userId))
    return k instanceof CryptoKey ? k : null
  } catch {
    return null
  }
}

export async function forgetDeviceKeys() {
  await tx('readwrite', (s) => s.clear()).catch(() => {})
}
