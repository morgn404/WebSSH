// Reopen windows after a reload. The open sessions are saved in this
// browser (per account) without any credentials: just which saved host each
// was, its window position, and the gateway's resume token. On the next load,
// sessions still running on the gateway reattach and replay their recent
// output; the rest reconnect to the same saved host.
import type { Target } from './protocol'
import type { Rect } from './workspace'

export interface SavedSession {
  hostId?: string
  /** Without auth: only used to show the window and as a fallback. */
  target: Omit<Target, 'auth' | 'jump'> & { jump?: { host: string; port: number; user: string; label?: string }[] }
  title: string
  color: string
  rect: Rect
  minimized: boolean
  maximized: boolean
  files: boolean
  resume?: string
}

const key = (userId: string) => `webssh.workspace.${userId}`

export function saveWorkspace(userId: string, sessions: SavedSession[]) {
  try {
    if (sessions.length) localStorage.setItem(key(userId), JSON.stringify({ v: 1, at: Date.now(), sessions }))
    else localStorage.removeItem(key(userId))
  } catch {
    // storage full or blocked: nothing to restore next time
  }
}

/** Saved sessions, unless they're more than a day old. */
export function loadWorkspace(userId: string): SavedSession[] {
  try {
    const d = JSON.parse(localStorage.getItem(key(userId)) ?? 'null')
    if (d?.v !== 1 || Date.now() - d.at > 24 * 3600_000) return []
    return Array.isArray(d.sessions) ? d.sessions : []
  } catch {
    return []
  }
}

export function clearSavedWorkspaces() {
  try {
    Object.keys(localStorage).filter((k) => k.startsWith('webssh.workspace.')).forEach((k) => localStorage.removeItem(k))
  } catch {
    // ignore
  }
}

/** A target with its credentials removed, safe to keep in localStorage. */
export function stripTarget(t: Target): SavedSession['target'] {
  const { auth: _a, jump, ...rest } = t
  return { ...rest, jump: jump?.map((j) => ({ host: j.host, port: j.port, user: j.user, label: j.label })) }
}
