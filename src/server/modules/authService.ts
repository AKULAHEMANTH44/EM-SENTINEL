import crypto from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import type { UserRole } from '../../shared/types.js';

export interface AuthenticatedUser {
  id: string;
  username: string;
  email: string;
  role: UserRole;
  createdAt: string;
}

const SESSION_TTL_MS = 24 * 60 * 60 * 1000;

export function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `scrypt:${salt}:${derived}`;
}

export function verifyPassword(password: string, storedHash: string): boolean {
  const parts = storedHash.split(':');
  if (parts.length !== 3 || parts[0] !== 'scrypt') return false;
  const [, salt, originalHex] = parts;
  const derived = crypto.scryptSync(password, salt, 64);
  const original = Buffer.from(originalHex, 'hex');
  if (derived.length !== original.length) return false;
  return crypto.timingSafeEqual(derived, original);
}

export function hashSessionToken(token: string): string {
  return crypto.createHash('sha256').update(token).digest('hex');
}

export class AuthService {
  constructor(private readonly db: DatabaseSync) {}

  getAuthStatus(): {
    needsInitialSetup: boolean;
    envPasscodeConfigured: boolean;
    userCount: number;
  } {
    const row = this.db.prepare('SELECT COUNT(*) as c FROM users').get() as { c: number };
    const envPasscodeConfigured = Boolean(
      process.env.EM_SENTINEL_ADMIN_PASSCODE && process.env.EM_SENTINEL_ADMIN_PASSCODE.trim().length > 0,
    );
    return {
      needsInitialSetup: row.c === 0 && !envPasscodeConfigured,
      envPasscodeConfigured,
      userCount: row.c,
    };
  }

  claimInitialAdmin(username: string, email: string, password: string): { user: AuthenticatedUser; token: string } {
    const status = this.getAuthStatus();
    if (!status.needsInitialSetup) {
      throw new Error('Initial admin setup has already been completed or is managed by server environment configuration.');
    }
    if (password.length < 8) {
      throw new Error('Password must be at least 8 characters long.');
    }

    const id = `USR-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const now = new Date().toISOString();
    const passwordHash = hashPassword(password);

    this.db
      .prepare(
        `INSERT INTO users (id, username, email, role, password_hash, created_at, last_login_at)
         VALUES (?, ?, ?, 'admin', ?, ?, ?)`,
      )
      .run(id, username.trim(), email.trim(), passwordHash, now, now);

    const token = this.createSession(id);
    return {
      user: { id, username: username.trim(), email: email.trim(), role: 'admin', createdAt: now },
      token,
    };
  }

  login(usernameOrEmail: string, password: string): { user: AuthenticatedUser; token: string } | null {
    const envPasscode = process.env.EM_SENTINEL_ADMIN_PASSCODE?.trim();
    if (envPasscode && safeEqualString(password, envPasscode)) {
      let existing = this.db
        .prepare("SELECT * FROM users WHERE role = 'admin' LIMIT 1")
        .get() as Record<string, unknown> | undefined;
      if (!existing) {
        const cleanIdent = usernameOrEmail.trim().toLowerCase();
        if (cleanIdent !== 'sentinel-admin' && cleanIdent !== 'admin' && cleanIdent !== 'admin@localhost') {
          return null;
        }
        const id = `USR-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
        const now = new Date().toISOString();
        this.db
          .prepare(
            `INSERT INTO users (id, username, email, role, password_hash, created_at, last_login_at)
             VALUES (?, ?, ?, 'admin', ?, ?, ?)`,
          )
          .run(id, 'sentinel-admin', 'admin@localhost', hashPassword(envPasscode), now, now);
        existing = this.db.prepare('SELECT * FROM users WHERE id = ?').get(id) as Record<string, unknown>;
      } else {
        const cleanIdent = usernameOrEmail.trim().toLowerCase();
        const existingUser = String(existing.username).toLowerCase();
        const existingEmail = String(existing.email).toLowerCase();
        if (
          cleanIdent !== existingUser &&
          cleanIdent !== existingEmail &&
          cleanIdent !== 'admin' &&
          cleanIdent !== 'sentinel-admin'
        ) {
          return null;
        }
      }
      const user = mapUser(existing);
      const token = this.createSession(user.id);
      return { user, token };
    }

    const row = this.db
      .prepare('SELECT * FROM users WHERE LOWER(username) = LOWER(?) OR LOWER(email) = LOWER(?) LIMIT 1')
      .get(usernameOrEmail.trim(), usernameOrEmail.trim()) as Record<string, unknown> | undefined;

    if (!row) return null;
    if (!verifyPassword(password, String(row.password_hash))) return null;

    const now = new Date().toISOString();
    this.db.prepare('UPDATE users SET last_login_at = ? WHERE id = ?').run(now, String(row.id));

    const user = mapUser(row);
    const token = this.createSession(user.id);
    return { user, token };
  }

  createOperatorUser(username: string, email: string, password: string, role: UserRole): AuthenticatedUser {
    if (password.length < 8) {
      throw new Error('Password must be at least 8 characters long.');
    }
    const id = `USR-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO users (id, username, email, role, password_hash, created_at, last_login_at)
         VALUES (?, ?, ?, ?, ?, ?, NULL)`,
      )
      .run(id, username.trim(), email.trim(), role, hashPassword(password), now);
    return { id, username: username.trim(), email: email.trim(), role, createdAt: now };
  }

  authenticateBearerToken(authHeader: string | undefined): AuthenticatedUser | null {
    if (!authHeader || !authHeader.startsWith('Bearer ')) return null;
    const rawToken = authHeader.slice(7).trim();
    if (!rawToken) return null;

    const tokenHash = hashSessionToken(rawToken);
    const row = this.db
      .prepare(
        `SELECT u.id, u.username, u.email, u.role, u.created_at, s.expires_at
         FROM sessions s
         JOIN users u ON u.id = s.user_id
         WHERE s.token_hash = ?`,
      )
      .get(tokenHash) as Record<string, unknown> | undefined;

    if (!row) return null;
    if (new Date(String(row.expires_at)).getTime() <= Date.now()) {
      this.db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(tokenHash);
      return null;
    }

    return mapUser(row);
  }

  revokeBearerToken(authHeader: string | undefined): void {
    if (!authHeader || !authHeader.startsWith('Bearer ')) return;
    const rawToken = authHeader.slice(7).trim();
    if (!rawToken) return;
    this.db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(hashSessionToken(rawToken));
  }

  listUsers(): AuthenticatedUser[] {
    const rows = this.db
      .prepare('SELECT id, username, email, role, created_at FROM users ORDER BY created_at ASC')
      .all() as Array<Record<string, unknown>>;
    return rows.map(mapUser);
  }

  private createSession(userId: string): string {
    const rawToken = crypto.randomBytes(32).toString('hex');
    const tokenHash = hashSessionToken(rawToken);
    const now = new Date();
    const expiresAt = new Date(now.getTime() + SESSION_TTL_MS).toISOString();

    this.db
      .prepare('INSERT INTO sessions (token_hash, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)')
      .run(tokenHash, userId, expiresAt, now.toISOString());

    return rawToken;
  }
}

function safeEqualString(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function mapUser(r: Record<string, unknown>): AuthenticatedUser {
  return {
    id: String(r.id),
    username: String(r.username),
    email: String(r.email),
    role: r.role as UserRole,
    createdAt: String(r.created_at),
  };
}
