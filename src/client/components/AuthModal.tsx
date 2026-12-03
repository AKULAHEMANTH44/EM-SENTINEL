import { useState, type FormEvent } from 'react';
import { Lock, X } from 'lucide-react';
import { api, setAuthToken, type AuthStatusResponse, type AuthUser } from '../api';
import { StatusNotice } from './ui';

export function AuthModal({
  open,
  authStatus,
  onClose,
  onAuthenticated,
}: {
  open: boolean;
  authStatus: AuthStatusResponse | null;
  onClose: () => void;
  onAuthenticated: (user: AuthUser) => void;
}) {
  const isInitialSetup = Boolean(authStatus?.needsInitialSetup);
  const [username, setUsername] = useState('sentinel-admin');
  const [email, setEmail] = useState('operator@local.domain');
  const [password, setPassword] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  if (!open) return null;

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const result = isInitialSetup
        ? await api.setupAdmin({ username, email, password })
        : await api.login({ username, password });
      setAuthToken(result.token);
      onAuthenticated(result.user);
      setPassword('');
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Authentication failed.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-xs"
      role="dialog"
      aria-modal="true"
      aria-labelledby="auth-modal-title"
    >
      <div className="w-full max-w-md rounded-xl border border-slate-800 bg-[#0F1624] p-6">
        <div className="flex items-start justify-between gap-4">
          <div className="flex items-center gap-2.5">
            <Lock className="h-5 w-5 text-cyan-400" />
            <div>
              <h2 id="auth-modal-title" className="font-display text-lg font-semibold text-slate-100">
                {isInitialSetup ? 'Claim Initial Operator Admin' : 'Operator Sign In'}
              </h2>
              <p className="text-xs text-slate-400">
                {isInitialSetup
                  ? 'First-run local admin setup (scrypt hashed in SQLite)'
                  : 'Authenticate to run assessments and approve actions'}
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-slate-100 focus-visible:outline-2 focus-visible:outline-cyan-400"
            aria-label="Close authentication modal"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="mt-5 space-y-4">
          {error && <StatusNotice kind="error" message={error} />}

          <div>
            <label htmlFor="auth-username" className="block text-xs font-medium text-slate-300">
              {isInitialSetup ? 'Admin Username' : 'Username or Email'}
            </label>
            <input
              id="auth-username"
              type="text"
              required
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              className="mt-1.5 w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-sm text-slate-100 focus:border-cyan-500 focus:outline-none"
            />
          </div>

          {isInitialSetup && (
            <div>
              <label htmlFor="auth-email" className="block text-xs font-medium text-slate-300">
                Operator Email
              </label>
              <input
                id="auth-email"
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                className="mt-1.5 w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-sm text-slate-100 focus:border-cyan-500 focus:outline-none"
              />
            </div>
          )}

          <div>
            <label htmlFor="auth-password" className="block text-xs font-medium text-slate-300">
              Password {isInitialSetup ? '(minimum 8 characters)' : ''}
            </label>
            <input
              id="auth-password"
              type="password"
              required
              minLength={isInitialSetup ? 8 : 1}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="Enter operator password"
              className="mt-1.5 w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-sm text-slate-100 focus:border-cyan-500 focus:outline-none"
            />
          </div>

          <p className="text-xs leading-relaxed text-slate-400">
            Session bearer tokens are held strictly in browser memory and verified server-side.
            No external AI or cloud identity provider is contacted.
          </p>

          <div className="flex items-center justify-end gap-3 pt-2">
            <button
              type="button"
              onClick={onClose}
              className="rounded-lg border border-slate-700 px-4 py-2 text-xs font-medium text-slate-300 hover:bg-slate-800 whitespace-nowrap"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={loading}
              className="rounded-lg bg-cyan-600 px-4 py-2 text-xs font-semibold text-white hover:bg-cyan-500 disabled:opacity-50 whitespace-nowrap"
            >
              {loading
                ? 'Verifying...'
                : isInitialSetup
                  ? 'Create Admin & Sign In'
                  : 'Sign In'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
