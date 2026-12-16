import { useState, type FormEvent } from 'react';
import type { DashboardUser } from '../types';

interface LoginScreenProps {
  onLoginSuccess: (user: DashboardUser) => void;
}

export function LoginScreen({ onLoginSuccess }: LoginScreenProps) {
  const [username, setUsername] = useState('');
  const [secret, setSecret] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!secret.trim()) {
      setError('Please enter your access key.');
      return;
    }

    setSubmitting(true);
    setError(null);

    try {
      const res = await fetch('/api/auth/login', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: username.trim(), secret }),
      });
      const data = await res.json().catch(() => ({}));

      if (!res.ok) {
        setError(data.error || `Login failed (${res.status})`);
        return;
      }

      setSecret('');
      onLoginSuccess(data.user ?? { username: username.trim() || 'admin', role: 'admin' });
    } catch {
      setError('Cannot reach dashboard server.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen bg-poly-dark text-white flex items-center justify-center p-4">
      <div className="glass-card border border-white/10 rounded-2xl w-full max-w-md p-8 shadow-2xl">
        <div className="flex items-center gap-3 mb-6">
          <div className="w-11 h-11 rounded-xl bg-gradient-to-br from-purple-500 to-blue-500 flex items-center justify-center text-xl">
            🔐
          </div>
          <div>
            <h1 className="text-xl font-bold text-white">Polymarket Bot</h1>
            <p className="text-xs text-gray-400">Restricted 2-User Dashboard Access</p>
          </div>
        </div>

        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label htmlFor="dash-username" className="block text-xs font-medium text-gray-400 mb-1.5">
              Username
            </label>
            <input
              id="dash-username"
              type="text"
              autoComplete="username"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder="e.g. owner (leave blank for legacy token)"
              className="w-full px-3.5 py-2.5 rounded-xl bg-poly-dark/80 border border-white/10 text-white placeholder-gray-600 focus:outline-none focus:border-blue-500/60 text-sm"
            />
          </div>

          <div>
            <label htmlFor="dash-secret" className="block text-xs font-medium text-gray-400 mb-1.5">
              Access Key
            </label>
            <input
              id="dash-secret"
              type="password"
              autoComplete="current-password"
              value={secret}
              onChange={(e) => setSecret(e.target.value)}
              placeholder="Enter your 256-bit access key"
              className="w-full px-3.5 py-2.5 rounded-xl bg-poly-dark/80 border border-white/10 text-white placeholder-gray-600 focus:outline-none focus:border-blue-500/60 text-sm"
            />
          </div>

          {error && (
            <div className="bg-red-500/15 border border-red-500/40 text-red-300 text-xs rounded-lg px-3 py-2">
              ⚠️ {error}
            </div>
          )}

          <button
            type="submit"
            disabled={submitting}
            className="w-full py-2.5 rounded-xl bg-blue-600 hover:bg-blue-500 disabled:opacity-50 font-medium text-sm transition-colors"
          >
            {submitting ? 'Signing in...' : 'Sign In'}
          </button>
        </form>

        <p className="text-[11px] text-gray-500 mt-5 text-center">
          Session stored in an HttpOnly cookie. No secret is placed in the URL.
        </p>
      </div>
    </div>
  );
}
