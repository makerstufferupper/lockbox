import { useState, type FormEvent } from "react";
import { Lock, ShieldCheck } from "lucide-react";
import { api } from "../api";
import type { ThemePreference } from "../theme";
import { ThemeToggle } from "./ThemeToggle";

interface UnlockScreenProps {
  initialized: boolean;
  themePreference: ThemePreference;
  onThemeChange: (next: ThemePreference) => void;
  onUnlocked: () => Promise<void>;
}

export function UnlockScreen({
  initialized,
  themePreference,
  onThemeChange,
  onUnlocked,
}: UnlockScreenProps) {
  const [passphrase, setPassphrase] = useState("");
  const [confirm, setConfirm] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    if (!initialized && passphrase !== confirm) {
      setError("Passphrases do not match");
      return;
    }
    if (!initialized && passphrase.length < 8) {
      setError("Master passphrase must be at least 8 characters");
      return;
    }
    setBusy(true);
    try {
      if (initialized) {
        await api.unlockVault(passphrase);
      } else {
        await api.initVault(passphrase);
      }
      await onUnlocked();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to unlock vault");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="min-h-screen flex items-center justify-center bg-neutral-50 dark:bg-neutral-950 p-6 relative transition-colors">
      <div className="absolute top-5 right-5">
        <ThemeToggle preference={themePreference} onChange={onThemeChange} />
      </div>

      <div className="w-full max-w-md bg-white dark:bg-neutral-900 border border-neutral-200 dark:border-neutral-800 rounded-3xl p-8 shadow-lg dark:shadow-2xl">
        <div className="flex flex-col items-center text-center mb-6">
          <div className="w-14 h-14 rounded-2xl bg-blue-50 dark:bg-blue-300/15 border border-blue-200 dark:border-blue-300/30 flex items-center justify-center mb-4">
            {initialized ? (
              <Lock className="w-7 h-7 text-blue-600 dark:text-blue-300" />
            ) : (
              <ShieldCheck className="w-7 h-7 text-blue-600 dark:text-blue-300" />
            )}
          </div>
          <h1 className="text-2xl font-semibold text-neutral-900 dark:text-neutral-100">
            {initialized ? "Unlock Lockbox" : "Initialize Lockbox Vault"}
          </h1>
          <p className="text-sm text-neutral-500 dark:text-neutral-400 mt-2">
            {initialized
              ? "Enter your master passphrase to decrypt the vault in memory."
              : "Choose a strong master passphrase. Secrets are encrypted with Argon2id + AES-256-GCM and never exposed to AI agents."}
          </p>
        </div>

        <form onSubmit={(e) => void handleSubmit(e)} className="space-y-4">
          <div>
            <label className="block text-xs font-medium text-neutral-600 dark:text-neutral-300 mb-1.5">
              Master Passphrase
            </label>
            <input
              type="password"
              value={passphrase}
              onChange={(e) => setPassphrase(e.target.value)}
              placeholder="At least 8 characters"
              autoFocus
              required
              className="w-full px-3.5 py-2.5 rounded-xl bg-neutral-50 dark:bg-neutral-950 border border-neutral-300 dark:border-neutral-700 text-neutral-900 dark:text-neutral-100 text-sm focus:outline-none focus:border-blue-600 dark:focus:border-blue-300"
            />
          </div>

          {!initialized && (
            <div>
              <label className="block text-xs font-medium text-neutral-600 dark:text-neutral-300 mb-1.5">
                Confirm Master Passphrase
              </label>
              <input
                type="password"
                value={confirm}
                onChange={(e) => setConfirm(e.target.value)}
                placeholder="Re-enter passphrase"
                required
                className="w-full px-3.5 py-2.5 rounded-xl bg-neutral-50 dark:bg-neutral-950 border border-neutral-300 dark:border-neutral-700 text-neutral-900 dark:text-neutral-100 text-sm focus:outline-none focus:border-blue-600 dark:focus:border-blue-300"
              />
            </div>
          )}

          {error && (
            <div className="p-3 rounded-xl bg-red-50 dark:bg-red-300/15 border border-red-200 dark:border-red-300/30 text-xs text-red-700 dark:text-red-300">
              {error}
            </div>
          )}

          <button
            type="submit"
            disabled={busy}
            className="w-full py-2.5 rounded-full bg-blue-600 hover:bg-blue-700 dark:bg-blue-300 dark:hover:bg-blue-200 disabled:opacity-50 text-white dark:text-blue-950 font-semibold text-sm transition cursor-pointer"
          >
            {busy
              ? "Deriving key (Argon2id)..."
              : initialized
                ? "Unlock Vault"
                : "Create Encrypted Vault"}
          </button>
        </form>
      </div>
    </div>
  );
}
