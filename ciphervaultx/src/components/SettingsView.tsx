import * as React from "react";
import {
  Check,
  CheckCircle2,
  Copy,
  EyeOff,
  KeyRound,
  Lock,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Trash2,
} from "lucide-react";
import {
  backend,
  type AppGateStatus,
  type AppSettings,
  type IntegrityReport,
  type VaultInfo,
} from "@/lib/api";
import { copySensitiveText } from "@/lib/opsec";
import {
  applyTheme,
  applyUiStyle,
  THEMES,
  UI_STYLES,
  type ThemeId,
  type UiStyleId,
} from "@/lib/themes";
import { applyUiLayout, type UiLayoutId } from "@/lib/uiLayout";
import { cn } from "@/lib/utils";
import { UiLayoutPicker } from "./UiLayoutPicker";
import { Button } from "./ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "./ui/dialog";
import { Input } from "./ui/input";
import { Label } from "./ui/label";
import { Select } from "./ui/select";
import { Separator } from "./ui/separator";
import { Switch } from "./ui/switch";

interface SettingsViewProps {
  theme: ThemeId;
  uiStyle: UiStyleId;
  uiLayout: UiLayoutId;
  settings: AppSettings;
  isMobile: boolean;
  vaults: VaultInfo[];
  gateStatus: AppGateStatus;
  onThemeChange: (theme: ThemeId) => void;
  onUiStyleChange: (style: UiStyleId) => void;
  onUiLayoutChange: (layout: UiLayoutId) => void;
  onUpdateSettings: (patch: Partial<AppSettings>) => Promise<void>;
  onClearRecentVaults: () => Promise<number>;
  onLockAppGate: () => void;
}

export const SettingsView: React.FC<SettingsViewProps> = ({
  theme,
  uiStyle,
  uiLayout,
  settings,
  isMobile,
  vaults,
  gateStatus,
  onThemeChange,
  onUiStyleChange,
  onUiLayoutChange,
  onUpdateSettings,
  onClearRecentVaults,
  onLockAppGate,
}) => {
  const unlockedVaults = vaults.filter((v) => v.unlocked);
  const [selectedVaultId, setSelectedVaultId] = React.useState<string>(
    unlockedVaults[0]?.id ?? ""
  );
  const [verifying, setVerifying] = React.useState(false);
  const [report, setReport] = React.useState<IntegrityReport | null>(null);
  const [verifyError, setVerifyError] = React.useState<string | null>(null);

  const [gatePhrase, setGatePhrase] = React.useState("");
  const [generatedHash, setGeneratedHash] = React.useState<string | null>(null);
  const [generatingHash, setGeneratingHash] = React.useState(false);
  const [hashError, setHashError] = React.useState<string | null>(null);
  const [copiedHash, setCopiedHash] = React.useState(false);

  // Clear Recent Vaults confirmation modal (no window.confirm)
  const [clearModalOpen, setClearModalOpen] = React.useState(false);
  const [clearingRecent, setClearingRecent] = React.useState(false);
  const [opsecNotice, setOpsecNotice] = React.useState<string | null>(null);

  // Custom Argon2id default KDF parameters
  const [kdfMem, setKdfMem] = React.useState(settings.default_kdf_memory_mib);
  const [kdfIter, setKdfIter] = React.useState(settings.default_kdf_iterations);
  const [kdfPar, setKdfPar] = React.useState(settings.default_kdf_parallelism);
  const [kdfSaving, setKdfSaving] = React.useState(false);
  const [kdfError, setKdfError] = React.useState<string | null>(null);
  const [kdfStatus, setKdfStatus] = React.useState<string | null>(null);

  React.useEffect(() => {
    setKdfMem(settings.default_kdf_memory_mib);
    setKdfIter(settings.default_kdf_iterations);
    setKdfPar(settings.default_kdf_parallelism);
  }, [
    settings.default_kdf_memory_mib,
    settings.default_kdf_iterations,
    settings.default_kdf_parallelism,
  ]);

  React.useEffect(() => {
    if (!unlockedVaults.some((v) => v.id === selectedVaultId)) {
      setSelectedVaultId(unlockedVaults[0]?.id ?? "");
    }
  }, [unlockedVaults, selectedVaultId]);

  const handleSelectTheme = (id: ThemeId) => {
    applyTheme(id);
    onThemeChange(id);
  };

  const handleSelectUiStyle = (id: UiStyleId) => {
    applyUiStyle(id);
    onUiStyleChange(id);
  };

  const handleSaveKdfDefaults = async (e: React.FormEvent) => {
    e.preventDefault();
    setKdfError(null);
    setKdfStatus(null);
    const mem = Math.round(kdfMem);
    const iter = Math.round(kdfIter);
    const par = Math.round(kdfPar);
    if (mem < 64 || mem > 2048) {
      setKdfError("Memory must be between 64 MiB (anti-downgrade floor) and 2048 MiB (anti-DoS cap).");
      return;
    }
    if (iter < 2 || iter > 500) {
      setKdfError("Iterations (t) must be between 2 and 500.");
      return;
    }
    if (par < 1 || par > 16) {
      setKdfError("Parallelism (p) must be between 1 and 16.");
      return;
    }
    setKdfSaving(true);
    try {
      await onUpdateSettings({
        default_kdf_memory_mib: mem,
        default_kdf_iterations: iter,
        default_kdf_parallelism: par,
      });
      setKdfStatus(`Saved Argon2id defaults: ${mem} MiB, t=${iter}, p=${par}.`);
    } catch (err) {
      setKdfError(err instanceof Error ? err.message : String(err));
    } finally {
      setKdfSaving(false);
    }
  };

  const handleResetKdfDefaults = async () => {
    const defMem = isMobile ? 64 : 256;
    setKdfMem(defMem);
    setKdfIter(3);
    setKdfPar(1);
    setKdfError(null);
    setKdfStatus(null);
    setKdfSaving(true);
    try {
      await onUpdateSettings({
        default_kdf_memory_mib: defMem,
        default_kdf_iterations: 3,
        default_kdf_parallelism: 1,
      });
      setKdfStatus(`Restored recommended defaults (${defMem} MiB, t=3, p=1).`);
    } catch (err) {
      setKdfError(err instanceof Error ? err.message : String(err));
    } finally {
      setKdfSaving(false);
    }
  };

  const confirmClearRecentVaults = async () => {
    setClearingRecent(true);
    setOpsecNotice(null);
    try {
      const removed = await onClearRecentVaults();
      setClearModalOpen(false);
      setOpsecNotice(
        `Cleared ${removed} recent vault entry(ies) from registry. Encrypted vault folders on disk were not modified.`
      );
    } catch (err) {
      setOpsecNotice(err instanceof Error ? err.message : String(err));
    } finally {
      setClearingRecent(false);
    }
  };

  const handleVerify = async () => {
    if (!selectedVaultId) return;
    setVerifying(true);
    setReport(null);
    setVerifyError(null);
    try {
      const res = await backend.verifyVault(selectedVaultId);
      setReport(res);
    } catch (err) {
      setVerifyError(err instanceof Error ? err.message : String(err));
    } finally {
      setVerifying(false);
    }
  };

  const handleGenerateGateHash = async () => {
    if (gatePhrase.length < 8) {
      setHashError("Access passphrase must be at least 8 characters (12+ recommended).");
      return;
    }
    setGeneratingHash(true);
    setHashError(null);
    setGeneratedHash(null);
    setCopiedHash(false);
    try {
      const hash = await backend.generateAccessGateHash(gatePhrase);
      setGeneratedHash(hash);
      setGatePhrase("");
    } catch (err) {
      setHashError(err instanceof Error ? err.message : String(err));
    } finally {
      setGeneratingHash(false);
    }
  };

  const handleCopyHash = async () => {
    if (!generatedHash) return;
    await copySensitiveText(generatedHash, settings.clipboard_clear_seconds);
    setCopiedHash(true);
    setTimeout(() => setCopiedHash(false), 2000);
  };

  return (
    <div className="mx-auto max-w-3xl space-y-8 overflow-x-hidden p-4 md:p-8">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">Settings, Multi-UI, OPSEC &amp; KDF</h1>
          <p className="mt-1 text-sm text-muted-foreground">
            Independent UI layouts, Stealth Mode, secure wipe defaults, clipboard auto-clear, custom
            Argon2id KDF, themes, and authenticated vault integrity checks.
          </p>
        </div>
        <span className="inline-flex items-center gap-1.5 rounded-full border border-primary/40 bg-primary/10 px-3 py-1 font-mono text-[11px] font-semibold text-primary">
          <ShieldCheck className="h-3.5 w-3.5" />
          v0.6.0 · Synced with CipherOne v1.8.0
        </span>
      </div>

      {/* Multi-UI Structural Layout Picker */}
      <section className="rounded-2xl border border-border bg-card p-5 shadow-sm">
        <UiLayoutPicker
          value={uiLayout}
          onChange={(next) => {
            applyUiLayout(next);
            onUiLayoutChange(next);
          }}
        />
      </section>

      <Separator />

      {/* Stealth Mode & OPSEC Controls */}
      <section className="space-y-4">
        <div className="flex items-center gap-2">
          <EyeOff className="h-5 w-5 text-primary" />
          <div>
            <h2 className="text-base font-medium">Stealth Mode &amp; OPSEC</h2>
            <p className="text-xs text-muted-foreground">
              Minimize metadata exposure on screen, enforce zero-wipe defaults, and auto-clear
              sensitive clipboard copies.
            </p>
          </div>
        </div>

        <div className="space-y-3 rounded-xl border border-border bg-card p-4 shadow-sm">
          <label className="flex items-center justify-between gap-4 rounded-lg border border-border/70 bg-background/60 p-3 text-sm">
            <div>
              <div className="font-medium">Hide Recent Vaults (Stealth Mode)</div>
              <div className="text-xs text-muted-foreground">
                Conceal registered vaults on Dashboard &amp; Sidebar until you tap Reveal.
              </div>
            </div>
            <Switch
              checked={settings.hide_recent_vaults}
              onCheckedChange={(v) => void onUpdateSettings({ hide_recent_vaults: v })}
            />
          </label>

          <label className="flex items-center justify-between gap-4 rounded-lg border border-border/70 bg-background/60 p-3 text-sm">
            <div>
              <div className="font-medium">Mask Full Vault Paths</div>
              <div className="text-xs text-muted-foreground">
                Hide parent OS directories and usernames (shows <code>••••••/VaultName</code>).
              </div>
            </div>
            <Switch
              checked={settings.hide_vault_paths}
              onCheckedChange={(v) => void onUpdateSettings({ hide_vault_paths: v })}
            />
          </label>

          <label className="flex items-center justify-between gap-4 rounded-lg border border-border/70 bg-background/60 p-3 text-sm">
            <div>
              <div className="font-medium">Secure Zero-Wipe Originals (0x00)</div>
              <div className="text-xs text-muted-foreground">
                Default to overwriting source files with <code>0x00</code> + fsync before deleting
                on Move to Vault.
              </div>
            </div>
            <Switch
              checked={settings.secure_wipe_originals}
              onCheckedChange={(v) => void onUpdateSettings({ secure_wipe_originals: v })}
            />
          </label>

          <label className="flex items-center justify-between gap-4 rounded-lg border border-border/70 bg-background/60 p-3 text-sm">
            <div>
              <div className="font-medium">Confirm Before Moving &amp; Erasing Originals</div>
              <div className="text-xs text-muted-foreground">
                Always display a confirmation dialog before deleting source files on Move to Vault.
              </div>
            </div>
            <Switch
              checked={settings.confirm_before_move}
              onCheckedChange={(v) => void onUpdateSettings({ confirm_before_move: v })}
            />
          </label>

          <div className="grid grid-cols-1 gap-3 pt-1 sm:grid-cols-2">
            <div className="space-y-1.5">
              <Label htmlFor="clipboard-clear-select">Auto-Clear Sensitive Clipboard</Label>
              <Select
                id="clipboard-clear-select"
                value={String(settings.clipboard_clear_seconds)}
                onChange={(e) =>
                  void onUpdateSettings({ clipboard_clear_seconds: Number(e.target.value) })
                }
              >
                <option value="0">Disabled</option>
                <option value="15">15 seconds</option>
                <option value="30">30 seconds (Recommended)</option>
                <option value="60">60 seconds</option>
                <option value="120">2 minutes</option>
              </Select>
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="autolock-select">Auto-Lock Inactivity Timeout</Label>
              <Select
                id="autolock-select"
                value={String(settings.auto_lock_minutes)}
                onChange={(e) =>
                  void onUpdateSettings({ auto_lock_minutes: Number(e.target.value) })
                }
              >
                <option value="0">Disabled</option>
                <option value="5">5 minutes</option>
                <option value="10">10 minutes</option>
                <option value="15">15 minutes</option>
                <option value="30">30 minutes</option>
                <option value="60">60 minutes</option>
              </Select>
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3 border-t border-border/70 pt-3">
            <div className="text-xs text-muted-foreground">
              Remove all entries from the recent vaults list (locks open vaults; never deletes
              encrypted folders on disk).
            </div>
            <Button
              type="button"
              variant="outline"
              size="sm"
              className="text-destructive hover:text-destructive"
              onClick={() => setClearModalOpen(true)}
            >
              <Trash2 className="mr-1.5 h-3.5 w-3.5" />
              Clear Recent Vaults List
            </Button>
          </div>

          {opsecNotice && (
            <div className="rounded-lg border border-primary/30 bg-primary/10 px-3 py-2 text-xs text-primary">
              {opsecNotice}
            </div>
          )}
        </div>
      </section>

      <Separator />

      {/* Custom Argon2id KDF Parameters */}
      <section className="space-y-4">
        <div className="flex items-center gap-2">
          <SlidersHorizontal className="h-5 w-5 text-primary" />
          <div>
            <h2 className="text-base font-medium">Custom Argon2id KDF Parameters</h2>
            <p className="text-xs text-muted-foreground">
              Default Argon2id cost parameters for new vaults and standalone <code>.cvxenc</code>{" "}
              encryption. Enforced in Rust against anti-downgrade floors (≥ 64 MiB, t ≥ 2, p ≥ 1)
              and anti-DoS ceilings (≤ 2048 MiB, t ≤ 500, p ≤ 16).
            </p>
          </div>
        </div>

        <form
          onSubmit={(e) => void handleSaveKdfDefaults(e)}
          className="space-y-4 rounded-xl border border-border bg-card p-4 shadow-sm"
          noValidate
        >
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            <div className="space-y-1">
              <Label htmlFor="set-kdf-mem">Memory (MiB, 64–2048)</Label>
              <Input
                id="set-kdf-mem"
                type="number"
                min={64}
                max={2048}
                step={64}
                value={kdfMem}
                onChange={(e) => setKdfMem(Number(e.target.value))}
                disabled={kdfSaving}
              />
            </div>
            <div className="space-y-1">
              <Label htmlFor="set-kdf-iter">Iterations (t, 2–500)</Label>
              <Input
                id="set-kdf-iter"
                type="number"
                min={2}
                max={500}
                value={kdfIter}
                onChange={(e) => setKdfIter(Number(e.target.value))}
                disabled={kdfSaving}
              />
            </div>
            <div className="space-y-1">
              <Label htmlFor="set-kdf-par">Parallelism (p, 1–16)</Label>
              <Input
                id="set-kdf-par"
                type="number"
                min={1}
                max={16}
                value={kdfPar}
                onChange={(e) => setKdfPar(Number(e.target.value))}
                disabled={kdfSaving}
              />
            </div>
          </div>

          {kdfError && (
            <div className="rounded-lg border border-destructive/40 bg-destructive/10 px-3 py-2 text-xs text-destructive">
              {kdfError}
            </div>
          )}
          {kdfStatus && (
            <div className="rounded-lg border border-primary/30 bg-primary/10 px-3 py-2 text-xs text-primary">
              {kdfStatus}
            </div>
          )}

          <div className="flex flex-wrap gap-2">
            <Button type="submit" size="sm" disabled={kdfSaving}>
              {kdfSaving ? "Saving…" : "Save KDF Parameters"}
            </Button>
            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={kdfSaving}
              onClick={() => void handleResetKdfDefaults()}
            >
              Reset Recommended ({isMobile ? "64 MiB" : "256 MiB"})
            </Button>
          </div>
        </form>
      </section>

      <Separator />

      <section className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-medium">Private Access Gate (Personal Build Lock)</h2>
            <p className="mt-1 text-sm text-muted-foreground">
              Lock compiled builds to authorized users via the{" "}
              <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs">
                CVZ_PRIVATE_ACCESS_HASH
              </code>{" "}
              GitHub Actions Secret. Separate multiple hashes with commas to authorize family or
              trusted friends.
            </p>
          </div>
          <div className="flex items-center gap-2">
            <span
              className={cn(
                "inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-medium",
                gateStatus.enabled
                  ? "border-primary/40 bg-primary/10 text-primary"
                  : "border-border bg-muted text-muted-foreground"
              )}
            >
              <ShieldCheck className="h-3.5 w-3.5" />
              {gateStatus.enabled
                ? `Active (${gateStatus.authorized_keys} ${
                    gateStatus.authorized_keys === 1 ? "key" : "keys"
                  })`
                : "Inactive (Open Build)"}
            </span>
            {gateStatus.enabled && (
              <Button variant="outline" size="sm" onClick={onLockAppGate}>
                <Lock className="mr-1.5 h-3.5 w-3.5" />
                Lock App Now
              </Button>
            )}
          </div>
        </div>

        <div className="space-y-3 rounded-xl border border-border bg-card p-4 shadow-sm">
          <div className="text-xs font-medium text-foreground">
            Offline Argon2id Access Hash Generator
          </div>
          <div className="flex flex-wrap items-end gap-3">
            <div className="min-w-[220px] flex-1 space-y-1.5">
              <Label htmlFor="gate-phrase-gen">Access Passphrase (never leaves your device)</Label>
              <Input
                id="gate-phrase-gen"
                type="password"
                value={gatePhrase}
                onChange={(e) => setGatePhrase(e.target.value)}
                placeholder="Enter a strong access passphrase (12+ chars)"
                disabled={generatingHash}
              />
            </div>
            <Button
              onClick={handleGenerateGateHash}
              disabled={generatingHash || gatePhrase.length < 8}
            >
              <KeyRound className="mr-2 h-4 w-4" />
              {generatingHash ? "Hashing…" : "Generate Argon2id Hash"}
            </Button>
          </div>

          {hashError && <p className="text-xs text-destructive">{hashError}</p>}

          {generatedHash && (
            <div className="space-y-2 rounded-md border border-primary/30 bg-background p-3">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-medium text-primary">
                  Ready for GitHub Secret (CVZ_PRIVATE_ACCESS_HASH)
                </span>
                <Button variant="outline" size="sm" onClick={() => void handleCopyHash()}>
                  {copiedHash ? (
                    <>
                      <Check className="mr-1.5 h-3.5 w-3.5" />
                      Copied
                    </>
                  ) : (
                    <>
                      <Copy className="mr-1.5 h-3.5 w-3.5" />
                      Copy Hash
                    </>
                  )}
                </Button>
              </div>
              <code className="block break-all font-mono text-[11px] text-muted-foreground">
                {generatedHash}
              </code>
            </div>
          )}
        </div>
      </section>

      <Separator />

      <section className="space-y-4">
        <div>
          <h2 className="text-base font-medium">Interface Style (Light &amp; Dark)</h2>
          <p className="mt-0.5 text-xs text-muted-foreground">
            Switch the visual language independently from your color theme — works seamlessly in
            both Light and Dark modes.
          </p>
        </div>
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          {UI_STYLES.map((s) => (
            <button
              key={s.id}
              type="button"
              onClick={() => handleSelectUiStyle(s.id)}
              className={cn(
                "rounded-xl border p-3.5 text-left transition-all",
                uiStyle === s.id
                  ? "border-primary bg-accent shadow-sm ring-1 ring-primary/40"
                  : "border-border bg-card hover:border-primary/40 hover:bg-accent/40"
              )}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="text-sm font-semibold">{s.label}</span>
                <span className="inline-block rounded bg-muted px-2 py-0.5 text-[10px] font-medium uppercase tracking-wider text-muted-foreground">
                  {s.badge}
                </span>
              </div>
              <p className="mt-1.5 text-xs text-muted-foreground">{s.description}</p>
            </button>
          ))}
        </div>
      </section>

      <Separator />

      <section className="space-y-4">
        <div>
          <h2 className="text-base font-medium">Themes (Dark &amp; Light)</h2>
          <p className="mt-0.5 text-xs text-muted-foreground">
            Choose from 10 curated dark, OLED, cyber, and daylight themes across Windows, Android,
            and iOS.
          </p>
        </div>
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
          {THEMES.map((t) => (
            <button
              key={t.id}
              type="button"
              onClick={() => handleSelectTheme(t.id)}
              className={cn(
                "rounded-xl border p-3.5 text-left transition-all",
                theme === t.id
                  ? "border-primary bg-accent shadow-sm ring-1 ring-primary/40"
                  : "border-border bg-card hover:border-primary/40 hover:bg-accent/40"
              )}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="text-sm font-semibold">{t.label}</span>
                <div className="flex items-center gap-1">
                  {t.swatches.map((hex, i) => (
                    <span
                      key={`${t.id}-${i}`}
                      className="h-3 w-3 rounded-full border border-border/80"
                      style={{ backgroundColor: hex }}
                    />
                  ))}
                </div>
              </div>
              <div className="mt-1.5 flex items-center justify-between gap-2">
                <span className="text-xs text-muted-foreground">{t.description}</span>
              </div>
              <div className="mt-2">
                <span className="inline-block rounded bg-muted px-1.5 py-0.5 text-[10px] font-medium uppercase tracking-wider text-muted-foreground">
                  {t.mode === "system" ? "Auto" : t.mode}
                </span>
              </div>
            </button>
          ))}
        </div>
      </section>

      <Separator />

      <section className="space-y-4">
        <div>
          <h2 className="text-base font-medium">Full Authenticated Integrity Verification</h2>
          <p className="mt-1 text-sm text-muted-foreground">
            Scans every filename (AES-SIV), directory marker, file header, and STREAM chunk in an
            unlocked vault.
          </p>
        </div>

        {unlockedVaults.length === 0 ? (
          <p className="text-sm text-muted-foreground">
            Unlock a vault first to run integrity verification.
          </p>
        ) : (
          <div className="flex flex-wrap items-end gap-3">
            <div className="min-w-[220px] flex-1 space-y-1.5">
              <Label htmlFor="verify-vault">Unlocked Vault</Label>
              <Select
                id="verify-vault"
                value={selectedVaultId}
                onChange={(e) => setSelectedVaultId(e.target.value)}
              >
                {unlockedVaults.map((v) => (
                  <option key={v.id} value={v.id}>
                    {v.name}
                  </option>
                ))}
              </Select>
            </div>
            <Button onClick={handleVerify} disabled={verifying || !selectedVaultId}>
              {verifying ? "Scanning…" : "Run Integrity Scan"}
            </Button>
          </div>
        )}

        {verifyError && <p className="text-sm text-destructive">{verifyError}</p>}

        {report && (
          <div className="space-y-3 rounded-lg border border-border bg-card p-4">
            <div className="flex items-center gap-2">
              {report.issues.length === 0 ? (
                <CheckCircle2 className="h-5 w-5 text-primary" />
              ) : (
                <ShieldAlert className="h-5 w-5 text-destructive" />
              )}
              <span className="text-sm font-medium">
                {report.issues.length === 0
                  ? `Verified clean: ${report.files_checked} files, ${report.dirs_checked} directories.`
                  : `${report.issues.length} integrity failure(s) detected (${report.files_checked} files, ${report.dirs_checked} directories scanned).`}
              </span>
            </div>
            {report.issues.length > 0 && (
              <ul className="space-y-1.5 font-mono text-xs text-destructive">
                {report.issues.map((issue, idx) => (
                  <li key={`${issue.path}-${idx}`}>
                    {issue.path}: {issue.reason}
                  </li>
                ))}
              </ul>
            )}
          </div>
        )}
      </section>

      <Separator />

      <section className="rounded-lg border border-border bg-card p-4 text-xs leading-relaxed text-muted-foreground">
        <strong className="text-foreground">Security Posture:</strong> Fortress / CipherVaultX is
        pre-audit software and has not undergone an independent security audit. It must not be
        treated as production-ready or claimed to be more secure than audited tools such as
        Cryptomator.
      </section>

      {/* Native React Confirmation Modal: Clear Recent Vaults List */}
      <Dialog
        open={clearModalOpen}
        onOpenChange={(o) => !o && !clearingRecent && setClearModalOpen(false)}
      >
        <DialogContent className="max-w-md">
          <DialogHeader>
            <DialogTitle>Clear Recent Vaults List?</DialogTitle>
            <DialogDescription>
              This locks all open vaults and removes all {vaults.length} vault shortcut(s) from the
              app registry. Your encrypted vault folders on disk are completely untouched and can be
              re-added anytime via &ldquo;Add Existing&rdquo;.
            </DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <Button
              type="button"
              variant="outline"
              onClick={() => setClearModalOpen(false)}
              disabled={clearingRecent}
            >
              Cancel
            </Button>
            <Button
              type="button"
              variant="destructive"
              onClick={() => void confirmClearRecentVaults()}
              disabled={clearingRecent}
            >
              {clearingRecent ? "Clearing…" : "Clear List"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
};
