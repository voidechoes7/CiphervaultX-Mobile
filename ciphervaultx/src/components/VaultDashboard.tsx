import * as React from "react";
import {
  ArrowRight,
  Eye,
  EyeOff,
  FolderOpen,
  FolderPlus,
  HardDrive,
  Lock,
  Plus,
  Search,
  ShieldCheck,
  Sparkles,
  Trash2,
  Unlock,
} from "lucide-react";
import type { VaultInfo } from "@/lib/api";
import { maskVaultPath } from "@/lib/opsec";
import type { UiLayoutId } from "@/lib/uiLayout";
import { cn } from "@/lib/utils";
import { Badge } from "./ui/badge";
import { Button } from "./ui/button";

interface VaultDashboardProps {
  vaults: VaultInfo[];
  uiLayout?: UiLayoutId;
  hideRecentVaults?: boolean;
  hideVaultPaths?: boolean;
  stealthRevealed?: boolean;
  onToggleStealthReveal?: () => void;
  onCreateVault: () => void;
  onAddExisting: () => void;
  onRequestUnlock: (vault: VaultInfo) => void;
  onOpenVault: (vaultId: string) => void;
  onLockVault: (vaultId: string) => void;
  onRemoveVault: (vaultId: string) => void;
}

export const VaultDashboard: React.FC<VaultDashboardProps> = ({
  vaults,
  uiLayout = "classic",
  hideRecentVaults = false,
  hideVaultPaths = false,
  stealthRevealed = false,
  onToggleStealthReveal,
  onCreateVault,
  onAddExisting,
  onRequestUnlock,
  onOpenVault,
  onLockVault,
  onRemoveVault,
}) => {
  const [filterQuery, setFilterQuery] = React.useState("");
  const unlockedCount = vaults.filter((v) => v.unlocked).length;
  const stealthConcealed = hideRecentVaults && !stealthRevealed;
  const filteredVaults = React.useMemo(() => {
    const q = filterQuery.trim().toLowerCase();
    if (!q) return vaults;
    return vaults.filter((v) => v.name.toLowerCase().includes(q));
  }, [vaults, filterQuery]);

  const isPro = uiLayout === "vault-pro";
  const isTouch = uiLayout === "touch-bento";
  const isStudio = uiLayout === "neo-studio";

  // =========================================================================
  // LAYOUT 1: BASE ORIGINAL (CLASSIC — 100% UNTOUCHED)
  // =========================================================================
  if (uiLayout === "classic") {
    return (
      <div className="hero-glow min-h-full overflow-x-hidden">
        <div className="mx-auto max-w-4xl space-y-6 p-4 md:space-y-8 md:p-8">
          <div className="flex flex-wrap items-end justify-between gap-4">
            <div className="space-y-1">
              <div className="inline-flex items-center gap-1.5 rounded-full border border-primary/30 bg-primary/10 px-2.5 py-0.5 text-[11px] font-medium text-primary">
                <Sparkles className="h-3 w-3" />
                Fortress · CVZ v1 · v0.6.0
              </div>
              <h1 className="text-2xl font-semibold tracking-tight md:text-3xl">Encrypted Vaults</h1>
              <p className="text-sm text-muted-foreground">
                Zero-knowledge local encryption for files, folders, and filenames.
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              {hideRecentVaults && onToggleStealthReveal && (
                <Button variant="outline" size="sm" onClick={onToggleStealthReveal}>
                  {stealthConcealed ? (
                    <>
                      <Eye className="h-4 w-4" />
                      Reveal
                    </>
                  ) : (
                    <>
                      <EyeOff className="h-4 w-4" />
                      Hide
                    </>
                  )}
                </Button>
              )}
              <Button variant="outline" onClick={onAddExisting}>
                <FolderPlus className="h-4 w-4" />
                Add Existing
              </Button>
              <Button onClick={onCreateVault} className="shadow-sm">
                <Plus className="h-4 w-4" />
                New Vault
              </Button>
            </div>
          </div>

          <div className="grid grid-cols-3 gap-2.5 md:gap-4">
            <div className="rounded-xl border border-border bg-card/85 p-3.5 shadow-sm md:p-4">
              <div className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
                Vaults
              </div>
              <div className="mt-1 text-xl font-semibold tracking-tight md:text-2xl">
                {stealthConcealed ? "••" : vaults.length}
              </div>
            </div>
            <div className="rounded-xl border border-border bg-card/85 p-3.5 shadow-sm md:p-4">
              <div className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
                Unlocked
              </div>
              <div className="mt-1 flex items-center gap-2 text-xl font-semibold tracking-tight md:text-2xl">
                <span
                  className={cn(
                    "h-2.5 w-2.5 rounded-full",
                    unlockedCount > 0
                      ? "bg-primary shadow-[0_0_8px_hsl(var(--primary))]"
                      : "bg-muted-foreground/40"
                  )}
                />
                {stealthConcealed ? "••" : unlockedCount}
              </div>
            </div>
            <div className="rounded-xl border border-border bg-card/85 p-3.5 shadow-sm md:p-4">
              <div className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
                KDF &amp; AEAD
              </div>
              <div className="mt-1.5 flex items-center gap-1.5 text-xs font-medium text-foreground md:text-sm">
                <ShieldCheck className="h-4 w-4 shrink-0 text-primary" />
                <span className="truncate">Argon2id</span>
              </div>
            </div>
          </div>

          {stealthConcealed ? (
            <div className="rounded-2xl border border-dashed border-primary/40 bg-card/80 p-8 text-center shadow-sm md:p-12">
              <div className="mx-auto mb-4 flex h-14 w-14 items-center justify-center rounded-2xl border border-primary/30 bg-primary/10">
                <EyeOff className="h-7 w-7 text-primary" />
              </div>
              <p className="text-base font-semibold">Stealth Mode Active</p>
              <p className="mx-auto mt-1.5 max-w-md text-sm text-muted-foreground">
                Recent vault names, counts, and paths are concealed on screen. Tap Reveal temporarily
                to access your vaults or open an existing folder directly.
              </p>
              <div className="mt-6 flex flex-wrap justify-center gap-3">
                {onToggleStealthReveal && (
                  <Button onClick={onToggleStealthReveal}>
                    <Eye className="h-4 w-4" />
                    Reveal Recent Vaults
                  </Button>
                )}
                <Button variant="outline" onClick={onAddExisting}>
                  <FolderPlus className="h-4 w-4" />
                  Open Existing Folder
                </Button>
              </div>
            </div>
          ) : vaults.length === 0 ? (
            <div className="rounded-2xl border border-dashed border-border bg-card/80 p-8 text-center shadow-sm md:p-12">
              <img
                src="/logo.png"
                alt="Fortress CipherVaultX"
                className="mx-auto mb-4 h-16 w-16 rounded-2xl border border-primary/30 object-cover shadow-md"
              />
              <p className="text-base font-semibold">Create your first encrypted vault</p>
              <p className="mx-auto mt-1.5 max-w-md text-sm text-muted-foreground">
                Every file, directory marker, and filename is authenticated locally with Argon2id +
                XChaCha20-Poly1305 or AES-256-GCM before touching disk.
              </p>
              <div className="mt-6 flex flex-wrap justify-center gap-3">
                <Button onClick={onCreateVault}>
                  <Plus className="h-4 w-4" />
                  Create Vault
                </Button>
                <Button variant="outline" onClick={onAddExisting}>
                  <FolderPlus className="h-4 w-4" />
                  Open Existing Folder
                </Button>
              </div>
            </div>
          ) : (
            <div className="grid gap-3.5">
              {vaults.map((v) => (
                <div
                  key={v.id}
                  className={cn(
                    "flex flex-wrap items-center justify-between gap-4 rounded-xl border bg-card/90 p-4 shadow-sm transition-all md:p-5",
                    v.unlocked
                      ? "border-primary/40 hover:border-primary/70"
                      : "border-border hover:border-primary/30"
                  )}
                >
                  <div className="min-w-0 flex-1 space-y-1.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <span
                        className={cn(
                          "h-2 w-2 shrink-0 rounded-full",
                          v.unlocked
                            ? "bg-primary shadow-[0_0_8px_hsl(var(--primary))]"
                            : "bg-muted-foreground/40"
                        )}
                      />
                      <span className="truncate text-base font-semibold">{v.name}</span>
                      <Badge variant={v.unlocked ? "default" : "secondary"}>
                        {v.unlocked ? "Unlocked" : "Locked"}
                      </Badge>
                      {v.summary && <Badge variant="outline">{v.summary.suite}</Badge>}
                    </div>
                    <p className="truncate font-mono text-xs text-muted-foreground">
                      {maskVaultPath(v.path, hideVaultPaths)}
                    </p>
                  </div>

                  <div className="flex items-center gap-2">
                    {v.unlocked ? (
                      <>
                        <Button size="sm" onClick={() => onOpenVault(v.id)}>
                          <FolderOpen className="h-4 w-4" />
                          Browse
                        </Button>
                        <Button variant="outline" size="sm" onClick={() => onLockVault(v.id)}>
                          <Lock className="h-4 w-4" />
                          Lock
                        </Button>
                      </>
                    ) : (
                      <Button size="sm" onClick={() => onRequestUnlock(v)}>
                        <Unlock className="h-4 w-4" />
                        Unlock
                      </Button>
                    )}
                    <Button
                      variant="ghost"
                      size="icon"
                      aria-label={`Remove ${v.name} from list`}
                      onClick={() => onRemoveVault(v.id)}
                    >
                      <Trash2 className="h-4 w-4 text-muted-foreground" />
                    </Button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    );
  }

  // =========================================================================
  // ALTERNATIVE UI LAYOUTS: BITWARDEN PRO / TOUCH PRO (BENTO XL) / NEO STUDIO
  // =========================================================================
  return (
    <div className="min-h-full overflow-x-hidden">
      <div className="mx-auto max-w-4xl space-y-5 p-4 md:space-y-6 md:p-8">
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h1 className={cn("font-extrabold tracking-tight", isTouch ? "text-2xl sm:text-3xl" : "text-2xl")}>
                {isPro ? "My Encrypted Vaults" : isTouch ? "Your Encrypted Vaults" : "CipherVaultX Studio"}
              </h1>
              <p className="mt-0.5 text-xs text-muted-foreground sm:text-sm">
                {unlockedCount > 0
                  ? `${unlockedCount} unlocked · Argon2id + AEAD Zero-Knowledge`
                  : "Local Zero-Knowledge encryption · Synced with CipherOne v1.6.0"}
              </p>
            </div>
            <div className="flex items-center gap-2">
              {hideRecentVaults && onToggleStealthReveal && (
                <button
                  type="button"
                  onClick={onToggleStealthReveal}
                  className={cn(
                    "inline-flex h-10 items-center gap-1.5 border border-border bg-card px-3.5 text-xs font-bold",
                    isStudio ? "rounded-full" : "rounded-xl"
                  )}
                >
                  {stealthConcealed ? <Eye className="h-4 w-4" /> : <EyeOff className="h-4 w-4" />}
                  <span>{stealthConcealed ? "Reveal" : "Hide"}</span>
                </button>
              )}
              {isStudio && (
                <span className="inline-flex items-center gap-1.5 rounded-full border border-border bg-card px-3 py-1.5 text-xs font-semibold">
                  <ShieldCheck className="h-3.5 w-3.5 text-primary" />
                  {stealthConcealed ? "••" : vaults.length} Vaults · {stealthConcealed ? "••" : unlockedCount} Open
                </span>
              )}
            </div>
          </div>

          {isTouch ? (
            <div className="grid grid-cols-2 gap-3">
              <button
                type="button"
                onClick={onCreateVault}
                className="flex min-h-[76px] flex-col items-start justify-between rounded-3xl bg-primary p-4 text-left text-primary-foreground shadow-md transition active:scale-[0.97]"
              >
                <span className="flex h-9 w-9 items-center justify-center rounded-2xl bg-black/15">
                  <Plus className="h-5 w-5" />
                </span>
                <span className="mt-2 text-sm font-extrabold">New Vault</span>
              </button>
              <button
                type="button"
                onClick={onAddExisting}
                className="flex min-h-[76px] flex-col items-start justify-between rounded-3xl border-2 border-border bg-card p-4 text-left text-foreground shadow-sm transition hover:border-primary/50 active:scale-[0.97]"
              >
                <span className="flex h-9 w-9 items-center justify-center rounded-2xl bg-primary/15 text-primary">
                  <FolderPlus className="h-5 w-5" />
                </span>
                <span className="mt-2 text-sm font-extrabold">Add Existing</span>
              </button>
            </div>
          ) : (
            <div className="flex flex-col gap-2.5 sm:flex-row sm:items-center">
              <button
                type="button"
                onClick={onCreateVault}
                className={cn(
                  "inline-flex h-12 flex-1 items-center justify-center gap-2 bg-primary px-5 text-sm font-bold text-primary-foreground shadow-sm transition hover:brightness-110 active:scale-[0.98]",
                  isStudio ? "rounded-full" : "rounded-xl"
                )}
              >
                <Plus className="h-5 w-5" />
                <span>Create New Vault</span>
              </button>
              <button
                type="button"
                onClick={onAddExisting}
                className={cn(
                  "inline-flex h-12 flex-1 items-center justify-center gap-2 border border-border bg-card px-5 text-sm font-bold text-foreground shadow-sm transition hover:border-primary/50 active:scale-[0.98]",
                  isStudio ? "rounded-full" : "rounded-xl"
                )}
              >
                <FolderPlus className="h-5 w-5 text-primary" />
                <span>Add Existing Folder</span>
              </button>
            </div>
          )}

          {!stealthConcealed && vaults.length > 0 && (isPro || isStudio) && (
            <div className="relative">
              <Search className="pointer-events-none absolute left-3.5 top-1/2 h-4.5 w-4.5 -translate-y-1/2 text-muted-foreground" />
              <input
                type="text"
                value={filterQuery}
                onChange={(e) => setFilterQuery(e.target.value)}
                placeholder="Search vaults by name..."
                className={cn(
                  "h-12 w-full border border-border bg-card pl-10 pr-4 text-sm text-foreground outline-none transition focus:border-primary",
                  isStudio ? "rounded-full shadow-sm" : "rounded-xl"
                )}
              />
            </div>
          )}
        </div>

        {stealthConcealed ? (
          <div className="rounded-3xl border border-dashed border-primary/40 bg-card p-8 text-center shadow-sm">
            <EyeOff className="mx-auto mb-3 h-11 w-11 text-primary" />
            <p className="text-lg font-bold">Stealth Mode Active</p>
            <p className="mx-auto mt-1.5 max-w-md text-xs leading-relaxed text-muted-foreground">
              Recent vault names, counts, and paths are concealed on screen.
            </p>
            <div className="mt-5 flex flex-col justify-center gap-2.5 sm:flex-row">
              {onToggleStealthReveal && (
                <button
                  type="button"
                  onClick={onToggleStealthReveal}
                  className="inline-flex h-12 items-center justify-center gap-2 rounded-xl bg-primary px-5 text-sm font-bold text-primary-foreground"
                >
                  <Eye className="h-4.5 w-4.5" />
                  Reveal Recent Vaults
                </button>
              )}
              <button
                type="button"
                onClick={onAddExisting}
                className="inline-flex h-12 items-center justify-center gap-2 rounded-xl border border-border bg-background px-5 text-sm font-bold"
              >
                <FolderPlus className="h-4.5 w-4.5" />
                Open Existing Folder
              </button>
            </div>
          </div>
        ) : filteredVaults.length === 0 ? (
          <div className="rounded-3xl border border-dashed border-border bg-card p-8 text-center">
            <HardDrive className="mx-auto mb-3 h-12 w-12 text-primary/80" />
            <p className="text-base font-bold">
              {vaults.length === 0 ? "No encrypted vaults yet" : "No vaults match your search"}
            </p>
            <p className="mx-auto mt-1 max-w-md text-xs text-muted-foreground">
              {vaults.length === 0
                ? "Tap Create New Vault above to create a Zero-Knowledge folder protected by Argon2id."
                : "Try clearing the search filter."}
            </p>
          </div>
        ) : (
          <div className={cn("grid gap-3.5", isTouch ? "grid-cols-1 sm:grid-cols-2" : "grid-cols-1")}>
            {filteredVaults.map((v) => (
              <div
                key={v.id}
                className={cn(
                  "flex flex-col justify-between gap-4 border bg-card transition-all",
                  isTouch
                    ? "rounded-[1.75rem] p-5 shadow-md"
                    : isStudio
                      ? "rounded-3xl p-5 shadow-sm sm:flex-row sm:items-center"
                      : "rounded-2xl p-4 shadow-sm sm:flex-row sm:items-center sm:p-5",
                  v.unlocked ? "border-primary/50" : "border-border"
                )}
              >
                <div className="flex min-w-0 items-center gap-3.5">
                  <div
                    className={cn(
                      "flex shrink-0 items-center justify-center font-bold",
                      isTouch ? "h-14 w-14 rounded-2xl" : isStudio ? "h-12 w-12 rounded-2xl" : "h-12 w-12 rounded-xl",
                      v.unlocked ? "bg-primary/15 text-primary" : "bg-muted text-muted-foreground"
                    )}
                  >
                    {v.unlocked ? <Unlock className="h-6 w-6" /> : <Lock className="h-6 w-6" />}
                  </div>

                  <div className="min-w-0 flex-1 space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="truncate text-base font-extrabold">{v.name}</span>
                      <span
                        className={cn(
                          "rounded-full px-2.5 py-0.5 text-[11px] font-bold",
                          v.unlocked ? "bg-emerald-500/15 text-emerald-500" : "bg-muted text-muted-foreground"
                        )}
                      >
                        {v.unlocked ? "Unlocked" : "Locked"}
                      </span>
                      {v.summary && (
                        <span className="rounded-md border border-border px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground">
                          {v.summary.suite}
                        </span>
                      )}
                    </div>
                    <p className="truncate font-mono text-xs text-muted-foreground">
                      {maskVaultPath(v.path, hideVaultPaths)}
                    </p>
                  </div>
                </div>

                <div className={cn("flex items-center gap-2", isTouch ? "w-full" : "w-full sm:w-auto")}>
                  {v.unlocked ? (
                    <>
                      <button
                        type="button"
                        onClick={() => onOpenVault(v.id)}
                        className={cn(
                          "inline-flex flex-1 items-center justify-center gap-2 bg-primary px-4 font-bold text-primary-foreground shadow-sm transition hover:brightness-110 active:scale-95 sm:flex-none",
                          isTouch ? "h-13 rounded-2xl text-sm" : isStudio ? "h-11 rounded-full px-5 text-xs" : "h-11 rounded-xl text-sm"
                        )}
                      >
                        <FolderOpen className="h-4.5 w-4.5" />
                        <span>Browse Files</span>
                      </button>
                      <button
                        type="button"
                        onClick={() => onLockVault(v.id)}
                        className={cn(
                          "inline-flex items-center justify-center gap-1.5 border border-border bg-background px-3.5 font-bold text-foreground transition hover:bg-accent active:scale-95",
                          isTouch ? "h-13 rounded-2xl text-sm" : isStudio ? "h-11 rounded-full text-xs" : "h-11 rounded-xl text-xs"
                        )}
                      >
                        <Lock className="h-4 w-4" />
                        <span>Lock</span>
                      </button>
                    </>
                  ) : (
                    <button
                      type="button"
                      onClick={() => onRequestUnlock(v)}
                      className={cn(
                        "inline-flex flex-1 items-center justify-center gap-2 bg-primary px-5 font-bold text-primary-foreground shadow-sm transition hover:brightness-110 active:scale-95 sm:flex-none",
                        isTouch ? "h-13 rounded-2xl text-sm" : isStudio ? "h-11 rounded-full text-xs" : "h-11 rounded-xl text-sm"
                      )}
                    >
                      <Unlock className="h-4.5 w-4.5" />
                      <span>Unlock</span>
                      <ArrowRight className="h-4 w-4" />
                    </button>
                  )}

                  <button
                    type="button"
                    aria-label={`Remove ${v.name} from list`}
                    onClick={() => onRemoveVault(v.id)}
                    className={cn(
                      "inline-flex shrink-0 items-center justify-center border border-border/70 bg-background/60 text-muted-foreground transition hover:border-destructive/50 hover:text-destructive active:scale-95",
                      isTouch ? "h-13 w-13 rounded-2xl" : isStudio ? "h-11 w-11 rounded-full" : "h-11 w-11 rounded-xl"
                    )}
                  >
                    <Trash2 className="h-4.5 w-4.5" />
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};
