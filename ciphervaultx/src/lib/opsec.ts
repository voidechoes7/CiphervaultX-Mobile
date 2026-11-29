/**
 * OPSEC & Stealth Mode frontend helpers:
 * - Path masking (`hide_vault_paths`)
 * - Auto-clearing sensitive clipboard copies (`clipboard_clear_seconds`)
 */

let clipboardTimer: ReturnType<typeof setTimeout> | null = null;
let clipboardGeneration = 0;

/**
 * Mask a full filesystem path when Stealth Mode's `hide_vault_paths` is enabled,
 * revealing only the trailing folder name (or a generic placeholder).
 */
export function maskVaultPath(rawPath: string, hidePaths: boolean): string {
  if (!hidePaths) return rawPath;
  const cleaned = rawPath.replace(/[\\/]+$/, "");
  const tail = cleaned.split(/[\\/]/).pop();
  if (!tail) return "••••••••";
  return `••••••/${tail}`;
}

/**
 * Copy sensitive text (generated password, recovery key, Argon2id gate hash)
 * to the system clipboard and schedule an automatic clear after `clearSeconds`
 * (when `clearSeconds > 0`).
 */
export async function copySensitiveText(text: string, clearSeconds: number): Promise<boolean> {
  if (typeof navigator === "undefined" || !navigator.clipboard?.writeText) {
    return false;
  }
  await navigator.clipboard.writeText(text);

  if (clipboardTimer !== null) {
    clearTimeout(clipboardTimer);
    clipboardTimer = null;
  }

  const gen = ++clipboardGeneration;
  if (clearSeconds > 0) {
    clipboardTimer = setTimeout(() => {
      if (clipboardGeneration !== gen) return;
      clipboardTimer = null;
      void navigator.clipboard
        ?.writeText("")
        .catch(() => undefined);
    }, clearSeconds * 1000);
  }
  return true;
}
