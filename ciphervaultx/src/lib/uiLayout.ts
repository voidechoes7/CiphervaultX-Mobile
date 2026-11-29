/**
 * Independent Structural UI Layout Modes for Fortress CipherVaultX (Synced with CipherOne v1.6.0).
 * - "classic": Original Base UI — preserved 100% untouched.
 * - "vault-pro": Bitwarden / 1Password inspired — ultra clear, practical dropdown menus, instant search & large legible buttons.
 * - "touch-bento": Oversized ergonomic buttons (52px+), Bento tile grids & effortless one-handed mobile use.
 * - "neo-studio": Modern Apple / Linear inspired studio surfaces & floating capsule dock.
 */
export type UiLayoutId = "classic" | "vault-pro" | "touch-bento" | "neo-studio";

export interface UiLayoutOption {
  id: UiLayoutId;
  name: string;
  shortName: string;
  badge: string;
  description: string;
  highlights: string[];
}

export const UI_LAYOUT_STORAGE_KEY = "ciphervaultx.ui_layout.v1";

export const UI_LAYOUT_OPTIONS: UiLayoutOption[] = [
  {
    id: "classic",
    name: "Base Original (Liquid Glass)",
    shortName: "Base",
    badge: "BASE UI",
    description:
      "Preserves the original CipherVaultX interface untouched with all your themes and glass surfaces.",
    highlights: ["Original design", "Zero changes", "All themes"],
  },
  {
    id: "vault-pro",
    name: "Bitwarden Pro",
    shortName: "Bitwarden Pro",
    badge: "CLEAN & CLEAR",
    description:
      "Bitwarden / 1Password style: instant vault search, practical dropdown action menus, crisp contrast & clear big buttons.",
    highlights: ["Bitwarden style", "Practical menus", "High clarity"],
  },
  {
    id: "touch-bento",
    name: "Touch Pro (Bento XL)",
    shortName: "Touch XL",
    badge: "BIG BUTTONS",
    description:
      "Oversized ergonomic 52px+ touch controls, Bento tile grids, and thumb-friendly cards built for rapid one-handed use.",
    highlights: ["52px+ XL buttons", "Bento tiles", "1-hand mobile"],
  },
  {
    id: "neo-studio",
    name: "Neo Studio",
    shortName: "Neo Studio",
    badge: "MODERN & STYLISH",
    description:
      "Contemporary Apple / Linear inspired aesthetic with elevated studio cards, pill actions & floating capsule dock.",
    highlights: ["Floating dock", "Elevated cards", "Sleek look"],
  },
];

export function isValidUiLayout(value: unknown): value is UiLayoutId {
  return (
    value === "classic" ||
    value === "vault-pro" ||
    value === "touch-bento" ||
    value === "neo-studio"
  );
}

export function loadUiLayout(): UiLayoutId {
  try {
    const raw = localStorage.getItem(UI_LAYOUT_STORAGE_KEY);
    if (isValidUiLayout(raw)) return raw;
  } catch {
    // ignore
  }
  return "classic";
}

export function saveUiLayout(layout: UiLayoutId): void {
  try {
    localStorage.setItem(UI_LAYOUT_STORAGE_KEY, layout);
  } catch {
    // ignore
  }
}

export function applyUiLayout(layout: UiLayoutId): void {
  if (typeof document !== "undefined") {
    document.documentElement.setAttribute("data-vault-layout", layout);
  }
  saveUiLayout(layout);
}
