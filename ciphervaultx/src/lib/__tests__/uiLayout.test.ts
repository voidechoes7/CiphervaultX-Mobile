import { beforeEach, describe, expect, it } from "vitest";
import {
  isValidUiLayout,
  loadUiLayout,
  saveUiLayout,
  UI_LAYOUT_OPTIONS,
} from "../uiLayout";

describe("uiLayout", () => {
  beforeEach(() => {
    try {
      localStorage.clear();
    } catch {
      // ignore
    }
  });

  it("defaults to Base Original (classic) without altering the base UI", () => {
    expect(loadUiLayout()).toBe("classic");
    expect(UI_LAYOUT_OPTIONS.map((o) => o.id)).toEqual([
      "classic",
      "vault-pro",
      "touch-bento",
      "neo-studio",
    ]);
  });

  it("persists and validates all 4 independent UI layouts", () => {
    for (const id of ["classic", "vault-pro", "touch-bento", "neo-studio"] as const) {
      saveUiLayout(id);
      expect(isValidUiLayout(id)).toBe(true);
      expect(loadUiLayout()).toBe(id);
    }
    expect(isValidUiLayout("invalid")).toBe(false);
  });
});
