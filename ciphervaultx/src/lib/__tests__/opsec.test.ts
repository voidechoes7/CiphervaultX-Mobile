import { describe, expect, it } from "vitest";
import { maskVaultPath } from "../opsec";

describe("OPSEC stealth path masking", () => {
  it("returns original path when hidePaths is false", () => {
    const p = "/Users/alice/Documents/CipherVault/WorkVault";
    expect(maskVaultPath(p, false)).toBe(p);
  });

  it("masks parent directories when hidePaths is true", () => {
    expect(maskVaultPath("/Users/alice/Documents/CipherVault/WorkVault", true)).toBe(
      "••••••/WorkVault"
    );
    expect(maskVaultPath("C:\\Users\\alice\\Vaults\\Personal\\", true)).toBe("••••••/Personal");
    expect(maskVaultPath("", true)).toBe("••••••••");
  });
});
