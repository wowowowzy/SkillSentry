import { describe, expect, it } from "vitest";
import { isGuestUserId, selectSandboxConfig } from "../src/pipeline/sandbox-select.js";

const dryRun = {
  url: "http://runner:9000",
  secret: "dry-run-secret-0123456789",
  timeoutMs: 35_000,
};
const gvisor = {
  url: "http://runner-gvisor:9000",
  secret: "gvisor-secret-0123456789",
  timeoutMs: 35_000,
};

describe("sandbox profile selection", () => {
  it("识别访客用户 ID", () => {
    expect(isGuestUserId("guest:abc123")).toBe(true);
    expect(isGuestUserId("github-user-1")).toBe(false);
  });

  it("访客始终使用 dry-run 沙箱", () => {
    const selected = selectSandboxConfig("guest:abc123", dryRun, gvisor);
    expect(selected.config).toBe(dryRun);
    expect(selected.profile).toBe("guest");
    expect(selected.degraded).toBe(false);
  });

  it("登录用户优先使用 gVisor 沙箱", () => {
    const selected = selectSandboxConfig("user-1", dryRun, gvisor);
    expect(selected.config).toBe(gvisor);
    expect(selected.profile).toBe("user");
    expect(selected.degraded).toBe(false);
  });

  it("未配置 gVisor 时登录用户回退到 dry-run 并标记降级", () => {
    const selected = selectSandboxConfig("user-1", dryRun, null);
    expect(selected.config).toBe(dryRun);
    expect(selected.profile).toBe("user");
    expect(selected.degraded).toBe(true);
  });

  it("完全没有沙箱时返回 null 且不标记降级", () => {
    expect(selectSandboxConfig("user-1", null, null).config).toBeNull();
    expect(selectSandboxConfig("guest:abc", null, null).config).toBeNull();
    expect(selectSandboxConfig("user-1", null, null).degraded).toBe(false);
  });
});
