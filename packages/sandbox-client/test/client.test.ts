import { describe, expect, it } from "vitest";
import { loadGvisorSandboxConfig, loadSandboxConfig } from "../src/client.js";

const secret = "0123456789abcdef0123456789abcdef";

describe("sandbox config loaders", () => {
  it("读取 dry-run 沙箱配置", () => {
    const config = loadSandboxConfig({ SANDBOX_URL: "http://runner:9000", SANDBOX_SECRET: secret });
    expect(config?.url).toBe("http://runner:9000");
    expect(config?.secret).toBe(secret);
  });

  it("读取 gVisor 沙箱配置并复用主密钥", () => {
    const config = loadGvisorSandboxConfig({
      SANDBOX_URL: "http://runner:9000",
      SANDBOX_SECRET: secret,
      SANDBOX_GVISOR_URL: "http://runner-gvisor:9000",
    });
    expect(config?.url).toBe("http://runner-gvisor:9000");
    expect(config?.secret).toBe(secret);
  });

  it("gVisor 专用密钥优先于主密钥", () => {
    const config = loadGvisorSandboxConfig({
      SANDBOX_SECRET: secret,
      SANDBOX_GVISOR_URL: "http://runner-gvisor:9000",
      SANDBOX_GVISOR_SECRET: "fedcba9876543210fedcba9876543210",
    });
    expect(config?.secret).toBe("fedcba9876543210fedcba9876543210");
  });

  it("未配置 gVisor 地址时返回 null（登录用户回退 dry-run）", () => {
    expect(loadGvisorSandboxConfig({ SANDBOX_SECRET: secret })).toBeNull();
    expect(loadGvisorSandboxConfig({})).toBeNull();
  });
});
