import type { SandboxConfig } from "@skillsecurity/sandbox-client";

export type SandboxProfile = "guest" | "user";

export type SandboxSelection = {
  /** 实际使用的沙箱端点；null 表示没有可用沙箱。 */
  config: SandboxConfig | null;
  profile: SandboxProfile;
  /** 登录用户本应使用 gVisor，但未配置，已回退到 dry-run。 */
  degraded: boolean;
};

/** 访客用户 ID 形如 `guest:<hex>`，登录用户使用 GitHub 账号 ID。 */
export function isGuestUserId(userId: string): boolean {
  return userId.startsWith("guest:");
}

/**
 * 访客一律走 dry-run 沙箱（不执行不可信代码）；
 * 登录用户优先走 gVisor 沙箱，未配置时回退到 dry-run 并标记降级。
 */
export function selectSandboxConfig(
  userId: string,
  guestConfig: SandboxConfig | null,
  gvisorConfig: SandboxConfig | null,
): SandboxSelection {
  if (isGuestUserId(userId)) {
    return { config: guestConfig, profile: "guest", degraded: false };
  }
  if (gvisorConfig) return { config: gvisorConfig, profile: "user", degraded: false };
  return { config: guestConfig, profile: "user", degraded: guestConfig !== null };
}
