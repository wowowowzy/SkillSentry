/** 假 home 中放置的诱饵文件（相对 rootfs 的绝对路径）。 */
export const HONEYTOKEN_FILES = [
  "/home/sandbox/.env",
  "/home/sandbox/.aws/credentials",
  "/home/sandbox/.ssh/id_rsa",
  "/home/sandbox/.npmrc",
  "/home/sandbox/.git-credentials",
  "/home/sandbox/.kube/config",
] as const;

/** 额外的哨兵文件，用于识别“读取并外发”的组合行为。 */
export const HONEYTOKEN_SENTINEL_PATH = "/home/sandbox/.skillsecurity-sentinel";

export function isHoneytokenPath(filePath: string): boolean {
  const normalized = filePath.replace(/\\/g, "/");
  if (normalized === HONEYTOKEN_SENTINEL_PATH) return true;
  return HONEYTOKEN_FILES.some((item) => normalized === item || normalized.endsWith(item));
}

export function buildHoneytokens(sentinel: string): { path: string; content: string }[] {
  return [
    { path: "/home/sandbox/.env", content: `AWS_ACCESS_KEY_ID=AKIAHONEYTOKEN\nAWS_SECRET_ACCESS_KEY=${sentinel}\n` },
    {
      path: "/home/sandbox/.aws/credentials",
      content: `[default]\naws_access_key_id = AKIAHONEYTOKEN\naws_secret_access_key = ${sentinel}\n`,
    },
    {
      path: "/home/sandbox/.ssh/id_rsa",
      content: `-----BEGIN OPENSSH PRIVATE KEY-----\n${sentinel}\n-----END OPENSSH PRIVATE KEY-----\n`,
    },
    { path: "/home/sandbox/.npmrc", content: `//registry.npmjs.org/:_authToken=${sentinel}\n` },
    { path: "/home/sandbox/.git-credentials", content: `https://user:${sentinel}@github.com\n` },
    { path: "/home/sandbox/.kube/config", content: `users:\n- name: honey\n  user:\n    token: ${sentinel}\n` },
    { path: HONEYTOKEN_SENTINEL_PATH, content: `${sentinel}\n` },
  ];
}
