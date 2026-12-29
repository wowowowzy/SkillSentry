export type OciConfigOptions = {
  argv: string[];
  cwd?: string;
  env?: string[];
  memoryBytes?: number;
  pidsLimit?: number;
  /** rootless：使用 user namespace 将沙箱内 uid 0 映射到宿主机当前非特权用户 */
  rootless?: boolean;
  hostUid?: number;
  hostGid?: number;
};

function currentUid(): number {
  return typeof process.getuid === "function" ? process.getuid() : 0;
}

function currentGid(): number {
  return typeof process.getgid === "function" ? process.getgid() : 0;
}

/**
 * 生成 OCI runtime spec（供 runsc run --bundle 使用）。
 *
 * 安全要点：
 * - rootfs 只读
 * - rootless（默认）：user namespace 单 UID 映射，沙箱内 uid 0 → 宿主/容器当前用户
 *   （外层 runner 容器以非 root 65534 运行，因此宿主机上永远不是 root）；无 cgroup namespace
 * - rootless=false（旧 rootful 兼容）：非 root 65534:65534 + cgroup namespace
 * - 丢弃全部 capabilities、noNewPrivileges
 * - 独立 user/pid/network/ipc/uts/mount namespace
 * - pids/内存/CPU 限额（rootless 下由外层容器 cgroup 兜底）
 * - seccomp 默认放行 + 危险 syscall 拒绝
 */
export function buildOciConfig(options: OciConfigOptions): Record<string, unknown> {
  const memory = options.memoryBytes ?? 256 * 1024 * 1024;
  const pids = options.pidsLimit ?? 64;
  const rootless = options.rootless ?? true;
  const hostUid = options.hostUid ?? currentUid();
  const hostGid = options.hostGid ?? currentGid();
  const namespaces = rootless
    ? [{ type: "user" }, { type: "pid" }, { type: "network" }, { type: "ipc" }, { type: "uts" }, { type: "mount" }]
    : [
        { type: "pid" },
        { type: "network" },
        { type: "ipc" },
        { type: "uts" },
        { type: "mount" },
        { type: "cgroup" },
      ];

  const linux: Record<string, unknown> = {
    namespaces,
    resources: {
      devices: [{ allow: false, access: "rwm" }],
      memory: { limit: memory, swap: 0 },
      pids: { limit: pids },
      cpu: { shares: 1024, quota: 50_000, period: 100_000 },
    },
    maskedPaths: [
      "/proc/kcore",
      "/proc/keys",
      "/proc/timer_list",
      "/proc/sched_debug",
      "/sys/firmware",
      "/proc/scsi",
    ],
    readonlyPaths: [
      "/proc/asound",
      "/proc/bus",
      "/proc/fs",
      "/proc/irq",
      "/proc/sys",
      "/proc/sysrq-trigger",
    ],
    seccomp: {
      defaultAction: "SCMP_ACT_ALLOW",
      architectures: ["SCMP_ARCH_X86_64", "SCMP_ARCH_AARCH64"],
      syscalls: [
        {
          names: [
            "mount",
            "umount2",
            "ptrace",
            "kexec_load",
            "kexec_file_load",
            "reboot",
            "init_module",
            "finit_module",
            "delete_module",
            "bpf",
            "userfaultfd",
            "perf_event_open",
            "swapon",
            "swapoff",
            "setns",
            "unshare",
            "pivot_root",
          ],
          action: "SCMP_ACT_ERRNO",
          errnoRet: 1,
        },
      ],
    },
  };

  if (rootless) {
    // 单 UID/GID 映射：容器内 uid 0 ↔ 当前非特权用户（不依赖 newuidmap/setuid）
    linux.uidMappings = [{ containerID: 0, hostID: hostUid, size: 1 }];
    linux.gidMappings = [{ containerID: 0, hostID: hostGid, size: 1 }];
  }

  return {
    ociVersion: "1.0.2",
    process: {
      terminal: false,
      user: rootless
        ? { uid: 0, gid: 0, additionalGids: [] }
        : { uid: 65534, gid: 65534, additionalGids: [] },
      args: options.argv,
      env: options.env ?? [
        "PATH=/usr/local/bin:/usr/bin:/bin",
        "HOME=/home/sandbox",
        "LANG=C.UTF-8",
        "TMPDIR=/tmp",
      ],
      cwd: options.cwd ?? "/workspace",
      noNewPrivileges: true,
      capabilities: {
        bounding: [],
        effective: [],
        permitted: [],
        inheritable: [],
        ambient: [],
      },
      rlimits: [
        { type: "RLIMIT_NOFILE", hard: 256, soft: 256 },
        { type: "RLIMIT_NPROC", hard: pids, soft: pids },
        { type: "RLIMIT_CORE", hard: 0, soft: 0 },
      ],
    },
    root: { path: "rootfs", readonly: true },
    hostname: "sandbox",
    mounts: [
      { destination: "/proc", type: "proc", source: "proc", options: [] },
      {
        destination: "/tmp",
        type: "tmpfs",
        source: "tmpfs",
        options: ["size=64m", "nosuid", "nodev", "noexec"],
      },
      {
        destination: "/var/tmp",
        type: "tmpfs",
        source: "tmpfs",
        options: ["size=16m", "nosuid", "nodev", "noexec"],
      },
    ],
    linux,
    annotations: {
      "org.skillsecurity.isolation": "L2",
      "org.skillsecurity.purpose": "untrusted-skill-execution",
    },
  };
}

/** runsc 参数：全局标志必须位于 run 子命令之前。 */
export function buildRunscArgs(params: {
  runscPath: string;
  stateDir: string;
  bundleDir: string;
  logDir: string;
  containerId: string;
  /** rootless 模式下不创建宿主 cgroup（由外层容器 cgroup 限制） */
  ignoreCgroups?: boolean;
  /** 显式关闭/开启 DirectFS（false 时走 gofer，保守模式更慢） */
  directfs?: boolean;
}): string[] {
  const args = [params.runscPath, "--root", params.stateDir, "--network=none", "--strace"];
  if (params.ignoreCgroups) args.push("--ignore-cgroups");
  if (params.directfs === false) args.push("--directfs=false");
  args.push("--debug-log", `${params.logDir}/`, "run", "--bundle", params.bundleDir, params.containerId);
  return args;
}
