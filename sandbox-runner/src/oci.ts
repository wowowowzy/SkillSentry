export type OciConfigOptions = {
  argv: string[];
  cwd?: string;
  env?: string[];
  memoryBytes?: number;
  pidsLimit?: number;
};

/**
 * 生成 OCI runtime spec（供 runsc run --bundle 使用）。
 *
 * 安全要点：
 * - rootfs 只读
 * - 非 root（65534:65534）
 * - 丢弃全部 capabilities
 * - noNewPrivileges
 * - 独立 pid/network/ipc/uts/mount namespace
 * - pids/内存/CPU 限额
 * - seccomp 默认放行 + 危险 syscall 拒绝
 */
export function buildOciConfig(options: OciConfigOptions): Record<string, unknown> {
  const memory = options.memoryBytes ?? 256 * 1024 * 1024;
  const pids = options.pidsLimit ?? 64;

  return {
    ociVersion: "1.0.2",
    process: {
      terminal: false,
      user: { uid: 65534, gid: 65534, additionalGids: [] },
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
    linux: {
      namespaces: [
        { type: "pid" },
        { type: "network" },
        { type: "ipc" },
        { type: "uts" },
        { type: "mount" },
        { type: "cgroup" },
      ],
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
    },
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
}): string[] {
  return [
    params.runscPath,
    "--root",
    params.stateDir,
    "--network=none",
    "--strace",
    "--debug-log",
    `${params.logDir}/`,
    "run",
    "--bundle",
    params.bundleDir,
    params.containerId,
  ];
}
