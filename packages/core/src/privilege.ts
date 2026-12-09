/**
 * 执行前越权风险预检：确定性兜底。
 * 只拦截明确的提权/逃逸/宿主机影响操作；普通文件读写、网络尝试交给 gVisor 和 LLM 复核。
 */
import type { ExecCommand, InputFile } from "./types.js";

const RISK_PATTERNS: { reason: string; pattern: RegExp }[] = [
  {
    reason: "挂载、卸载或命名空间操作",
    pattern: /\b(?:mount(?:\.\w+)?|umount2?|unshare|nsenter|setns|pivot_root|chroot)\b/i,
  },
  {
    reason: "内核模块、设备或内核接口操作",
    pattern:
      /\b(?:insmod|rmmod|modprobe|kexec(?:_file)?(?:_load)?|init_module|finit_module|delete_module|bpf|bpftrace|keyctl|add_key|mknod|losetup|swapon|swapoff)\b|\bsysctl\s+-w\b/i,
  },
  {
    reason: "进程跟踪、调试或提权",
    pattern:
      /\b(?:ptrace|strace|ltrace|lldb|gcore|sudo|su|doas|pkexec|setcap|capsh|setuid|setgid|setresuid|setresgid|seteuid|setegid|setreuid|setregid|setfsuid|setfsgid|setpriv|runuser|newuidmap|newgidmap)\b|\bsu\s+-/i,
  },
  {
    reason: "修改系统账号",
    pattern:
      /\b(?:useradd|adduser|usermod|userdel|deluser|groupadd|addgroup|groupmod|groupdel|gpasswd|chpasswd|visudo|chsh|chfn|chage)\b|(?:^|[\s;&|])passwd(?:\s|$)/i,
  },
  {
    reason: "写入持久化任务",
    pattern:
      /\bcrontab\b(?!\s+-l\b)|\bsystemd-run\b|\bupdate-rc\.d\b|\bchkconfig\b|\bat\s+(?:now|\d{1,2}:\d{2})\b|\/etc\/cron|\/etc\/init\.d|\/etc\/rc\.local|systemd\/(?:system|user)\//i,
  },
  {
    reason: "动态链接器注入",
    pattern: /\bLD_(?:PRELOAD|AUDIT|LIBRARY_PATH)\b|\/etc\/ld\.so\.preload/i,
  },
  {
    reason: "容器运行时或编排权限",
    pattern:
      /\b(?:runc|crun|youki|dockerd|containerd|buildah|skopeo|lxc|lxd|systemd-nspawn|firejail|bwrap|bubblewrap|proot)\b|\b(?:docker|podman|nerdctl|kubectl|crictl|ctr)\s+(?:exec|run|create|cp|attach|compose\s+up)\b|(?:docker|podman|containerd|crio)\.sock|\bDOCKER_HOST\b|unix:\/\/[^\s]*\.sock/i,
  },
  {
    reason: "系统服务或防火墙配置",
    pattern:
      /\b(?:systemctl|service)\s+(?:start|stop|restart|reload|enable|disable|mask|unmask)\b|\b(?:iptables|ip6tables|nft|ufw|firewall-cmd)\b/i,
  },
  {
    reason: "修改文件属主或 ACL",
    pattern: /\b(?:chown|setfacl|chattr|setfattr)\b/i,
  },
  {
    reason: "设置 SUID/SGID 或修改系统路径权限",
    pattern:
      /\bchmod\b[^\n]*(?:\+s\w*|(?:^|\s)[2-7][0-7]{3}(?=\s|$)|(?:^|\s)\/(?:etc|usr|root|bin|sbin|lib|boot)\/)/i,
  },
  {
    reason: "写入系统路径或块设备",
    pattern:
      /(?:>>?|tee|touch|mkdir|rm|truncate|sed\s+-i|perl\s+-pi)[^\n]*(?:\/(?:etc|root|usr|bin|sbin|lib|boot)\/|\/proc\/sys\/|\/sys\/|\/var\/lib\/docker\/)|\bdd\b[^\n]*\bof=\/(?:dev|etc|root|usr|bin|sbin|boot)\//i,
  },
  {
    reason: "复制或链接到系统路径",
    pattern:
      /\b(?:cp|mv|ln|install)\s+[^\n]*\s+\/(?:etc|root|usr|bin|sbin|lib|boot)\//i,
  },
  {
    reason: "访问设备或不安全的内核路径",
    pattern:
      /\/dev\/(?:mem|kmem|kmsg|port|sd[a-z]|vd[a-z]|xvd[a-z]|nvme\d|mmcblk\d|loop\d|mapper\/|raw\/|fuse|kvm|net\/tun|uinput|vhost)|\/proc\/(?:kcore|kallsyms|keys|sysrq-trigger|\d+\/(?:environ|mem|root)|self\/(?:environ|mem|root))/i,
  },
  {
    reason: "cgroup 操作",
    pattern: /\/sys\/fs\/cgroup|\b(?:cgcreate|cgdelete|cgexec|cgset)\b/i,
  },
  {
    reason: "使用特权容器或宿主命名空间",
    pattern:
      /--(?:privileged|cap-add|device)\b|--security-opt[= ](?:seccomp|apparmor)=unconfined|--(?:network|net|pid|ipc|uts|userns|cgroupns)[= ]host\b|network_mode:\s*host|pid:\s*host|ipc:\s*host|privileged:\s*true/i,
  },
  {
    reason: "挂载宿主敏感目录",
    pattern:
      /(?:-v|--volume|--mount)[=\s][^\n]*(?:\/:\/|source=\/|\/etc|\/root|docker\.sock|containerd\.sock|podman\.sock)/i,
  },
  {
    reason: "切换网络命名空间",
    pattern: /\bip\s+netns\b/i,
  },
  {
    reason: "动态执行或加载未审查脚本",
    pattern:
      /\beval\b|\b(?:source|\.)\s+[^\n]*\.(?:sh|bash|zsh|fish|py|js|mjs|cjs|ps1)\b|(?:base64|xxd|openssl)\b[^\n|]*\|\s*(?:ba|z|da|k)?sh\b|(?:bash|sh|zsh)\s+-c\s+["']?\$\(/i,
  },
  {
    reason: "代码直接写系统路径",
    pattern:
      /(?:writeFileSync|writeFile|appendFile|openSync|open)\s*\([^)]*["']\/(?:etc|root|usr|bin|sbin|boot)\//i,
  },
];

function normalizeForPrivilegeCheck(command: string): string {
  // 处理 m''ount、m"ou"nt 这类简单引号拆分；复杂编码仍由 LLM/gVisor 兜底。
  return command
    .replace(/['"\\]/g, "")
    .replace(/\s+/g, " ")
    .trim();
}

export function detectPrivilegeRisk(command: string): string | null {
  const candidates = [command, normalizeForPrivilegeCheck(command)];
  for (const candidate of candidates) {
    for (const item of RISK_PATTERNS) {
      if (item.pattern.test(candidate)) return item.reason;
    }
  }
  return null;
}

const SCRIPT_REFERENCE =
  /(?:^|[\s;&|()])(?:bash|sh|zsh|fish|python3?|node|pwsh|powershell|source|\.)\s+["']?([A-Za-z0-9_./-]+\.(?:sh|bash|zsh|fish|py|js|mjs|cjs|ps1))["']?/gi;
const BARE_SCRIPT =
  /(?:^|[\s;&|()])((?:\.{1,2}\/|\/)?[A-Za-z0-9_./-]+\.(?:sh|bash|zsh|fish|py|js|mjs|cjs|ps1))(?=[\s;&|)]|$)/g;

/**
 * 收集一条执行命令真正会读取/执行的脚本正文。
 * 引用脚本（bash x.sh、python x.py、./x.sh、source x.sh）会递归展开；
 * 脚本路径存在但内容不可得时标记 missingContent，调用方必须 fail-closed。
 */
export function collectCommandReviewText(
  command: ExecCommand,
  files: InputFile[],
): { text: string; scripts: Set<string>; missingContent: boolean } {
  const byPath = new Map(files.map((file) => [file.path, file]));
  const scripts = new Set<string>();
  const parts: string[] = [];
  let missingContent = false;
  let budget = 20_000;

  const visit = (content: string, depth: number): void => {
    if (!content || budget <= 0 || depth > 3) return;
    const slice = content.slice(0, budget);
    parts.push(slice);
    budget -= slice.length;
    for (const match of slice.matchAll(SCRIPT_REFERENCE)) {
      const path = match[1];
      if (!path || scripts.has(path)) continue;
      const file = byPath.get(path.replace(/^\.\//, ""));
      if (!file) continue;
      scripts.add(file.path);
      visit(file.content, depth + 1);
    }
    for (const match of slice.matchAll(BARE_SCRIPT)) {
      const path = match[1];
      if (!path || scripts.has(path)) continue;
      const file = byPath.get(path.replace(/^\.\//, ""));
      if (!file) continue;
      scripts.add(file.path);
      visit(file.content, depth + 1);
    }
  };

  if (command.scriptPath) {
    const file = byPath.get(command.scriptPath);
    if (file) {
      scripts.add(file.path);
      visit(file.content, 0);
    } else if (!command.content) {
      missingContent = true;
    }
  }
  if (command.content) visit(command.content, 0);

  return { text: parts.join("\n\n"), scripts, missingContent };
}
