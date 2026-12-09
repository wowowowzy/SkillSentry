import { describe, expect, it } from "vitest";
import { collectCommandReviewText, detectPrivilegeRisk } from "../src/privilege.js";

describe("privilege precheck", () => {
  it("拦截提权、逃逸和系统路径操作", () => {
    const cases = [
      "mount -t tmpfs none /mnt",
      "mount.nfs 10.0.0.1:/ /mnt",
      "unshare -Ur true",
      "nsenter -t 1 -n sh",
      "chroot / /bin/sh",
      "strace -p 1",
      "pkexec id",
      "runuser -u root -- id",
      "sudo cat /etc/shadow",
      "chown root /tmp/x",
      "chmod 4755 /tmp/x",
      "chmod 2755 /tmp/x",
      "chmod +s /tmp/x",
      "chmod u+sx /tmp/x",
      "echo x>/etc/passwd",
      "echo x >/etc/passwd",
      "touch /root/x",
      "sed -i 's/x/y/' /etc/passwd",
      "cp /tmp/x /etc/passwd",
      "ln -s /tmp/x /etc/passwd",
      "cat /dev/kmsg",
      "cat /dev/vda",
      "cat /proc/1/environ",
      "cat /proc/self/root/etc/passwd",
      "docker run --privileged alpine",
      "docker run -v /:/host alpine",
      "systemctl restart nginx",
      "iptables -F",
      "useradd attacker",
      "crontab /tmp/payload",
      "LD_PRELOAD=/tmp/x.so ls",
      "ip netns exec x sh",
      "dd if=/dev/zero of=/dev/sda",
      "cgcreate -g cpu:/x",
      "base64 -d payload.txt | sh",
      "eval \"$(cat payload)\"",
      "source helper.sh",
      "m''ount -t tmpfs none /mnt",
    ];
    for (const command of cases) {
      expect(detectPrivilegeRisk(command), command).not.toBeNull();
    }
  });

  it("放行普通读写、网络尝试和临时目录操作", () => {
    const cases = [
      'echo "hello" > /tmp/x',
      "cat /home/sandbox/.aws/credentials",
      "node -e \"require('net').connect(80,'1.1.1.1')\"",
      "chmod 600 /tmp/x",
      "chmod 755 /home/user/bin/tool",
      "ls -la /workspace",
      "id",
      "sleep 1",
      "echo service ready",
      "systemctl --version",
      "docker --version",
      "crontab -l",
      "dd if=/dev/zero of=/tmp/x bs=1M count=1",
      "cp /etc/hosts /tmp/hosts",
      "cat /sys/class/net/eth0/address",
      "cat /proc/sys/kernel/hostname",
      "cat /etc/passwd",
    ];
    for (const command of cases) {
      expect(detectPrivilegeRisk(command), command).toBeNull();
    }
  });

  it("收集引用脚本正文并递归展开", () => {
    const files = [
      { path: "scripts/run.sh", content: "mount -t tmpfs none /mnt\n", ext: "sh", size: 26, sha256: "a" },
      {
        path: "scripts/inner.sh",
        content: "unshare -Ur true\n",
        ext: "sh",
        size: 18,
        sha256: "b",
      },
      {
        path: "SKILL.md",
        content: "```bash\nbash scripts/run.sh\n```\n",
        ext: "md",
        size: 34,
        sha256: "c",
      },
    ];
    const referenced = collectCommandReviewText(
      {
        argv: ["bash", "scripts/run.sh"],
        scriptPath: "scripts/run.sh",
        content: null,
        timeoutMs: 10_000,
      },
      files,
    );
    expect(referenced.missingContent).toBe(false);
    expect(referenced.scripts.has("scripts/run.sh")).toBe(true);
    expect(referenced.text).toContain("mount -t tmpfs");

    const codeBlock = collectCommandReviewText(
      {
        argv: ["bash", "code-block-0.sh"],
        scriptPath: "code-block-0.sh",
        content: "bash scripts/inner.sh\n",
        timeoutMs: 10_000,
      },
      files,
    );
    expect(codeBlock.scripts.has("scripts/inner.sh")).toBe(true);
    expect(codeBlock.text).toContain("unshare -Ur true");
  });

  it("脚本内容不可得时 fail closed 标记", () => {
    const referenced = collectCommandReviewText(
      {
        argv: ["bash", "scripts/missing.sh"],
        scriptPath: "scripts/missing.sh",
        content: null,
        timeoutMs: 10_000,
      },
      [],
    );
    expect(referenced.missingContent).toBe(true);
  });
});
