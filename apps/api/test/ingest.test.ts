import { describe, expect, it } from "vitest";
import { AppError } from "@skillsecurity/shared";
import {
  assertGitHostAllowed,
  assertGitUrl,
  applyGitCloneProxy,
  ingestGit,
  ingestSingleFile,
  ingestText,
  ingestZip,
  isLoopbackProxyAllowed,
} from "../src/ingest/index.js";
import { fetchPublicBuffer } from "../src/ingest/pinned-fetch.js";

/** 最小 ZIP 写入器（仅 store 方式），用于构造攻击/正常样本。 */
function crc32(buffer: Buffer): number {
  let crc = 0xffffffff;
  for (const byte of buffer) {
    crc ^= byte;
    for (let i = 0; i < 8; i += 1) {
      crc = crc & 1 ? (crc >>> 1) ^ 0xedb88320 : crc >>> 1;
    }
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function makeZip(entries: { name: string; data: string; binary?: boolean }[]): Buffer {
  const locals: Buffer[] = [];
  const centrals: Buffer[] = [];
  let offset = 0;

  for (const entry of entries) {
    const name = Buffer.from(entry.name, "utf8");
    const data = entry.binary ? Buffer.from(entry.data, "binary") : Buffer.from(entry.data, "utf8");
    const crc = crc32(data);

    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(0x0800, 6);
    local.writeUInt16LE(0, 8);
    local.writeUInt16LE(0, 10);
    local.writeUInt16LE(0, 12);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(data.length, 18);
    local.writeUInt32LE(data.length, 22);
    local.writeUInt16LE(name.length, 26);
    local.writeUInt16LE(0, 28);
    locals.push(local, name, data);

    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(20, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(0x0800, 8);
    central.writeUInt16LE(0, 10);
    central.writeUInt16LE(0, 12);
    central.writeUInt16LE(0, 14);
    central.writeUInt32LE(crc, 16);
    central.writeUInt32LE(data.length, 20);
    central.writeUInt32LE(data.length, 24);
    central.writeUInt16LE(name.length, 28);
    central.writeUInt16LE(0, 30);
    central.writeUInt16LE(0, 32);
    central.writeUInt16LE(0, 34);
    central.writeUInt16LE(0, 36);
    central.writeUInt32LE(0, 38);
    central.writeUInt32LE(offset, 42);
    centrals.push(central, name);

    offset += local.length + name.length + data.length;
  }

  const centralBuffer = Buffer.concat(centrals);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(0, 4);
  end.writeUInt16LE(0, 6);
  end.writeUInt16LE(entries.length, 8);
  end.writeUInt16LE(entries.length, 10);
  end.writeUInt32LE(centralBuffer.length, 12);
  end.writeUInt32LE(offset, 16);
  end.writeUInt16LE(0, 20);

  return Buffer.concat([...locals, centralBuffer, end]);
}

describe("ingest", () => {
  it("接受文本并生成内容哈希", () => {
    const result = ingestText("# 技能\n\n查询天气。\n");
    expect(result.type).toBe("text");
    expect(result.files).toHaveLength(1);
    expect(result.files[0]?.path).toBe("SKILL.md");
    expect(result.contentHash).toMatch(/^[a-f0-9]{64}$/);
  });

  it("拒绝空文本与二进制单文件", () => {
    expect(() => ingestText("   ")).not.toThrow();
    expect(() => ingestText("")).toThrow(AppError);
    expect(() => ingestSingleFile("a.md", Buffer.from([0, 1, 2, 3]))).toThrow(AppError);
  });

  it("单文件只接受 markdown/txt", () => {
    const result = ingestSingleFile("note.txt", Buffer.from("hello"));
    expect(result.type).toBe("file");
    expect(result.ref).toBe("note.txt");
    expect(() => ingestSingleFile("x.exe", Buffer.from("MZ"))).toThrow(AppError);
  });

  it("解析正常 zip", async () => {
    const zip = makeZip([
      { name: "SKILL.md", data: "# 技能\n\n```bash\necho hi\n```\n" },
      { name: "scripts/run.sh", data: "echo run\n" },
      { name: "logo.png", data: "not-really-a-png", binary: true },
    ]);
    const result = await ingestZip("bundle.zip", zip);
    expect(result.type).toBe("zip");
    expect(result.files.map((f) => f.path)).toContain("SKILL.md");
    expect(result.files.map((f) => f.path)).toContain("scripts/run.sh");
    expect(result.files.find((f) => f.path === "logo.png")?.content).toBe("");
  });

  it("拒绝路径穿越的 zip", async () => {
    const zip = makeZip([{ name: "../escape.md", data: "x" }]);
    await expect(ingestZip("evil.zip", zip)).rejects.toThrow(AppError);
  });

  it("拒绝绝对路径的 zip", async () => {
    const zip = makeZip([{ name: "/etc/passwd", data: "x" }]);
    await expect(ingestZip("evil.zip", zip)).rejects.toThrow(AppError);
  });

  it("拒绝内网与元数据 Git 地址", () => {
    expect(() => assertGitUrl("http://127.0.0.1/repo.git")).toThrow(AppError);
    expect(() => assertGitUrl("http://169.254.169.254/latest/meta-data")).toThrow(AppError);
    expect(() => assertGitUrl("http://10.0.0.1/repo")).toThrow(AppError);
    expect(() => assertGitUrl("file:///etc/passwd")).toThrow(AppError);
    expect(() => assertGitUrl("https://user:pass@github.com/a/b")).toThrow(AppError);
    expect(assertGitUrl("https://github.com/a/b").hostname).toBe("github.com");
  });

  it("内网 Git 在解析前就被拒绝", async () => {
    await expect(ingestGit("http://127.0.0.1/repo.git")).rejects.toThrow(AppError);
  });

  it("仅对显式白名单主机放行回环解析", () => {
    const loopback = [{ address: "127.0.0.1" }, { address: "::1" }];
    expect(isLoopbackProxyAllowed("github.com", loopback, ["github.com"])).toBe(true);
    expect(isLoopbackProxyAllowed("github.com", loopback, [])).toBe(false);
    expect(isLoopbackProxyAllowed("github.com", loopback, ["gist.github.com"])).toBe(false);
    // 白名单不放宽真正的内网段
    expect(isLoopbackProxyAllowed("github.com", [{ address: "10.0.0.5" }], ["github.com"])).toBe(
      false,
    );
    expect(isLoopbackProxyAllowed("github.com", [{ address: "169.254.169.254" }], ["github.com"])).toBe(
      false,
    );
  });

  it("GitHub URL 可按配置拼接克隆代理，其他主机不动", () => {
    const github = new URL("https://github.com/a/b.git");
    expect(applyGitCloneProxy(github, "https://ghproxy.net/").toString()).toBe(
      "https://ghproxy.net/https://github.com/a/b.git",
    );
    expect(applyGitCloneProxy(github, null).toString()).toBe(github.toString());
    const gitee = new URL("https://gitee.com/a/b.git");
    expect(applyGitCloneProxy(gitee, "https://ghproxy.net/").toString()).toBe(gitee.toString());
  });

  it("Git 克隆域名白名单默认只放行主流代码托管", () => {
    const allowed = ["github.com", "gitlab.com", "gitee.com"];
    expect(() => assertGitHostAllowed("github.com", allowed)).not.toThrow();
    expect(() => assertGitHostAllowed("gist.github.com", allowed)).not.toThrow();
    expect(() => assertGitHostAllowed("evil.example", allowed)).toThrow(AppError);
    expect(() => assertGitHostAllowed("github.com.evil.example", allowed)).toThrow(AppError);
    // 空列表表示显式关闭白名单
    expect(() => assertGitHostAllowed("evil.example", [])).not.toThrow();
  });

  it("非白名单 Git 主机在解析与克隆前就被拒绝", async () => {
    await expect(
      ingestGit("https://evil.example/a/b.git", { allowedHosts: ["github.com"] }),
    ).rejects.toThrow(AppError);
  });

  it("远程下载拒绝回环与元数据地址", async () => {
    await expect(
      fetchPublicBuffer("http://127.0.0.1/a.zip", { maxBytes: 1024, timeoutMs: 1000 }),
    ).rejects.toThrow(AppError);
    await expect(
      fetchPublicBuffer("http://169.254.169.254/latest/meta-data", {
        maxBytes: 1024,
        timeoutMs: 1000,
      }),
    ).rejects.toThrow(AppError);
    await expect(
      fetchPublicBuffer("file:///etc/passwd", { maxBytes: 1024, timeoutMs: 1000 }),
    ).rejects.toThrow(AppError);
  });
});
