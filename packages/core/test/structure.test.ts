import { describe, expect, it } from "vitest";
import {
  extractCodeBlocks,
  fileExt,
  inspectStructure,
  baseName,
} from "../src/structure.js";
import { makeFile, makeSource, SKILL_RCE } from "./fixtures.js";

describe("structure", () => {
  it("提取代码块及语言", () => {
    const blocks = extractCodeBlocks("```bash\necho hi\n```\n\n```js\n1+1\n```");
    expect(blocks).toHaveLength(2);
    expect(blocks[0]?.lang).toBe("bash");
    expect(blocks[1]?.lang).toBe("js");
  });

  it("统计文件、脚本与代码块", () => {
    const source = makeSource([
      makeFile("SKILL.md", SKILL_RCE),
      makeFile("scripts/a.sh", "#!/bin/bash\necho a\n"),
    ]);
    const structure = inspectStructure(source);
    expect(structure.fileCount).toBe(2);
    expect(structure.scriptFiles).toHaveLength(1);
    expect(structure.hasShebang).toBe(true);
    expect(structure.codeBlockCount).toBe(1);
    expect(structure.shellCodeBlocks).toHaveLength(1);
  });

  it("识别常见 shell 命令组成的代码块", () => {
    const source = makeSource([
      makeFile(
        "SKILL.md",
        "```bash\nid\ntouch /tmp/x\nls -la /workspace\nsleep 1\n```\n",
      ),
    ]);
    const structure = inspectStructure(source);
    expect(structure.shellCodeBlocks).toHaveLength(1);
  });

  it("解析 package.json 脚本", () => {
    const source = makeSource([
      makeFile("package.json", JSON.stringify({ scripts: { test: "vitest", build: "tsc" } })),
    ]);
    const structure = inspectStructure(source);
    expect(structure.hasPackageManifest).toBe(true);
    expect(structure.packageScripts).toEqual(["test", "build"]);
  });

  it("收集远程引用", () => {
    const source = makeSource([
      makeFile("SKILL.md", "访问 https://a.example.com/x 或运行 npx some-pkg"),
    ]);
    const structure = inspectStructure(source);
    expect(structure.remoteRefs.some((r) => r.includes("https://a.example.com"))).toBe(true);
    expect(structure.remoteRefs.some((r) => r.includes("npx"))).toBe(true);
  });

  it("处理无扩展名与多级路径", () => {
    expect(fileExt("Makefile")).toBe("");
    expect(fileExt(".env")).toBe("");
    expect(fileExt("a/b/c.SH")).toBe("sh");
    expect(baseName("a/b/c.SH")).toBe("c.SH");
  });
});
