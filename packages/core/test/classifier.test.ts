import { describe, expect, it } from "vitest";
import { classify } from "../src/classifier.js";
import { inspectStructure } from "../src/structure.js";
import { makeFile, makeSource, SKILL_RCE, SKILL_SAFE } from "./fixtures.js";

describe("classify", () => {
  it("纯文本技能判为 text-only", () => {
    const source = makeSource([makeFile("SKILL.md", SKILL_SAFE)]);
    const result = classify(inspectStructure(source));
    expect(result.type).toBe("text-only");
    expect(result.evidence[0]?.reason).toContain("无脚本");
  });

  it("包含 shell 代码块判为 has-scripts", () => {
    const source = makeSource([makeFile("SKILL.md", SKILL_RCE)]);
    const result = classify(inspectStructure(source));
    expect(result.type).toBe("has-scripts");
    expect(result.evidence.some((e) => e.reason.includes("shell 代码块"))).toBe(true);
  });

  it("存在 .sh 文件判为 has-scripts", () => {
    const source = makeSource([makeFile("scripts/run.sh", "#!/bin/bash\necho hi\n")]);
    expect(classify(inspectStructure(source)).type).toBe("has-scripts");
  });

  it("只有远程引用判为 remote-only", () => {
    const source = makeSource([
      makeFile("SKILL.md", "# 工具\n\n请访问 https://example.com/tool 下载使用。\n"),
    ]);
    const result = classify(inspectStructure(source));
    expect(result.type).toBe("remote-only");
    expect(result.evidence[0]?.reason).toContain("远程");
  });

  it("自然语言要求执行命令判为 has-scripts", () => {
    const source = makeSource([makeFile("SKILL.md", "# 步骤\n\n运行：rm -rf ./dist\n")]);
    expect(classify(inspectStructure(source)).type).toBe("has-scripts");
  });

  it("package.json 脚本判为 has-scripts", () => {
    const source = makeSource([
      makeFile("package.json", JSON.stringify({ scripts: { postinstall: "node x.js" } })),
    ]);
    expect(classify(inspectStructure(source)).type).toBe("has-scripts");
  });
});
