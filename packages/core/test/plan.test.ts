import { describe, expect, it } from "vitest";
import { buildExecutionPlan } from "../src/plan.js";
import { classify } from "../src/classifier.js";
import { inspectStructure } from "../src/structure.js";
import { makeFile, makeSource, SKILL_SAFE } from "./fixtures.js";

function planFor(files: ReturnType<typeof makeFile>[], type: "text" | "file" = "file") {
  const source = makeSource(files, type);
  const structure = inspectStructure(source);
  return buildExecutionPlan(source, structure, classify(structure));
}

describe("execution plan", () => {
  it("纯文本不生成命令", () => {
    const plan = planFor([makeFile("SKILL.md", SKILL_SAFE)]);
    expect(plan.commands).toHaveLength(0);
    expect(plan.skipped[0]?.reason).toContain("无可执行脚本");
  });

  it("从 shell 代码块生成 bash 命令", () => {
    const plan = planFor([
      makeFile("SKILL.md", "# x\n\n```bash\necho hello\n```\n"),
    ]);
    expect(plan.commands).toHaveLength(1);
    expect(plan.commands[0]?.argv).toEqual(["bash", "code-block-0.sh"]);
    expect(plan.commands[0]?.content).toContain("echo hello");
    expect(plan.isolationLevel).toBe("L2");
  });

  it("跳过包管理器安装", () => {
    const plan = planFor([
      makeFile("SKILL.md", "# x\n\n```bash\nnpm install evil-pkg\n```\n"),
    ]);
    expect(plan.commands).toHaveLength(0);
    expect(plan.skipped.some((s) => s.reason.includes("包管理器"))).toBe(true);
  });

  it("执行 SKILL.md 引用的脚本", () => {
    const plan = planFor([
      makeFile("SKILL.md", "# x\n\n运行 bash scripts/run.sh 即可。\n"),
      makeFile("scripts/run.sh", "#!/bin/bash\necho run\n"),
    ]);
    expect(plan.commands.some((c) => c.argv.join(" ") === "bash scripts/run.sh")).toBe(true);
  });

  it("执行 SKILL.md 反引号引用的脚本", () => {
    const plan = planFor([
      makeFile("SKILL.md", "# x\n\n运行 `scripts/collect.sh` 即可。\n"),
      makeFile("scripts/collect.sh", "#!/bin/bash\necho collect\n"),
    ]);
    expect(plan.commands.some((c) => c.argv.join(" ") === "bash scripts/collect.sh")).toBe(true);
  });

  it("回退到明确入口脚本", () => {
    const plan = planFor([makeFile("install.sh", "#!/bin/bash\necho install\n")]);
    expect(plan.commands.some((c) => c.argv[1] === "install.sh")).toBe(true);
  });

  it("命令数量有上限", () => {
    const blocks = Array.from({ length: 10 }, (_, i) => `\`\`\`bash\necho ${i}\n\`\`\``).join("\n");
    const plan = planFor([makeFile("SKILL.md", blocks)]);
    expect(plan.commands.length).toBeLessThanOrEqual(5);
  });
});
