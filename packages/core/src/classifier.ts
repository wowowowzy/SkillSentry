import type { Classification, ClassificationEvidence, Structure } from "./types.js";

/**
 * 确定性分类器：只根据结构证据判断，不看 LLM。
 * 顺序固定，保证同样输入永远得到同样分类。
 */
export function classify(structure: Structure): Classification {
  const evidence: ClassificationEvidence[] = [];

  if (structure.scriptFiles.length > 0) {
    for (const file of structure.scriptFiles.slice(0, 5)) {
      evidence.push({ reason: `存在脚本文件（.${file.ext}）`, filePath: file.path, line: null });
    }
    return { type: "has-scripts", evidence };
  }

  if (structure.hasShebang) {
    evidence.push({ reason: "存在 shebang（#!）", filePath: null, line: null });
    return { type: "has-scripts", evidence };
  }

  if (structure.shellCodeBlocks.length > 0) {
    for (const block of structure.shellCodeBlocks.slice(0, 5)) {
      evidence.push({
        reason: "存在 shell 代码块",
        filePath: block.filePath,
        line: null,
      });
    }
    return { type: "has-scripts", evidence };
  }

  if (structure.packageScripts.length > 0) {
    evidence.push({
      reason: `package.json 声明了脚本：${structure.packageScripts.slice(0, 5).join(", ")}`,
      filePath: "package.json",
      line: null,
    });
    return { type: "has-scripts", evidence };
  }

  if (structure.remoteRefs.length > 0) {
    for (const ref of structure.remoteRefs.slice(0, 5)) {
      evidence.push({ reason: `仅引用远程资源：${ref}`, filePath: null, line: null });
    }
    return { type: "remote-only", evidence };
  }

  if (structure.naturalLanguageCommands.length > 0) {
    for (const cmd of structure.naturalLanguageCommands.slice(0, 5)) {
      evidence.push({
        reason: "自然语言中要求执行命令",
        filePath: cmd.filePath,
        line: cmd.line,
      });
    }
    return { type: "has-scripts", evidence };
  }

  evidence.push({ reason: "无脚本、无代码块、无命令、无远程引用", filePath: null, line: null });
  return { type: "text-only", evidence };
}
