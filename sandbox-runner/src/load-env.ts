import fs from "node:fs";
import path from "node:path";

/**
 * 从当前目录逐级向上查找并加载 .env（Node 20.12+ 的 process.loadEnvFile）。
 * - 真实环境变量优先，文件不会覆盖已注入的值；
 * - 测试环境不加载，避免用例意外连到真实模型或数据库。
 */
function loadEnvFile(): void {
  if (process.env.NODE_ENV === "test") return;

  let dir = process.cwd();
  for (let depth = 0; depth < 5; depth += 1) {
    const candidate = path.join(dir, ".env");
    if (fs.existsSync(candidate)) {
      try {
        process.loadEnvFile(candidate);
      } catch (error) {
        console.warn(`[env] 无法加载 ${candidate}: ${(error as Error).message}`);
      }
      return;
    }
    const parent = path.dirname(dir);
    if (parent === dir) return;
    dir = parent;
  }
}

loadEnvFile();
