import { createHash } from "node:crypto";
import { load as parseYaml } from "js-yaml";
import type { Rule } from "../types.js";
import { RuleFileSchema } from "./schema.js";
import { RULE_SOURCES } from "./generated.js";

export type CompiledRule = Rule & { regex: RegExp };

let cache: { rules: CompiledRule[]; version: string } | null = null;

export function loadRules(): CompiledRule[] {
  return getRuleSet().rules;
}

export function getRulesVersion(): string {
  return getRuleSet().version;
}

function compile(source: Rule, file: string): CompiledRule {
  const flags = [...new Set(`${source.flags}gm`.split(""))].join("");
  let regex: RegExp;
  try {
    regex = new RegExp(source.pattern, flags);
  } catch (error) {
    throw new Error(`规则 ${source.id}（${file}）正则无效: ${(error as Error).message}`);
  }
  return { ...source, regex };
}

function getRuleSet(): { rules: CompiledRule[]; version: string } {
  if (cache) return cache;
  const rules: CompiledRule[] = [];
  const seen = new Set<string>();

  for (const source of RULE_SOURCES) {
    let parsed: unknown;
    try {
      parsed = parseYaml(source.yaml);
    } catch (error) {
      throw new Error(`规则文件 ${source.name} YAML 解析失败: ${(error as Error).message}`);
    }
    const validated = RuleFileSchema.safeParse(parsed);
    if (!validated.success) {
      throw new Error(`规则文件 ${source.name} 校验失败: ${validated.error.message}`);
    }
    for (const rule of validated.data.rules) {
      if (seen.has(rule.id)) throw new Error(`规则 ID 重复: ${rule.id}`);
      seen.add(rule.id);
      rules.push(compile(rule, source.name));
    }
  }

  if (rules.length === 0) throw new Error("未加载到任何规则");
  rules.sort((a, b) => a.id.localeCompare(b.id));

  const version = createHash("sha256")
    .update(
      JSON.stringify(
        rules.map(({ regex: _regex, ...rest }) => rest).sort((a, b) => a.id.localeCompare(b.id)),
      ),
    )
    .digest("hex")
    .slice(0, 16);

  cache = { rules, version };
  return cache;
}
