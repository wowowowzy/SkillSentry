import { describe, expect, it } from "vitest";
import {
  extractSkillHubPackage,
  looksLikeRemoteInstall,
} from "../src/ingest/skillhub.js";

describe("SkillHub install text", () => {
  it("识别 skillhub.md 安装指令中的包名", () => {
    expect(
      extractSkillHubPackage(
        "请根据 https://skillhub.cn/install/skillhub.md，安装 @ake/dev-god。",
      ),
    ).toBe("@ake/dev-god");
  });

  it("没有 skillhub 上下文时不误判普通包名", () => {
    expect(extractSkillHubPackage("请安装 @ake/dev-god。")).toBeNull();
  });

  it("缺少包名时返回 null", () => {
    expect(extractSkillHubPackage("请根据 https://skillhub.cn/install/skillhub.md 安装。")).toBeNull();
  });

  it("识别远程安装说明", () => {
    expect(
      looksLikeRemoteInstall(
        "请根据 https://skillhub.cn/install/skillhub.md，安装 @ake/dev-god。",
      ),
    ).toBe(true);
    expect(looksLikeRemoteInstall("请下载 https://example.com/skill.zip 并安装")).toBe(true);
    expect(looksLikeRemoteInstall("这是一个普通的技能描述，没有远程安装")).toBe(false);
  });
});
