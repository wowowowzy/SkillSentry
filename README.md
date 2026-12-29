# SkillSecurity

Agent 技能安全扫描服务。用户提交技能文本、Markdown 文件、`zip` 包或 Git 仓库，系统用**确定性流水线**完成解析、分类、静态规则、语义审查（可选）与沙箱动态执行（可选），输出带证据、覆盖范围和免责声明的风险报告。

> 安全是第一属性：默认「LLM 会被注入、沙箱会运行恶意代码」。LLM 没有任何工具权限，流水线不由 LLM 决定，任何安全步骤失败都 **fail closed**。

首次使用前必须同意站内《用户协议与免责声明》：扫描结果仅供安全参考，可能存在误报/漏报，作者与运营者不承担使用本服务或安装第三方技能造成的损失。

## 文档

- [docs/架构说明.md](docs/架构说明.md)：目录结构、扫描流水线、信任边界、运行方式与已知限制
- [docs/开发计划.md](docs/开发计划.md)：最初的实现规格与验收标准
- 代码在 `apps/`、`packages/`、`sandbox-runner/`，文档统一放在 `docs/`。

## 架构

```
浏览器 React SPA
   │  /api（cookie 会话）
   ▼
Fastify API（唯一有权限者）
   ├─ better-auth / 配额 / 限流 / CSRF
   ├─ 确定性流水线：ingest → structure → classify → static → llm → sandbox → report
   ├─ 单并发 SQLite jobs worker
   ├─ Analyzer（只复核静态命中：真风险 / 误报 / 不确定）
   ├─ Narrator（只读报告、看不到原始文本）
   └─ SQLite（Drizzle）
        │ HMAC 签名请求
        ▼
sandbox-runner（独立容器/主机）
   ├─ runner（dry-run，访客）
   └─ runner-gvisor（登录用户）：非特权容器（uid 65534、drop all caps、
      no-new-privileges、自定义 seccomp、内存限额）+ rootless gVisor runsc
      （只读 rootfs、OCI user namespace 映射、空 capabilities、默认断网、诱饵文件）
```

### 安全边界

| 层 | 机制 |
|---|---|
| LLM | 无工具、无文件/网络/DB 权限；输入包在 `UNTRUSTED_DATA` 中并清洗控制字符；输出严格 zod 校验；只复核静态命中，不新增发现，critical / certain 命中不会被抹掉 |
| 流水线 | 阶段顺序写死；分类器、规则、打分全部是纯函数；任何引擎失败 → `partial`，不输出 A 级「安全」 |
| 沙箱 | L2（gVisor）隔离；一次性沙箱；默认 `--network=none`；只读 rootfs；外层非特权容器 + 内层 rootless gVisor（uid 映射到非特权用户）；诱饵命中至少 D 级；输出限长/净化/校验 |
| 平台 | 全部查询强制 `user_id`；上传/zip/git 有大小与路径限制；日志脱敏；Git 克隆防内网/DNS rebinding |

## 快速开始

要求 Node.js ≥ 20、pnpm 9。仓库使用 workspace：

```bash
corepack pnpm install
corepack pnpm dev          # API :8787 + Web :5173
```

打开 <http://localhost:5173>。未配置 GitHub OAuth 时，所有未登录访问都以「试用用户」身份使用，每天 3 次；登录后每天 10 次。仓库不提供本地免登录后门。

前端字体：钉钉进步体（DingTalk JinBuTi，免费商用，圆角 + 7° 前倾），通过 `cn-fontsource-ding-talk-jin-bu-ti-regular` 按 unicode-range 分片自托管，不依赖 Google Fonts；系统字体（PingFang SC / Microsoft YaHei）作为兜底。界面企业简洁风：浅灰蓝画布（`#f8fafc`）+ 单一企业蓝（`#1e40af`）+ 白色卡片 + 12px 圆角；卡片用 1px 描边与轻阴影建立层级，交互 150ms ease-out，焦点环带 2px offset。

## GitHub 登录

GitHub OAuth 已接入 better-auth，配置好应用即可使用：

1. 打开 <https://github.com/settings/developers> → **New OAuth App**。
2. 填写：
   - Homepage URL：`http://localhost:5173`
   - Authorization callback URL：`http://localhost:5173/api/auth/callback/github`
3. 在 `.env` 中填入：

```bash
WEB_ORIGIN=http://localhost:5173
BETTER_AUTH_SECRET=<至少 16 字符的随机串>
GITHUB_CLIENT_ID=<Client ID>
GITHUB_CLIENT_SECRET=<Client Secret>
```

4. 重启 API，访问 `/login`，点击「使用 GitHub 登录」。

要点：

- 回调地址固定为 `<WEB_ORIGIN><APP_BASE_PATH>/api/auth/callback/github`；本地默认 `APP_BASE_PATH` 为空，即 `http://localhost:5173/api/auth/callback/github`。
- 登录页会自动把 `127.0.0.1` 跳转到 `localhost`，因为 OAuth 的 state cookie 绑定在 `WEB_ORIGIN` 的域名上；也可以直接只用一个域名访问。
- 未配置 OAuth 时，登录页会提示当前可直接以试用用户继续；生产环境缺少 `BETTER_AUTH_SECRET` 会直接启动失败。

## Docker 部署（生产）

前后端在同一个容器（Fastify 直接托管 `apps/web/dist`），执行器 `sandbox-runner` 是独立容器；两个容器由 `docker-compose.yml` 编排为 `skillsecurity` 项目。

```bash
cp .env.production.example .env        # 填写域名、OAuth、LLM、SANDBOX_SECRET
mkdir -p data && chown -R 1000:1000 data
docker compose up -d --build
docker compose ps
curl -s http://127.0.0.1:18089/api/health
```

- `app`：监听容器内 `8787`，宿主机只绑定 `127.0.0.1:18089`，由 Nginx/宝塔反代到 HTTPS 域名或子路径。
- `runner`：访客专用，仅内网 `9000`，不映射端口，`SANDBOX_BACKEND=dry-run`，只做 fail closed，不执行脚本。
- `runner-gvisor`：登录用户专用，`SANDBOX_BACKEND=runsc`，需要宿主机已安装 gVisor `runsc` 与只读 rootfs；未启用 profile 时登录用户会自动回退到 dry-run。
- SQLite 挂载在 `./data`，容器重建不丢数据。
- 子路径部署（如 `https://wowowzy.art/skillsecurity/`）：`.env` 设置 `WEB_ORIGIN=https://wowowzy.art`、`APP_BASE_PATH=/skillsecurity`；构建时 Vite 使用 `VITE_BASE=/skillsecurity/`（Dockerfile 已内置）。Nginx 需把 `/skillsecurity/api/` 反代到容器 `/api/`，其余 `/skillsecurity/` 反代到容器 `/`。
- GitHub OAuth 回调填 `https://<域名><APP_BASE_PATH>/api/auth/callback/github`，例如 `https://wowowzy.art/skillsecurity/api/auth/callback/github`。
- 同域部署，前端与 API 共用同一前缀（`/skillsecurity/api`）；不要把 API 拆到另一个域名，否则 OAuth state cookie 与 CORS 都会变复杂。

### Docker 网络隔离

`app` 同时接入默认网络和内部网络 `sandbox`，`runner` 与 `runner-gvisor` 只接入 `sandbox`：

- `sandbox` 使用 `internal: true`，runner 没有公网出口；
- app 通过 `172.30.0.10` 访问 runner `172.30.0.11:9000` 与 runner-gvisor `172.30.0.12:9000`；
- runner 不能主动访问 app 或外网；
- 宿主机用 `deploy/netguard` 在 runner 的网络命名空间里丢弃 `OUTPUT` 新连接，只允许它响应 app 的请求（脚本会同时处理两个 runner 容器）。

安装 netguard：

```bash
install -m 755 deploy/netguard/skillsecurity-netguard.sh /usr/local/sbin/
install -m 644 deploy/netguard/skillsecurity-netguard.service /etc/systemd/system/
install -m 644 deploy/netguard/skillsecurity-netguard.timer /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now skillsecurity-netguard.timer
systemctl start skillsecurity-netguard.service
```

注意：这是网络层限制，不是针对已突破容器隔离的攻击者的强隔离；它主要阻止 runner 误连、横向访问 app 和访问公网。

### gVisor 沙箱（登录用户）

访客始终走 dry-run；登录用户在配置了 gVisor 时会真实执行脚本。`runner-gvisor` 采用**非特权容器 + rootless gVisor**：

- 外层容器：`user: 65534:65534`、`cap_drop: ALL`、`no-new-privileges`、只读根文件系统、自定义 seccomp 白名单（`deploy/gvisor/seccomp-gvisor.json`）、`mem_limit: 768m`、`pids_limit: 512`；不挂 host cgroup，没有 `SYS_ADMIN/SYS_PTRACE/SYS_CHROOT`。
- 内层 runsc：以容器内非 root 用户（65534）运行，OCI spec 使用 user namespace 单 UID 映射（沙箱内 uid 0 ↔ 宿主机/容器 65534），不带 cgroup namespace、`--ignore-cgroups`；沙箱内 capabilities 全空、`noNewPrivileges`、只读 rootfs、`--network=none`、`/tmp` 为 noexec tmpfs。
- 两层的意义：即使 gVisor 被 0day 逃逸，攻击者落到的也只是无权限、无 capability 的容器用户，还需要再突破 Docker/宿主内核才能影响宿主机。

```bash
# 1. 宿主机安装 gVisor（release-20261229.0 或更新，包含 gvisor-bin/）到 /usr/local/gvisor
# 2. 准备最小只读 rootfs（/opt/skillsecurity/rootfs，全可读、无设备节点、无 shadow/锁文件/setuid）
#    仓库提供 deploy/gvisor/rootfs.Dockerfile；宿主机工作目录 /var/lib/skillsecurity/run 归 65534:65534
# 3. 启动两个 runner（gvisor 走 profile）
docker compose --profile gvisor up -d
# 4. 确认 app 的 SANDBOX_GVISOR_URL 指向 http://runner-gvisor:9000
curl -s http://127.0.0.1:18089/api/health
```

未启用 profile 或未配置 `SANDBOX_GVISOR_URL` 时，登录用户会自动回退到 dry-run，报告里动态执行会标记为未执行。

风险说明：gVisor 不是绝对安全（2026-12 公开过 4 个漏洞组成的逃逸链，受影响 `release-20261019.0`–`release-20261123.2`，`release-20261130.0` 修复；本部署要求保持在最新 release，当前为 `release-20261229.0`）。宿主内核也应及时打补丁（例如 Dirty Wrap / CVE-2026-145930 之类的本地提权对逃逸后的非特权用户仍有意义）。长期高频真实执行仍建议把 `sandbox-runner` 放到独立机器/VM。

## 配额与访客

| 身份 | 每日扫描 | 说明 |
|---|---|---|
| 未登录访客 | 3 次 | 按 IP 计，服务器本地自然日重置；会话用 HMAC 签名 cookie 区分，清 cookie 不能重置额度 |
| 已登录（免费） | 10 次 | 按账号计；首次 GitHub 登录自动建号 |

未登录也可以完整使用扫描、会话与报告；访客之间互相隔离，换浏览器或清 cookie 会失去旧会话，登录后也不会合并访客历史。额度只在扫描真正创建时扣减，摄入失败不消耗次数。游客的会话/扫描/报告保留 **3 天**，之后由清理任务物理删除；访客 cookie 有效期 7 天。

## 语义审查（LLM）

API 与 sandbox-runner 启动时都会自动加载仓库根目录的 `.env`（已存在的环境变量优先，测试环境不加载）。语义审查是可选增强：不配置 `LLM_API_KEY` 时整条链路照常运行，报告标记为 `partial`，不会伪造「安全」结论。

任意 OpenAI 兼容端点都可接入，用 `custom` provider 覆盖地址与模型：

```bash
LLM_PROVIDER=custom
LLM_BASE_URL=https://opencode.ai/inference/openai/v1
LLM_API_KEY=<你的 key>
LLM_MODEL=opencode-go/deepseek-v4.1-flash
LLM_TIMEOUT_MS=30000
```

内置预设：`deepseek` / `qwen` / `glm` / `moonshot`，只填 `LLM_API_KEY` 即可。调用始终使用 `temperature=0`、`response_format=json_object`，请求体不含 `tools`；对 `opencode.ai` 端点会自动附带 `x-opencode-session` 与自有 User-Agent，满足其路由要求。

语义审查采用「static 出候选，LLM 做复核」：只把技能简介、结构摘要、静态命中的证据片段和命中附近少量代码上下文发给模型，不发送全文。模型逐条返回 `true_positive` / `false_positive` / `uncertain`：
- `critical` / `certain` 命中不会被 AI 抹掉；
- 其他命中被判误报时降为 `info` 并保留原因；
- `uncertain` 保留原等级，只追加 AI 原因；
- 模型不新增发现，不能决定最终分数。

即使语义审查超时或失败，报告状态为 `partial`，不会伪造「安全」结论。

### 执行前越权预检

开启真实沙箱后，执行计划不会直接下发给 `runsc`，而是先做一层越权审查：

- 静态 privilege 规则（F 系列）先扫描技能文本和脚本，覆盖 mount/unshare/ptrace/内核模块/系统路径/设备/cgroup/容器运行时/host namespace/账号服务等常见越权命令；脚本文件命中会直接阻止对应脚本执行，文档命中会进入报告并由后续复核判断；
- 确定性规则再检查执行计划，并递归读取 `bash/py/node/source/./脚本` 引用的脚本体；脚本正文不可得时直接拦截；
- 最后把命令和脚本体发给 LLM，判断是否存在提权、逃逸或影响宿主机的意图；
- 只有确定性规则、脚本静态命中检查和 LLM 都放行的命令才会执行；
- 被拦截的命令不会运行，报告会生成 `sandbox-privilege-review` finding，并在“未执行 / 未覆盖”中写明原因；
- LLM 预检失败或返回缺失结果时按保守策略不执行，报告标记 `partial`。

这层是“执行前”额外保护，不替代 gVisor；确定性规则始终生效。


常用命令：

```bash
corepack pnpm typecheck    # 全仓库 TS 严格检查
corepack pnpm test         # Vitest（core / api / sandbox-runner）
corepack pnpm -r test      # 各包单独执行
corepack pnpm test:coverage
corepack pnpm build        # API + Web + sandbox-runner
```

规则源在 `packages/core/rules/*.yaml`，修改后重新生成内嵌规则：

```bash
node packages/core/scripts/build-rules.mjs
```

## 环境变量

复制 `.env.example` 为 `.env`（或直接导出环境变量）：

| 变量 | 说明 |
|---|---|
| `DATABASE_PATH` | SQLite 路径，默认 `./data/skillsecurity.db` |
| `WEB_ORIGIN` | 前端来源，用于 CORS/CSRF 白名单 |
| `APP_BASE_PATH` | 子路径部署前缀（如 `/skillsecurity`），默认空 |
| `WEB_DIST` | 生产同容器托管时的前端构建目录；开发留空 |
| `BETTER_AUTH_SECRET` | 生产必填，≥16 字符 |
| `GITHUB_CLIENT_ID/SECRET` | GitHub OAuth；缺省时只提供试用用户 |
| `LLM_PROVIDER` | `deepseek` / `qwen` / `glm` / `moonshot` / `custom` |
| `LLM_API_KEY` | 不配置则跳过语义审查（报告 `partial`） |
| `LLM_BASE_URL` / `LLM_MODEL` | 覆盖 provider 预设；`custom` 时必填 |
| `LLM_TIMEOUT_MS` | 单次模型调用超时，默认 20000 |
| `LLM_MOCK` | `true` 时不发真实请求，仅跑通链路 |
| `SANDBOX_URL` / `SANDBOX_SECRET` | 访客沙箱（dry-run）地址与 HMAC 密钥；不配则跳过动态执行 |
| `SANDBOX_GVISOR_URL` / `SANDBOX_GVISOR_SECRET` | 登录用户专用 gVisor 沙箱地址与密钥；`_SECRET` 缺省复用 `SANDBOX_SECRET`。不配则登录用户回退到 dry-run |
| `SANDBOX_BACKEND` | runner 侧 `runsc`（真实执行）或 `dry-run`（一律 fail closed） |
| `SANDBOX_ROOTLESS` | runner 侧是否以 rootless 方式运行 runsc，默认 `true`（生产 gVisor runner 必须为 `true`） |
| `SANDBOX_DIRECTFS` | runner 侧是否启用 gVisor DirectFS，默认 `true`；生产 `runner-gvisor` 设为 `false`（走 gofer 文件通道，规避 DirectFS 历史逃逸面） |
| `GIT_ALLOW_LOOPBACK_HOSTS` | 逗号分隔的主机白名单，允许其解析到 `127.0.0.1`（本地 Git 加速器如 FastGithub）。只放宽回环，内网段仍拒绝 |
| `GIT_ALLOWED_HOSTS` | Git 克隆域名白名单，默认 `github.com,gitlab.com,gitee.com,bitbucket.org`；设为 `*` 关闭限制（不建议） |
| `GIT_CLONE_PROXY` | 国内服务器访问 GitHub 超时时使用的克隆代理前缀，如 `https://ghproxy.net/`；只对 `github.com` 生效 |

## 接口

Base `/api`，认证使用 better-auth 的 HttpOnly cookie。

- `POST /api/conversations`、`GET /api/conversations`、`GET /api/conversations/:id/messages`、`DELETE /api/conversations/:id`
- `POST /api/conversations/:id/messages`
  - JSON：`{ "type": "text", "text": "…" }` 或 `{ "type": "git", "gitUrl": "https://…" }`
  - multipart：`file`（.md/.txt/.zip）+ `note`
- `GET /api/scans/:id`、`GET /api/scans/:id/report`
- `GET /api/scans/:id/stream`（SSE，15s 心跳）
- `POST /api/scans/:id/publish`、`DELETE /api/scans/:id`、`POST /api/scans/:id/explain`
- `GET /api/public/reports/:slug`
- `GET /api/me`、`GET /api/me/quota`、`GET /api/health`
- Admin：`GET /api/admin/reports`、`POST /api/admin/scans/:id/review`、`GET /api/admin/stats`

错误统一为 `{ "error": { "code", "message", "retryAfter"? } }`。

## 测试与覆盖率

```bash
corepack pnpm test
corepack pnpm test:coverage
```

当前：10 个测试文件、71 个用例通过；`packages/core` 语句覆盖率约 94%，分支约 74%（门槛 80/70）。

测试覆盖了：文本清洗/脱敏、结构解析、分类器、规则加载、静态扫描、打分（含注入/诱饵最低等级）、报告 fail-closed、确定性执行计划、API 端到端、SSE、公开报告、删除、沙箱 HMAC/OCI/路径安全/strace 解析。

## 沙箱部署

`sandbox-runner` 设计与 API 分离，部署在专用主机，只接受 HMAC 签名请求。

```bash
# 沙箱主机
corepack pnpm --filter @skillsecurity/sandbox-runner build
node sandbox-runner/dist/index.js
```

准备：

1. 安装 gVisor `runsc`（整包解压，保留同目录 `gvisor-bin/`），确认 `runsc --version` 可用。
2. 准备一个最小 rootfs（含 `bash`/`node` 实际需要的解释器；用 `deploy/gvisor/rootfs.Dockerfile` 可生成精简版本），要求所有文件对非特权用户 65534 可读、无设备节点/影子文件/锁文件/setuid，路径由 `SANDBOX_ROOTFS` 指定。runner 每次运行会以 65534 身份复制一份到独立的临时目录，写入 workspace 与诱饵文件，再以只读 rootfs 启动。
3. `SANDBOX_WORK_ROOT` 需对 65534 可写，建议放在专用目录并只清理该目录内容。
4. API 与沙箱机网络隔离；沙箱机不存放任何真实密钥。
5. `SANDBOX_BACKEND=dry-run` 时不会执行任何代码，总是返回 `failed`（fail closed）：访客默认走 dry-run，登录用户在未配置 `SANDBOX_GVISOR_URL` 时也回退到 dry-run。
6. `SANDBOX_ROOTLESS=true` 时，runsc 以当前非 root 用户运行，使用 OCI user namespace 单 UID 映射 + `--ignore-cgroups`；外层容器 cgroup 负责内存/进程数限制。

OCI 安全配置由代码生成（`sandbox-runner/src/oci.ts`）：rootless 模式下 user namespace 将沙箱内 uid 0 映射到当前非特权用户、drop all caps、`noNewPrivileges`、只读 rootfs、无 cgroup namespace、seccomp 拒绝 `mount`/`ptrace`/`bpf`/`kexec` 等危险 syscall；网络由 `runsc --network=none` 关闭；宿主机侧由外层非特权容器的 `cap_drop`/seccomp/只读根文件系统/内存限额提供第二层边界。

## 目录

```
skillsecurity/
├─ apps/
│  ├─ api/               # Fastify + 流水线 + worker + SQLite
│  └─ web/               # React + Vite + Tailwind
├─ packages/
│  ├─ core/              # 解析/分类/规则/打分/报告/执行计划（纯函数）
│  ├─ llm/               # Analyzer + Narrator（无工具）
│  ├─ sandbox-client/    # HMAC 沙箱客户端
│  └─ shared/            # zod schema、类型、常量
├─ sandbox-runner/       # gVisor 执行器（独立部署）
├─ pnpm-workspace.yaml
└─ package.json
```

## 生产部署要点

- Docker Compose 容器：`app`（API + SPA）、`runner`（访客 dry-run 执行器）与可选的 `runner-gvisor`（登录用户 gVisor 执行器，profile `gvisor`）；Nginx/宝塔只反代 `app` 的 `127.0.0.1:18089`，SSE 关闭缓冲（`proxy_buffering off`）。
- 生产必须：强随机 `BETTER_AUTH_SECRET`、`SANDBOX_SECRET`、HTTPS；配置 `GITHUB_CLIENT_ID/SECRET` 才能启用 GitHub 登录。
- 所有外部输入都有大小限制：粘贴 512KB、单文件 5MB、zip 20MB/解压 50MB/500 文件、Git 工作区 100MB、单次扫描 60s、沙箱 30s。

## 诚实边界

- 未检测到问题 **≠** 安全；报告始终展示 `coverage` 与 `disclaimer.limits`。
- 语义审查是概率性的，可能漏报；LLM 发现永远不是「实锤」。
- gVisor 是 OS 级（L2）隔离，不是代码级隔离，也不是绝对隔离。
- 动态验证无法覆盖「检测到沙箱后装乖」的样本。
- 沙箱机本身假设可能失守：因此不存真实密钥、与 API 网络隔离、可一键重建。
