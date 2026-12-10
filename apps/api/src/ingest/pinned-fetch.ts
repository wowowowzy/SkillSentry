import http from "node:http";
import https from "node:https";
import type { IncomingHttpHeaders } from "node:http";
import { AppError } from "@skillsecurity/shared";
import { assertGitUrl, resolvePublicHost, type ResolvedAddress } from "./index.js";

const MAX_REDIRECTS = 3;

export type PinnedResponse = {
  url: URL;
  status: number;
  headers: IncomingHttpHeaders;
  buffer: Buffer;
};

/**
 * 用已校验的公网地址建立连接（DNS pinning）。
 * 关键点：解析只做一次，连接直接使用该校验过的 IP，攻击者无法在「校验」与「连接」
 * 之间把域名切回内网（DNS rebinding / TOCTOU）。
 */
function pinnedLookup(addresses: ResolvedAddress[]) {
  return (
    _hostname: string,
    options: { all?: boolean } | number | undefined,
    callback: (...args: unknown[]) => void,
  ): void => {
    const preferred = addresses.find((item) => item.family === 4) ?? addresses[0];
    if (!preferred) {
      callback(new AppError("INVALID_INPUT", "域名没有可用地址"));
      return;
    }
    const wantsAll = typeof options === "object" && options !== null && options.all === true;
    if (wantsAll) {
      callback(null, addresses);
      return;
    }
    callback(null, preferred.address, preferred.family);
  };
}

function requestOnce(
  url: URL,
  addresses: ResolvedAddress[],
  maxBytes: number,
  timeoutMs: number,
): Promise<{ status: number; headers: IncomingHttpHeaders; buffer: Buffer }> {
  return new Promise((resolve, reject) => {
    const transport = url.protocol === "https:" ? https : http;
    let settled = false;
    const finish = (error: Error | null, value?: { status: number; headers: IncomingHttpHeaders; buffer: Buffer }) => {
      if (settled) return;
      settled = true;
      if (error) reject(error);
      else resolve(value as { status: number; headers: IncomingHttpHeaders; buffer: Buffer });
    };

    const request = transport.request(
      {
        protocol: url.protocol,
        hostname: url.hostname,
        port: url.port || undefined,
        path: `${url.pathname}${url.search}`,
        method: "GET",
        // 不复用连接池，避免沿用上一次（可能已变化）的解析结果。
        agent: false,
        lookup: pinnedLookup(addresses) as never,
        headers: {
          host: url.host,
          "user-agent": "SkillSecurity/0.1.0",
          accept: "*/*",
          // 要求明文传输，避免拿到的压缩字节无法按大小/内容判断。
          "accept-encoding": "identity",
        },
      },
      (response) => {
        const status = response.statusCode ?? 0;
        const headers = response.headers;

        if (status >= 300 && status < 400) {
          response.resume();
          finish(null, { status, headers, buffer: Buffer.alloc(0) });
          return;
        }
        if (status < 200 || status >= 300) {
          response.resume();
          finish(null, { status, headers, buffer: Buffer.alloc(0) });
          return;
        }

        const length = Number(headers["content-length"] ?? "0");
        if (Number.isFinite(length) && length > maxBytes) {
          response.destroy();
          finish(new AppError("TOO_LARGE", "远程资源超过大小限制"));
          return;
        }

        const chunks: Buffer[] = [];
        let size = 0;
        response.on("data", (chunk: Buffer) => {
          size += chunk.length;
          if (size > maxBytes) {
            response.destroy();
            finish(new AppError("TOO_LARGE", "远程资源超过大小限制"));
            return;
          }
          chunks.push(chunk);
        });
        response.on("end", () => finish(null, { status, headers, buffer: Buffer.concat(chunks) }));
        response.on("error", (error) =>
          finish(
            error instanceof AppError
              ? error
              : new AppError("UNPROCESSABLE", `远程资源读取失败：${error.message.slice(0, 200)}`),
          ),
        );
      },
    );

    request.setTimeout(timeoutMs, () => {
      request.destroy(new AppError("UNPROCESSABLE", "远程资源下载超时"));
    });
    request.on("error", (error) => {
      if (error instanceof AppError) {
        finish(error);
        return;
      }
      const message =
        (error as NodeJS.ErrnoException).code === "ENOTFOUND"
          ? "无法解析远程资源域名"
          : `远程资源下载失败：${error.message.slice(0, 200)}`;
      finish(new AppError("UNPROCESSABLE", message));
    });
    request.end();
  });
}

/**
 * 带 DNS pinning 的公网下载：
 * - 每一跳重定向都重新校验并重新解析，连接使用校验结果；
 * - 限制总大小与超时；
 * - 仅允许 http(s) 与公网地址。
 */
export async function fetchPublicBuffer(
  rawUrl: string,
  options: { maxBytes: number; timeoutMs: number },
): Promise<PinnedResponse> {
  let url = assertGitUrl(rawUrl);
  for (let hop = 0; hop <= MAX_REDIRECTS; hop += 1) {
    const addresses = await resolvePublicHost(url);
    const result = await requestOnce(url, addresses, options.maxBytes, options.timeoutMs);
    if (result.status >= 300 && result.status < 400) {
      const location = headerValue(result.headers.location);
      if (!location) throw new AppError("UNPROCESSABLE", "远程资源重定向缺少 Location");
      url = assertGitUrl(new URL(location, url).toString());
      continue;
    }
    if (result.status < 200 || result.status >= 300) {
      throw new AppError("UNPROCESSABLE", `远程资源下载失败（HTTP ${result.status}）`);
    }
    if (result.buffer.length === 0) {
      throw new AppError("UNPROCESSABLE", "远程资源为空");
    }
    return { url, ...result };
  }
  throw new AppError("UNPROCESSABLE", "远程资源重定向次数过多");
}

function headerValue(value: string | string[] | undefined): string | undefined {
  if (Array.isArray(value)) return value[0];
  return value;
}
