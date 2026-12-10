import type { FastifyInstance } from "fastify";

/**
 * 基础安全响应头，等价于 @fastify/helmet 的常用子集，避免新增运行时依赖。
 * 说明：
 * - CSP 允许 'unsafe-inline' 样式（部分组件/库会写内联 style 属性），脚本仍只允许同源。
 * - 图片允许 https:，保留报告里 Markdown 外链图片的原有行为。
 * - HSTS 只在明确是 HTTPS 时下发，避免本地 http 调试被浏览器锁定。
 */
const CSP = [
  "default-src 'self'",
  "base-uri 'self'",
  "object-src 'none'",
  "frame-ancestors 'none'",
  "form-action 'self'",
  "script-src 'self'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data: blob: https:",
  "font-src 'self' data:",
  "connect-src 'self'",
].join("; ");

export function registerSecurityHeaders(app: FastifyInstance): void {
  app.addHook("onSend", async (request, reply, payload) => {
    reply.header("x-content-type-options", "nosniff");
    reply.header("x-frame-options", "DENY");
    reply.header("referrer-policy", "strict-origin-when-cross-origin");
    reply.header("permissions-policy", "camera=(), microphone=(), geolocation=(), payment=()");
    reply.header("cross-origin-opener-policy", "same-origin");
    reply.header("x-dns-prefetch-control", "off");
    reply.header("content-security-policy", CSP);
    if (request.protocol === "https") {
      reply.header("strict-transport-security", "max-age=15552000; includeSubDomains");
    }
    return payload;
  });
}
