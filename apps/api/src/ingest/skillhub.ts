import { promises as fs } from "node:fs";
import os from "node:os";
import path from "node:path";
import { AppError, LIMITS } from "@skillsecurity/shared";
import { assertPublicHttpUrl, ingestZip, type IngestResult } from "./index.js";

const SKILLHUB_SPEC = /@([A-Za-z0-9][A-Za-z0-9_.-]{0,63})\/([A-Za-z0-9][A-Za-z0-9_.-]{0,63})/;
const URL_RE = /https?:\/\/[^\s"'<>)\]]+/gi;
const ZIP_URL_RE = /https?:\/\/[^\s"'<>)\]]+\.zip(?:\?[^\s"'<>)\]]*)?/gi;
const DOWNLOAD_URL = "https://api.skillhub.cn/api/v1/download";
const FETCH_TIMEOUT_MS = 30_000;
const MAX_DOCUMENT_BYTES = 512 * 1024;

export function extractSkillHubPackage(text: string): string | null {
  if (!/skillhub(?:\.cn)?/i.test(text)) return null;
  const match = SKILLHUB_SPEC.exec(text);
  return match ? `@${match[1]}/${match[2]}` : null;
}

function extractUrls(text: string): string[] {
  const urls = new Set<string>();
  for (const match of text.matchAll(URL_RE)) {
    const value = match[0].replace(/[),.;!?]+$/, "");
    if (value) urls.add(value);
  }
  return [...urls];
}

function isZipUrl(value: string): boolean {
  try {
    return /\.zip$/i.test(new URL(value).pathname);
  } catch {
    return false;
  }
}

export function looksLikeRemoteInstall(text: string): boolean {
  return (
    /skillhub(?:\.cn)?/i.test(text) ||
    /请根据[^\n]{0,200}(?:安装|install)/i.test(text) ||
    /\binstall\s+@[A-Za-z0-9_.-]+\//i.test(text) ||
    /(?:下载|download)[^\n]{0,80}\.zip/i.test(text) ||
    /(?:安装|install)[^\n]{0,120}https?:\/\//i.test(text) ||
    /https?:\/\/[^\n]{0,200}(?:安装|install)/i.test(text)
  );
}

async function fetchBuffer(
  rawUrl: string,
  maxBytes: number,
  accept: "document" | "archive",
): Promise<{ buffer: Buffer; url: URL; filename: string }> {
  let url = await assertPublicHttpUrl(rawUrl);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);
  try {
    for (let redirects = 0; redirects <= 3; redirects += 1) {
      const response = await fetch(url, {
        redirect: "manual",
        signal: controller.signal,
        headers: { "user-agent": "SkillSecurity/0.1.0" },
      });
      if (response.status >= 300 && response.status < 400) {
        const location = response.headers.get("location");
        if (!location) throw new AppError("UNPROCESSABLE", "远程资源重定向缺少 Location");
        url = await assertPublicHttpUrl(new URL(location, url).toString());
        continue;
      }
      if (!response.ok) {
        throw new AppError("UNPROCESSABLE", `远程资源下载失败（HTTP ${response.status}）`);
      }
      if (accept === "document") {
        const type = (response.headers.get("content-type") ?? "").toLowerCase();
        if (
          type &&
          !type.includes("text/") &&
          !type.includes("json") &&
          !type.includes("markdown") &&
          !type.includes("octet-stream")
        ) {
          throw new AppError("UNPROCESSABLE", "安装说明不是可读取的文本资源");
        }
      }
      const length = Number(response.headers.get("content-length") ?? "0");
      if (Number.isFinite(length) && length > maxBytes) {
        throw new AppError("TOO_LARGE", "远程资源超过大小限制");
      }
      const buffer = Buffer.from(await response.arrayBuffer());
      if (buffer.length > maxBytes) throw new AppError("TOO_LARGE", "远程资源超过大小限制");
      if (buffer.length === 0) throw new AppError("UNPROCESSABLE", "远程资源为空");
      const disposition = response.headers.get("content-disposition") ?? "";
      const filename =
        /filename="?([^";]+)"?/i.exec(disposition)?.[1] ??
        path.basename(url.pathname) ??
        "download.zip";
      return { buffer, url, filename };
    }
    throw new AppError("UNPROCESSABLE", "远程资源重定向次数过多");
  } catch (error) {
    if (error instanceof AppError) throw error;
    if (error instanceof Error && error.name === "AbortError") {
      throw new AppError("UNPROCESSABLE", "远程资源下载超时");
    }
    throw new AppError(
      "UNPROCESSABLE",
      error instanceof Error
        ? `远程资源下载失败：${error.message.slice(0, 200)}`
        : "远程资源下载失败",
    );
  } finally {
    clearTimeout(timer);
  }
}

async function ingestDownloadedZip(
  ref: string,
  maxBytes: number,
  fetcher: () => Promise<{ buffer: Buffer; filename: string }>,
): Promise<IngestResult> {
  const tempDir = await fs.mkdtemp(path.join(os.tmpdir(), "skillsecurity-install-"));
  try {
    const { buffer, filename } = await fetcher();
    if (buffer.length > maxBytes) throw new AppError("TOO_LARGE", "Skill 包超过大小限制");
    await fs.writeFile(path.join(tempDir, "package.zip"), buffer);
    const result = await ingestZip(filename, buffer);
    return { ...result, type: "zip", ref };
  } finally {
    await fs.rm(tempDir, { recursive: true, force: true }).catch(() => undefined);
  }
}

export async function downloadSkillHubPackage(spec: string): Promise<{
  filename: string;
  buffer: Buffer;
}> {
  const response = await fetchBuffer(
    `${DOWNLOAD_URL}?slug=${encodeURIComponent(spec)}`,
    LIMITS.ZIP_MAX_BYTES,
    "archive",
  );
  return { filename: response.filename, buffer: response.buffer };
}

export async function resolveSkillHubText(text: string): Promise<IngestResult | null> {
  const spec = extractSkillHubPackage(text);
  if (!spec) return null;
  return ingestDownloadedZip(spec, LIMITS.ZIP_MAX_BYTES, () => downloadSkillHubPackage(spec));
}

async function downloadArchive(url: string): Promise<IngestResult> {
  return ingestDownloadedZip(url, LIMITS.ZIP_MAX_BYTES, async () => {
    const response = await fetchBuffer(url, LIMITS.ZIP_MAX_BYTES, "archive");
    return { filename: response.filename.endsWith(".zip") ? response.filename : "skill.zip", buffer: response.buffer };
  });
}

/**
 * 通用远程安装说明解析：
 * 1. SkillHub 包指令 → 下载 SkillHub zip；
 * 2. 直接 zip 链接 → 下载 zip；
 * 3. 安装说明 URL → 读取文档，继续查找 SkillHub 包或 zip 链接。
 * 解析不出真实制品时返回 null，调用方应明确提示，而不是假装扫描了安装说明。
 */
export async function resolveInstallText(text: string): Promise<IngestResult | null> {
  if (!looksLikeRemoteInstall(text)) return null;

  const skillHubSpec = extractSkillHubPackage(text);
  if (skillHubSpec) return resolveSkillHubText(text);

  const urls = extractUrls(text);
  const directZip = urls.find(isZipUrl);
  if (directZip) return downloadArchive(directZip);

  for (const pageUrl of urls.slice(0, 3)) {
    let pageUrlFinal: URL;
    let document: string;
    try {
      const page = await fetchBuffer(pageUrl, MAX_DOCUMENT_BYTES, "document");
      pageUrlFinal = page.url;
      document = page.buffer.toString("utf8");
    } catch {
      continue;
    }
    const spec = extractSkillHubPackage(document);
    if (spec) return resolveSkillHubText(document);
    const absoluteZip = [...document.matchAll(ZIP_URL_RE)][0]?.[0]?.replace(/[),.;!?]+$/, "");
    const relativeZip = /(?:href=["']|\(|\s)((?:\/|\.{1,2}\/)[^\s"'<>)]+\.zip(?:\?[^\s"'<>)]*)?)/i.exec(
      document,
    )?.[1];
    const zip = absoluteZip ?? (relativeZip ? new URL(relativeZip, pageUrlFinal).toString() : null);
    if (zip) return downloadArchive(zip);
  }

  throw new AppError(
    "UNPROCESSABLE",
    "已识别为远程安装说明，但没有解析出可下载的 skill 包；请上传 zip 或提供包名",
  );
}
