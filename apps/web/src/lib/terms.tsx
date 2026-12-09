import type { ReactNode } from "react";

export const TERMS_VERSION = "2026-12-09";
export const TERMS_STORAGE_KEY = `skillsecurity.terms.${TERMS_VERSION}`;

export function hasAcceptedTerms(): boolean {
  try {
    return window.localStorage.getItem(TERMS_STORAGE_KEY) === "accepted";
  } catch {
    return false;
  }
}

export function acceptTerms(): void {
  try {
    window.localStorage.setItem(TERMS_STORAGE_KEY, "accepted");
  } catch {
    // 浏览器禁用 localStorage 时无法持久化，本次会话内仍然放行。
  }
}

export function TermsSection({
  title,
  children,
}: {
  title: string;
  children: ReactNode;
}): React.JSX.Element {
  return (
    <section className="space-y-2">
      <h2 className="text-sm font-semibold text-slate-900">{title}</h2>
      <div className="space-y-2 text-sm leading-[1.75] text-slate-600">{children}</div>
    </section>
  );
}
