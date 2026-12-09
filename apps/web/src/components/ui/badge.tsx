import * as React from "react";
import { cva, type VariantProps } from "class-variance-authority";
import { cn } from "@/lib/utils";

const badgeVariants = cva(
  "inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-xs font-medium leading-none transition-colors",
  {
    variants: {
      variant: {
        default: "border-blue-100 bg-blue-50 text-primary",
        secondary: "border-slate-200 bg-slate-100 text-slate-600",
        outline: "border-border bg-card text-slate-600",
        critical: "border-red-200 bg-red-50 text-red-700",
        high: "border-orange-200 bg-orange-50 text-orange-700",
        medium: "border-amber-200 bg-amber-50 text-amber-800",
        low: "border-sky-200 bg-sky-50 text-sky-700",
        info: "border-slate-200 bg-slate-100 text-slate-600",
        success: "border-emerald-200 bg-emerald-50 text-emerald-700",
      },
    },
    defaultVariants: { variant: "default" },
  },
);

export interface BadgeProps
  extends React.HTMLAttributes<HTMLDivElement>,
    VariantProps<typeof badgeVariants> {}

export function Badge({ className, variant, children, ...props }: BadgeProps): React.JSX.Element {
  const showDot =
    variant === "critical" ||
    variant === "high" ||
    variant === "medium" ||
    variant === "low" ||
    variant === "info" ||
    variant === "success";
  return (
    <div className={cn(badgeVariants({ variant }), className)} {...props}>
      {showDot && <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-current" />}
      {children}
    </div>
  );
}
