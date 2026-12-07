import { useId } from "react";

import { cn } from "@/lib/utils";

export function BrandMark({ className }: { className?: string }) {
  const uid = useId().replace(/:/g, "");
  return (
    <svg viewBox="0 0 64 64" fill="none" aria-hidden="true" className={cn("size-10 shrink-0", className)}>
      <defs>
        <linearGradient id={`${uid}-bg`} x1="6" y1="3" x2="58" y2="61" gradientUnits="userSpaceOnUse">
          <stop offset="0" stopColor="#1e5848" />
          <stop offset="0.52" stopColor="#12382e" />
          <stop offset="1" stopColor="#091f19" />
        </linearGradient>
        <radialGradient
          id={`${uid}-glow`}
          cx="0"
          cy="0"
          r="1"
          gradientUnits="userSpaceOnUse"
          gradientTransform="translate(44 20) rotate(135) scale(28)"
        >
          <stop offset="0" stopColor="#f6d584" stopOpacity="0.24" />
          <stop offset="0.55" stopColor="#5cc8a2" stopOpacity="0.1" />
          <stop offset="1" stopColor="#5cc8a2" stopOpacity="0" />
        </radialGradient>
        <linearGradient id={`${uid}-shield`} x1="32" y1="9" x2="32" y2="55" gradientUnits="userSpaceOnUse">
          <stop offset="0" stopColor="#8ef0cb" />
          <stop offset="0.6" stopColor="#4ab892" />
          <stop offset="1" stopColor="#2a795e" />
        </linearGradient>
        <linearGradient id={`${uid}-l`} x1="21" y1="18" x2="42" y2="45" gradientUnits="userSpaceOnUse">
          <stop offset="0" stopColor="#f4fff9" />
          <stop offset="1" stopColor="#9be6c9" />
        </linearGradient>
        <linearGradient id={`${uid}-gold`} x1="39" y1="11" x2="52" y2="25" gradientUnits="userSpaceOnUse">
          <stop offset="0" stopColor="#ffebb0" />
          <stop offset="0.55" stopColor="#f2ca70" />
          <stop offset="1" stopColor="#d89938" />
        </linearGradient>
      </defs>
      <rect width="64" height="64" rx="16" fill={`url(#${uid}-bg)`} />
      <rect width="64" height="64" rx="16" fill={`url(#${uid}-glow)`} />
      <rect x="1" y="1" width="62" height="62" rx="15" stroke="#85e7c3" strokeOpacity="0.24" strokeWidth="1.5" />
      <path
        d="M51 28.5V31.5C51 43.3 42.6 51.3 32 55C21.4 51.3 13 43.3 13 31.5V16.5L32 9.5L40 12.5"
        stroke={`url(#${uid}-shield)`}
        strokeWidth="3.2"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      <path d="M22.5 20H29V37.2H42.5L39 43.5H22.5V20Z" fill={`url(#${uid}-l)`} />
      <path
        d="M46 11C46.7 15.6 48.2 17.1 52.8 17.8C48.2 18.5 46.7 20 46 24.6C45.3 20 43.8 18.5 39.2 17.8C43.8 17.1 45.3 15.6 46 11Z"
        fill={`url(#${uid}-gold)`}
      />
    </svg>
  );
}
export function Brand({ compact = false, inverse = false }: { compact?: boolean; inverse?: boolean }) {
  return (
    <span className="flex items-center gap-3">
      <BrandMark />
      {!compact && (
        <span className={cn("leading-none", inverse ? "text-[#eaf5f0]" : "text-foreground")}>
          <span className="block text-[21px] font-semibold tracking-[0.12em]">LANSU</span>
          <span className={cn("mt-1.5 block text-[9px] font-medium tracking-[0.3em]", inverse ? "text-[#88b4a7]" : "text-muted-foreground")}>
            AGENT WORKSPACE
          </span>
        </span>
      )}
    </span>
  );
}
