import { cn } from "@/lib/utils";

export function BrandMark({className}: {className?: string}) {
 return <svg viewBox="0 0 64 64" fill="none" aria-hidden="true" className={cn("size-10 shrink-0",className)}><rect width="64" height="64" rx="19" fill="#153f3c"/><path d="M18 17v23a7 7 0 0 0 7 7h23" stroke="#d4f5e6" strokeWidth="5" strokeLinecap="round"/><path d="M30 17v10a8 8 0 0 0 8 8h10" stroke="#66c5a9" strokeWidth="5" strokeLinecap="round"/><circle cx="47" cy="18" r="5" fill="#eac782"/></svg>;
}
export function Brand({compact=false,inverse=false}: {compact?:boolean;inverse?:boolean}) {
 return <span className="flex items-center gap-3"><BrandMark/>{!compact && <span className={cn("leading-none",inverse ? "text-[#eaf5f0]" : "text-foreground")}><span className="block text-[21px] font-semibold tracking-[0.12em]">LANSU</span><span className={cn("mt-1.5 block text-[9px] font-medium tracking-[0.3em]",inverse ? "text-[#88b4a7]" : "text-muted-foreground")}>AGENT WORKSPACE</span></span>}</span>;
}
