import type { ReactNode } from "react";

import { Crosshair, Fingerprint, Layers3, LockKeyhole, ShieldCheck, Terminal } from "lucide-react";

import { BrandMark } from "@/components/brand";

import styles from "./auth-scene.module.css";

function WorkflowGraphic() {
  return (
    <div className={styles.workflow} aria-hidden="true">
      <div className={styles.workflowHeading}>
        <span>从目标到证据</span>
        <span>AGENT WORKFLOW</span>
      </div>
      <svg viewBox="0 0 560 258" fill="none" className={styles.workflowCanvas}>
        <title>从攻击面，经 Agent 协作完成工具执行与证据验证</title>
        <defs>
          <pattern id="auth-workflow-grid" width="24" height="24" patternUnits="userSpaceOnUse">
            <circle cx="1" cy="1" r="0.7" fill="#30414a" />
          </pattern>
          <linearGradient id="auth-workflow-line" x1="150" y1="129" x2="430" y2="129" gradientUnits="userSpaceOnUse">
            <stop stopColor="#395650" />
            <stop offset="1" stopColor="#89e9bd" />
          </linearGradient>
        </defs>
        <rect width="560" height="258" fill="url(#auth-workflow-grid)" opacity="0.45" />
        <path
          d="M142 129h42c19 0 16-76 39-76h35M142 129h42c19 0 16 76 39 76h35M312 53h16c24 0 16 76 44 76h27M312 205h16c24 0 16-76 44-76h27"
          stroke="#2d4047"
          strokeWidth="1.3"
        />
        <path d="M142 129h257" stroke="url(#auth-workflow-line)" strokeWidth="1.5" />
        <path d="M142 129h257" className={styles.flowLine} stroke="#a0f0cd" strokeWidth="2" strokeDasharray="5 105" />
        <circle cx="183" cy="129" r="3" fill="#72a691" />
        <circle cx="370" cy="129" r="3" fill="#a0f0cd" />

        <rect x="18" y="90" width="124" height="78" rx="11" fill="#101a21" stroke="#2b3b43" />
        <rect x="32" y="104" width="24" height="24" rx="6" fill="#1a2a30" />
        <path d="M40 112h8v8h-8zM44 108v4m0 8v4m-8-8h4m8 0h4" stroke="#9ab1bb" strokeWidth="1.3" />
        <text x="66" y="115" fill="#7e96a1" fontSize="9" letterSpacing="1.3">
          TARGET
        </text>
        <text x="32" y="149" fill="#dce6ea" fontSize="13">
          目标与攻击面
        </text>

        <rect x="221" y="31" width="107" height="44" rx="8" fill="#111b22" stroke="#293a42" />
        <circle cx="239" cy="53" r="4" stroke="#91a8b0" strokeWidth="1.2" />
        <path d="m242 56 4 4" stroke="#91a8b0" strokeWidth="1.2" strokeLinecap="round" />
        <text x="256" y="58" fill="#a9bac2" fontSize="11">
          侦察与分析
        </text>

        <circle cx="276" cy="129" r="44" stroke="#25473d" strokeWidth="1" strokeDasharray="3 6" />
        <rect x="247" y="100" width="58" height="58" rx="15" fill="#13382e" stroke="#4b8e72" />
        <path
          d="M292.5 126V128.5C292.5 138.3 285.4 145 276 148C266.6 145 259.5 138.3 259.5 128.5V115.6L276 109.5L283 112.1"
          stroke="#6cd4ae"
          strokeWidth="2.4"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
        <path d="M267.8 118.4H273.3V133.2H285L282 138.6H267.8V118.4Z" fill="#d9faec" />
        <path
          d="M288.2 110.8C288.8 114.6 290.1 115.9 293.9 116.5C290.1 117.1 288.8 118.4 288.2 122.2C287.6 118.4 286.3 117.1 282.5 116.5C286.3 115.9 287.6 114.6 288.2 110.8Z"
          fill="#f2ca70"
        />
        <rect x="251" y="168" width="50" height="17" rx="4" fill="#10271f" />
        <text x="262" y="180" fill="#83cba7" fontSize="8" letterSpacing="1.5">
          AGENT
        </text>

        <rect x="221" y="183" width="107" height="44" rx="8" fill="#111b22" stroke="#293a42" />
        <path
          d="m236 200 4 4-4 4m8 0h5"
          stroke="#91a8b0"
          strokeWidth="1.3"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
        <text x="258" y="209" fill="#a9bac2" fontSize="11">
          工具执行
        </text>

        <rect x="399" y="85" width="142" height="88" rx="11" fill="#111f21" stroke="#345749" />
        <rect x="414" y="100" width="25" height="25" rx="7" fill="#203c31" />
        <path d="m421 112 4 4 7-8" stroke="#a8e8bb" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" />
        <text x="449" y="117" fill="#cbead9" fontSize="13">
          证据验证
        </text>
        <path d="M415 140h107m-107 12h68" stroke="#2f4644" strokeWidth="3" strokeLinecap="round" />
      </svg>
      <div className={styles.workflowCaption}>
        <span>
          <span className={styles.legendDot} />
          任务驱动
        </span>
        <span>侦察 · 执行 · 验证</span>
      </div>
    </div>
  );
}

export function AuthScene({ children }: { children: ReactNode }) {
  return (
    <main className={`${styles.scene} ${styles.theme} dark`}>
      <div className={styles.ambient} aria-hidden="true" />
      <header className={styles.header}>
        <div className={styles.brand}>
          <BrandMark />
          <div>
            <span className={styles.brandName}>LANSU</span>
            <span className={styles.brandCaption}>PENTEST AGENT</span>
          </div>
        </div>
        <span className={styles.headerTag}>
          <Terminal aria-hidden="true" />
          AUTONOMOUS SECURITY
        </span>
      </header>

      <div className={styles.body}>
        <section className={styles.story} aria-labelledby="auth-story-title">
          <p className={styles.eyebrow}>
            <span />
            AI 渗透测试 AGENT
          </p>
          <h1 id="auth-story-title" className={styles.headline}>
            深入攻击面，
            <br />
            <span>验证每个发现。</span>
          </h1>
          <p className={styles.description}>
            让智能体协作完成侦察、工具执行与漏洞验证。
            <br className={styles.desktopBreak} />
            从一个目标出发，将每一步探索沉淀为可复现的证据。
          </p>
          <WorkflowGraphic />
          <div className={styles.capabilities}>
            <span>
              <Crosshair aria-hidden="true" />
              资产侦察
            </span>
            <span>
              <Layers3 aria-hidden="true" />
              Agent 协作
            </span>
            <span>
              <ShieldCheck aria-hidden="true" />
              证据验证
            </span>
          </div>
        </section>

        <section className={styles.access} aria-label="工作空间身份验证">
          <div className={styles.cardChrome}>
            <span>
              <Fingerprint aria-hidden="true" />
              工作空间访问
            </span>
            <LockKeyhole aria-hidden="true" />
          </div>
          <div className={styles.cardBody}>{children}</div>
          <div className={styles.cardFooter}>
            <ShieldCheck aria-hidden="true" />
            <span>自主部署，独立掌控你的工作空间。</span>
          </div>
        </section>
      </div>

      <footer className={styles.footer}>
        <span>
          LANSU <span className={styles.footerSlash}>/</span> AI PENTEST WORKSPACE
        </span>
        <span>从目标到行动，从发现到证据。</span>
      </footer>
    </main>
  );
}
