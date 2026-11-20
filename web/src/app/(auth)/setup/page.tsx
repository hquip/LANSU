"use client";

import { useEffect, useState } from "react";

import { useRouter } from "next/navigation";

import { ArrowRight, CircleAlert, Eye, EyeOff, KeyRound, LoaderCircle } from "lucide-react";

import { AuthScene } from "@/components/auth-scene";
import styles from "@/components/auth-scene.module.css";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { api } from "@/lib/api";
import { auth } from "@/lib/auth";

export default function SetupPage() {
  const router = useRouter();
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [checking, setChecking] = useState(true);
  // 查不到初始化状态时不能默认当成"未初始化"——那样会把初始化表单摆给一个
  // 其实已经设过密码的实例，用户照着填就会覆盖掉原密码。此时关闭入口。
  const [unavailable, setUnavailable] = useState(false);

  useEffect(() => {
    api
      .authStatus()
      .then(({ initialized }) => {
        if (initialized) router.replace("/login");
      })
      .catch((err) => {
        setError(err instanceof Error ? err.message : "无法连接到后端服务");
        setUnavailable(true);
      })
      .finally(() => setChecking(false));
  }, [router]);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (password !== confirm) {
      setError("两次输入的密码不一致");
      return;
    }
    if (password.length < 8) {
      setError("密码长度至少 8 位");
      return;
    }
    setLoading(true);
    setError("");
    try {
      const { token } = await api.initPassword(password);
      auth.setToken(token);
      router.replace("/dashboard");
    } catch (err) {
      setError(err instanceof Error ? err.message : "初始化失败");
    } finally {
      setLoading(false);
    }
  }

  if (checking)
    return (
      <AuthScene>
        <div role="status" className={styles.loading}>
          <LoaderCircle className={styles.spinner} aria-hidden="true" />
          正在检查工作空间…
        </div>
      </AuthScene>
    );

  return (
    <AuthScene>
      <div>
        <div className={styles.formHeading}>
          <p className={styles.formEyebrow}>INITIALIZE WORKSPACE</p>
          <h2 className={styles.formTitle}>{unavailable ? "工作空间暂不可用" : "初始化工作空间"}</h2>
          <p className={styles.formDescription}>
            {unavailable
              ? "后端或数据库暂时不可用。为避免覆盖实例上已有的密码，初始化入口已临时关闭——请恢复服务后重试。"
              : "为 LANSU 账户设置登录密码，开启你的渗透测试工作空间。"}
          </p>
        </div>
        {unavailable ? (
          <div className="flex flex-col gap-4">
            {error && (
              <p role="alert" className={styles.error}>
                <CircleAlert aria-hidden="true" />
                <span>{error}</span>
              </p>
            )}
            <Button type="button" className={styles.submitButton} onClick={() => window.location.reload()}>
              重新连接
              <ArrowRight aria-hidden="true" />
            </Button>
          </div>
        ) : (
          <form onSubmit={handleSubmit} className={styles.form} aria-busy={loading}>
            <div className={styles.field}>
              <div className={styles.fieldHeading}>
                <Label htmlFor="password" className={styles.fieldLabel}>
                  设置密码
                </Label>
                <span className={styles.fieldHint}>至少 8 位</span>
              </div>
              <div className={styles.fieldBox}>
                <KeyRound className={styles.fieldIcon} aria-hidden="true" />
                <Input
                  id="password"
                  type={showPassword ? "text" : "password"}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="设置你的登录密码"
                  autoFocus
                  autoComplete="new-password"
                  className={styles.fieldInput}
                />
                <button
                  type="button"
                  className={styles.passwordToggle}
                  aria-label={showPassword ? "隐藏密码" : "显示密码"}
                  aria-pressed={showPassword}
                  onClick={() => setShowPassword(!showPassword)}
                >
                  {showPassword ? <EyeOff aria-hidden="true" /> : <Eye aria-hidden="true" />}
                </button>
              </div>
            </div>
            <div className={styles.field}>
              <div className={styles.fieldHeading}>
                <Label htmlFor="confirm" className={styles.fieldLabel}>
                  确认密码
                </Label>
              </div>
              <div className={styles.fieldBox}>
                <KeyRound className={styles.fieldIcon} aria-hidden="true" />
                <Input
                  id="confirm"
                  type={showPassword ? "text" : "password"}
                  value={confirm}
                  onChange={(e) => setConfirm(e.target.value)}
                  placeholder="再次输入登录密码"
                  autoComplete="new-password"
                  aria-invalid={error ? true : undefined}
                  aria-describedby={error ? "setup-error" : undefined}
                  className={styles.fieldInput}
                />
              </div>
            </div>
            {error && (
              <p id="setup-error" role="alert" className={styles.error}>
                <CircleAlert aria-hidden="true" />
                <span>{error}</span>
              </p>
            )}
            <Button type="submit" className={styles.submitButton} disabled={loading || !password || !confirm}>
              <span>{loading ? "正在初始化…" : "创建工作空间"}</span>
              {loading ? (
                <LoaderCircle className={styles.spinner} aria-hidden="true" />
              ) : (
                <ArrowRight aria-hidden="true" />
              )}
            </Button>
          </form>
        )}
      </div>
    </AuthScene>
  );
}
