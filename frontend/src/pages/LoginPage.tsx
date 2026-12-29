import React, { useState } from 'react'
import { Navigate, useNavigate } from 'react-router-dom'
import { ArrowLeft, ArrowRight, Eye, EyeOff, LockKeyhole, ShieldCheck, UserRound } from 'lucide-react'
import { Appearance, Brand } from '../components/Appearance'
import { CloudArt } from '../components/CloudArt'
import { useAuth } from '../context/AuthContext'
import { Button, Field, Input, Notice } from '../ui'

export function LoginPage() {
  const { user, login, loading } = useAuth()
  const navigate = useNavigate()
  const [username, setUsername] = useState('admin')
  const [password, setPassword] = useState('')
  const [totpRequired, setTotpRequired] = useState(false)
  const [totpCode, setTotpCode] = useState('')
  const [showPassword, setShowPassword] = useState(false)
  const [error, setError] = useState('')
  const [submitting, setSubmitting] = useState(false)

  if (user) return <Navigate to="/dashboard" replace />

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (loading || submitting) return
    setError('')
    setSubmitting(true)
    try {
      await login(username.trim(), password, totpRequired ? totpCode.trim() : undefined)
      navigate('/dashboard', { replace: true })
    } catch (err: any) {
      if (err?.totpRequired) {
        setTotpRequired(true)
        setError('')
      } else {
        setError(err.message || '登录失败')
      }
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <div className="min-h-screen bg-canvas flex flex-col login-view">
      <header className="h-20 px-5 sm:px-10 flex items-center justify-between">
        <Brand />
        <Appearance />
      </header>

      <div className="flex-1 flex items-center justify-center px-4 pt-6 pb-20">
        <div className="w-full max-w-[1060px] grid grid-cols-1 lg:grid-cols-2 gap-10 items-center">
          <div className="hidden lg:flex flex-col items-center gap-4 text-center">
            <div className="w-full max-w-[470px]">
              <CloudArt />
            </div>
            <div>
              <h2 className="text-[30px] font-semibold text-slate-900 tracking-tight">
                Microsoft 365 管理中心
              </h2>
              <p className="text-sm text-slate-500 mt-1.5 leading-relaxed">
                集中管理组织、用户和订阅许可
              </p>
            </div>
          </div>

          <form
            onSubmit={handleSubmit}
            className="w-full max-w-[440px] mx-auto bg-white border border-slate-200/90 rounded-3xl p-6 sm:p-10 shadow-[0_16px_64px_rgba(42,67,124,0.09)] space-y-7"
          >
            <div>
              <h1 className="text-2xl font-semibold text-slate-900 tracking-tight">
                {totpRequired ? '两步验证' : '管理员登录'}
              </h1>
              {totpRequired && (
                <p className="text-xs text-slate-500 mt-1.5">
                  密码验证通过，请输入身份验证器应用中的 6 位动态口令。
                </p>
              )}
            </div>

            {error && <Notice tone="danger">{error}</Notice>}

            {!totpRequired ? (
              <div className="space-y-4">
                <Field label="用户名" htmlFor="login-username">
                  <div className="relative">
                    <UserRound className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
                    <Input
                      id="login-username"
                      value={username}
                      onChange={(e) => setUsername(e.target.value)}
                      autoComplete="username"
                      required
                      className="pl-9 h-12"
                    />
                  </div>
                </Field>

                <Field label="密码" htmlFor="login-password">
                  <div className="relative">
                    <LockKeyhole className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
                    <Input
                      id="login-password"
                      type={showPassword ? 'text' : 'password'}
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      autoComplete="current-password"
                      required
                      autoFocus
                      className="pl-9 pr-10 h-12"
                      placeholder="输入密码"
                    />
                    <button
                      type="button"
                      onClick={() => setShowPassword((v) => !v)}
                      aria-label={showPassword ? '隐藏密码' : '显示密码'}
                      className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-700 cursor-pointer"
                    >
                      {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                    </button>
                  </div>
                </Field>
              </div>
            ) : (
              <div className="space-y-4">
                <Field label="6 位动态口令" htmlFor="login-totp">
                  <div className="relative">
                    <ShieldCheck className="w-4 h-4 text-blue-600 absolute left-3 top-1/2 -translate-y-1/2" />
                    <Input
                      id="login-totp"
                      inputMode="numeric"
                      autoComplete="one-time-code"
                      maxLength={6}
                      value={totpCode}
                      onChange={(e) => setTotpCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
                      required
                      autoFocus
                      className="pl-9 h-12 font-mono tracking-[0.25em] text-base"
                      placeholder="000000"
                    />
                  </div>
                </Field>
                <button
                  type="button"
                  onClick={() => {
                    setTotpRequired(false)
                    setTotpCode('')
                    setError('')
                  }}
                  className="inline-flex items-center gap-1 text-xs text-slate-500 hover:text-slate-800 cursor-pointer"
                >
                  <ArrowLeft className="w-3.5 h-3.5" />
                  返回重新输入密码
                </button>
              </div>
            )}

            <Button
              type="submit"
              variant="primary"
              disabled={loading || (totpRequired && totpCode.length < 6)}
              loading={submitting}
              className="w-full h-12"
            >
              {submitting ? '验证中…' : totpRequired ? '完成验证并登录' : '登录'}
              {!submitting && <ArrowRight className="w-4 h-4" />}
            </Button>
          </form>
        </div>
      </div>
    </div>
  )
}
