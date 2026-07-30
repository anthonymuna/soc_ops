import { useState, useEffect } from 'react'
import { Shield, Lock, User, AlertCircle, Cpu, Mail, Phone, QrCode, KeyRound, ArrowLeft, CheckCircle, XCircle } from 'lucide-react'
import QRCode from 'react-qr-code'
import { loginStep1, loginStep2, requestOTP, register, forgotPassword, validateResetToken, verifyPasswordResetCode, resetPassword } from '../auth'

export default function LoginPage({ onLogin }) {
  const [view, setView] = useState('login') // login, register, 2fa, register_success, forgot, verify_reset, reset
  
  // Login State
  const [role, setRole] = useState('user')
  const [serviceNumber, setServiceNumber] = useState('')
  const [password, setPassword] = useState('')
  
  // Register State
  const [regData, setRegData] = useState({
    name: '', service_number: '', rank: '', service: 'Kenya Army',
    unit: '', role: 'Soc Analyst', email: '', phone_number: '',
    password: '', confirm_password: ''
  })
  const [registerResult, setRegisterResult] = useState(null)
  
  // 2FA State
  const [availableMethods, setAvailableMethods] = useState([])
  const [selectedMethod, setSelectedMethod] = useState('authenticator')
  const [otpCode, setOtpCode] = useState('')
  const [totpKey, setTotpKey] = useState('')
  
  // Forgot Password State
  const [resetIdentifier, setResetIdentifier] = useState('')
  const [resetToken, setResetToken] = useState('')
  const [resetCode, setResetCode] = useState('')
  const [newPassword, setNewPassword] = useState('')
  const [confirmNewPassword, setConfirmNewPassword] = useState('')
  const [resendCooldown, setResendCooldown] = useState(0)

  const [error, setError] = useState('')
  const [success, setSuccess] = useState('')
  const [loading, setLoading] = useState(false)
  const seniorRanks = ['MAJ', 'LT COL', 'COL', 'BRIG', 'MAJ GEN', 'LT GEN', 'GEN']
  const canChooseExecutiveDashboard = seniorRanks.includes(regData.rank)

  function updateRegistrationRank(rank) {
    setRegData({
      ...regData,
      rank,
      role: seniorRanks.includes(rank) ? regData.role : 'Soc Analyst'
    })
  }

  useEffect(() => {
    // Check if redirected from email verification
    const params = new URLSearchParams(window.location.search);
    if (params.get('confirmed') === 'true') {
      setSuccess("Account is verified. You can now log in.");
    } else if (params.get('confirmed') === 'invalid') {
      setError("Email confirmation failed or link expired.");
    } else if (params.get('reset_token')) {
      const token = params.get('reset_token')
      setResetToken(token)
      validateToken(token)
    }
  }, []);

  async function validateToken(token) {
    setLoading(true)
    try {
      const res = await validateResetToken(token)
      if (res.valid) {
        setView('reset')
      } else {
        setError(res.error || "Invalid reset token")
        setView('forgot')
      }
    } catch (err) {
      setError("Failed to validate reset link")
      setView('forgot')
    } finally {
      setLoading(false)
    }
  }

  // Resend cooldown timer
  useEffect(() => {
    if (resendCooldown <= 0) return
    const timer = setTimeout(() => setResendCooldown(resendCooldown - 1), 1000)
    return () => clearTimeout(timer)
  }, [resendCooldown])

  // Password complexity checks
  const passwordChecks = [
    { label: '8-12 characters', met: newPassword.length >= 8 && newPassword.length <= 12 },
    { label: 'Uppercase letter', met: /[A-Z]/.test(newPassword) },
    { label: 'Lowercase letter', met: /[a-z]/.test(newPassword) },
    { label: 'Number', met: /\d/.test(newPassword) },
    { label: 'Special character', met: /[!@#$%^&*(),.?":{}|<>]/.test(newPassword) },
    { label: 'Passwords match', met: newPassword.length > 0 && newPassword === confirmNewPassword },
  ]
  const allChecksMet = passwordChecks.every(c => c.met)

  async function handleForgotRequest(e) {
    e.preventDefault()
    setError('')
    setSuccess('')
    setLoading(true)
    try {
      const result = await forgotPassword(resetIdentifier)
      setSuccess(result.message)
      setResetCode('')
      setResendCooldown(60)
      setView('verify_reset')
    } catch (err) {
      setError(err.message || 'Request failed')
    } finally {
      setLoading(false)
    }
  }

  async function handleVerifyResetCode(e) {
    e.preventDefault()
    setError('')
    setSuccess('')
    setLoading(true)
    try {
      const result = await verifyPasswordResetCode(resetIdentifier, resetCode)
      setResetToken(result.token)
      setSuccess(result.message)
      setView('reset')
    } catch (err) {
      setError(err.message || 'Invalid or expired code')
    } finally {
      setLoading(false)
    }
  }

  async function handleResendResetCode() {
    if (resendCooldown > 0) return
    setError('')
    setSuccess('')
    setLoading(true)
    try {
      const result = await forgotPassword(resetIdentifier)
      setSuccess(result.message)
      setResetCode('')
      setResendCooldown(60)
    } catch (err) {
      setError(err.message || 'Could not resend code')
    } finally {
      setLoading(false)
    }
  }

  async function handleResetPassword(e) {
    e.preventDefault()
    setError('')
    setSuccess('')
    if (!allChecksMet) {
      setError('Please meet all password requirements')
      return
    }
    setLoading(true)
    try {
      const result = await resetPassword(resetToken, newPassword, confirmNewPassword)
      setSuccess(result.message || 'Password successfully reset! You can now log in.')
      setResetIdentifier('')
      setResetToken('')
      setNewPassword('')
      setConfirmNewPassword('')
      onLogin()
      
      // Clear URL params
      const url = new URL(window.location)
      url.searchParams.delete('reset_token')
      window.history.replaceState({}, '', url)
      
    } catch (err) {
      setError(err.message || 'Password reset failed')
    } finally {
      setLoading(false)
    }
  }

  async function handleLogin(e) {
    e.preventDefault()
    if (role === 'admin') {
      const form = document.createElement('form')
      form.method = 'POST'
      form.action = `http://${window.location.hostname}:8088/api/auth/admin-sso/`
      
      const userField = document.createElement('input')
      userField.type = 'hidden'
      userField.name = 'username'
      userField.value = serviceNumber
      form.appendChild(userField)

      const passField = document.createElement('input')
      passField.type = 'hidden'
      passField.name = 'password'
      passField.value = password
      form.appendChild(passField)

      document.body.appendChild(form)
      form.submit()
      return
    }

    setError('')
    setSuccess('')
    setLoading(true)
    try {
      const result = await loginStep1(serviceNumber, password)
      setAvailableMethods(result.available_methods || ['authenticator'])
      setSelectedMethod(result.available_methods ? result.available_methods[0] : 'authenticator')
      setTotpKey(result.totp_secret || '')
      setView('2fa')
    } catch (err) {
      setError(err.message || 'Invalid credentials')
    } finally {
      setLoading(false)
    }
  }

  async function handleRequestOTP() {
    setError('')
    setSuccess('')
    setLoading(true)
    try {
      await requestOTP(serviceNumber, selectedMethod)
      setSuccess(`OTP sent via ${selectedMethod}`)
    } catch (err) {
      setError(err.message || 'Failed to send OTP')
    } finally {
      setLoading(false)
    }
  }

  async function handleVerify2FA(e) {
    e.preventDefault()
    setError('')
    setLoading(true)
    try {
      const result = await loginStep2(serviceNumber, otpCode, selectedMethod)
      if (result.message === 'Account is verified.') {
        setSuccess('Account is verified.')
        setTimeout(() => {
          onLogin()
        }, 2000)
      } else {
        onLogin()
      }
    } catch (err) {
      setError(err.message || 'Invalid OTP')
    } finally {
      setLoading(false)
    }
  }

  async function handleRegister(e) {
    e.preventDefault()
    setError('')
    setSuccess('')
    setLoading(true)
    try {
      const result = await register(regData)
      setRegisterResult(result)
      setServiceNumber(regData.service_number)
      setSelectedMethod('authenticator')
      setView('register_success')
    } catch (err) {
      setError(err.message || 'Registration failed')
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="min-h-screen grid-bg flex items-center justify-center p-4">
      <div className="absolute inset-0 overflow-hidden pointer-events-none">
        <div className="absolute top-1/3 left-1/2 -translate-x-1/2 -translate-y-1/2
                        w-96 h-96 bg-sky-500/5 dark:bg-cyan-500/5 rounded-full blur-3xl" />
      </div>

      <div className={`relative w-full ${view === 'register' ? 'max-w-2xl' : 'max-w-sm'}`}>
        {/* Header */}
        <div className="text-center mb-8">
          <div className="inline-flex items-center justify-center w-20 h-20 mb-4 bg-white/5 rounded-xl">
            <img src="/logo.jpeg" alt="Logo" className="w-full h-full object-contain rounded-xl shadow-md" />
          </div>
          <h1 className="text-2xl font-bold text-slate-800 dark:text-slate-100 tracking-widest">
            NGAO SOC
          </h1>
          <p className="text-slate-400 text-xs mt-1 tracking-wider uppercase">
            AI Cyber Threat Detection
          </p>
        </div>

        {/* Success / Error Banners */}
        {success === "Account is verified." && (
          <div className="mb-4 p-3 bg-green-500/20 border border-green-500/50 rounded-lg flex items-center gap-2">
            <div className="w-2 h-2 rounded-full bg-green-400" />
            <p className="text-sm text-green-400 font-medium">{success}</p>
          </div>
        )}
        {success && success !== "Account is verified." && (
          <div className="mb-4 p-3 bg-cyan-500/10 border border-cyan-500/30 rounded-lg text-sm text-cyan-400">
            {success}
          </div>
        )}
        {error && (
          <div className="mb-4 p-3 bg-red-500/10 border border-red-500/30 rounded-lg flex items-start gap-2">
            <AlertCircle className="w-4 h-4 text-red-400 mt-0.5 shrink-0" />
            <p className="text-sm text-red-400">{error}</p>
          </div>
        )}

        {/* Main Card */}
        <div className="bg-soc-panel border border-soc-border rounded-xl p-6 shadow-lg">
            
          {/* LOGIN VIEW */}
          {view === 'login' && (
            <>
              <h2 className="text-sm font-semibold text-cyan-400 uppercase tracking-widest mb-6 flex items-center gap-2">
                <Cpu className="w-4 h-4" /> System Login
              </h2>
              <form onSubmit={handleLogin} className="space-y-5">
                <div>
                  <label className="block text-xs text-cyan-400/70 uppercase tracking-wider mb-2 font-semibold">Access Level</label>
                  <select value={role} onChange={e => setRole(e.target.value)}
                          className="w-full bg-black/40 border border-cyan-500/20 rounded-lg p-3 text-sm text-cyan-100 focus:outline-none focus:border-cyan-400">
                    <option value="user" className="bg-[#0a0f18]">SOC Personnel</option>
                    <option value="admin" className="bg-[#0a0f18]">System Admin</option>
                  </select>
                </div>
                <div>
                  <label className="block text-xs text-cyan-400/70 uppercase tracking-wider mb-2 font-semibold">Service Number / Username</label>
                  <div className="relative group">
                    <User className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-cyan-500/50" />
                    <input type="text" value={serviceNumber} onChange={e => setServiceNumber(e.target.value)} required
                           className="w-full bg-black/40 border border-cyan-500/20 rounded-lg pl-10 pr-3 py-3 text-sm text-cyan-100 placeholder-slate-600 focus:outline-none focus:border-cyan-400"
                           placeholder="Enter service number" />
                  </div>
                </div>
                <div>
                  <label className="block text-xs text-cyan-400/70 uppercase tracking-wider mb-2 font-semibold">Password</label>
                  <div className="relative group">
                    <Lock className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-cyan-500/50" />
                    <input type="password" value={password} onChange={e => setPassword(e.target.value)} required
                           className="w-full bg-black/40 border border-cyan-500/20 rounded-lg pl-10 pr-3 py-3 text-sm text-cyan-100 placeholder-slate-600 focus:outline-none focus:border-cyan-400"
                           placeholder="••••••••" />
                  </div>
                </div>
                <button type="submit" disabled={loading}
                        className="w-full bg-cyan-500 hover:bg-cyan-400 text-slate-900 font-bold py-3 px-4 rounded-lg transition-colors flex items-center justify-center gap-2">
                  {loading ? 'Authenticating...' : 'Login'}
                </button>
              </form>
              <div className="mt-4 flex items-center justify-between">
                <button onClick={() => { setError(''); setSuccess(''); setView('forgot') }} className="text-xs text-amber-400 hover:text-amber-300 transition-colors">
                  Forgot Password?
                </button>
                <button onClick={() => setView('register')} className="text-xs text-cyan-500 hover:text-cyan-400 transition-colors">
                  Register here
                </button>
              </div>
            </>
          )}

          {/* 2FA VIEW */}
          {view === '2fa' && (
            <>
              <h2 className="text-sm font-semibold text-cyan-400 uppercase tracking-widest mb-6 flex items-center gap-2">
                <Shield className="w-4 h-4" /> Two-Factor Authentication
              </h2>
              <form onSubmit={handleVerify2FA} className="space-y-5">


                <div>
                  <label className="block text-xs text-cyan-400/70 uppercase tracking-wider mb-2 font-semibold">Enter Google Authenticator Code</label>
                  <input type="text" value={otpCode} onChange={e => setOtpCode(e.target.value)} required
                         className="w-full bg-black/40 border border-cyan-500/20 rounded-lg px-3 py-3 text-sm text-cyan-100 placeholder-slate-600 focus:outline-none focus:border-cyan-400 text-center tracking-widest text-lg font-mono"
                         placeholder="000000" maxLength={6} />
                </div>
                <button type="submit" disabled={loading}
                        className="w-full bg-cyan-500 hover:bg-cyan-400 text-slate-900 font-bold py-3 px-4 rounded-lg transition-colors flex items-center justify-center gap-2">
                  {loading ? 'Verifying...' : 'Verify & Login'}
                </button>
              </form>
              <div className="mt-4 text-center">
                <button onClick={() => setView('login')} className="text-xs text-slate-400 hover:text-slate-300 transition-colors">
                  Cancel
                </button>
              </div>
            </>
          )}

          {/* REGISTER VIEW */}
          {view === 'register' && (
            <>
              <h2 className="text-sm font-semibold text-cyan-400 uppercase tracking-widest mb-6 flex items-center gap-2">
                <User className="w-4 h-4" /> Personnel Registration
              </h2>
              <form onSubmit={handleRegister} className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div>
                  <label className="block text-xs text-cyan-400/70 uppercase tracking-wider mb-1 font-semibold">Full Name</label>
                  <input type="text" value={regData.name} onChange={e => setRegData({...regData, name: e.target.value})} required
                         className="w-full bg-black/40 border border-cyan-500/20 rounded-lg p-2.5 text-sm text-cyan-100 focus:outline-none focus:border-cyan-400" />
                </div>
                <div>
                  <label className="block text-xs text-cyan-400/70 uppercase tracking-wider mb-1 font-semibold">Service Number</label>
                  <input type="text" value={regData.service_number} onChange={e => setRegData({...regData, service_number: e.target.value})} required
                         className="w-full bg-black/40 border border-cyan-500/20 rounded-lg p-2.5 text-sm text-cyan-100 focus:outline-none focus:border-cyan-400" />
                </div>
                <div>
                  <label className="block text-xs text-cyan-400/70 uppercase tracking-wider mb-1 font-semibold">Rank</label>
                  <select value={regData.rank} onChange={e => updateRegistrationRank(e.target.value)} required
                          className="w-full bg-black/40 border border-cyan-500/20 rounded-lg p-2.5 text-sm text-cyan-100 focus:outline-none focus:border-cyan-400">
                    <option value="" disabled className="bg-[#0a0f18]">Select Rank</option>
                    <option value="SPTE" className="bg-[#0a0f18]">SPTE</option>
                    <option value="LC/CPL" className="bg-[#0a0f18]">LC/CPL</option>
                    <option value="CPL" className="bg-[#0a0f18]">CPL</option>
                    <option value="SGT" className="bg-[#0a0f18]">SGT</option>
                    <option value="SSGT" className="bg-[#0a0f18]">SSGT</option>
                    <option value="W0II" className="bg-[#0a0f18]">W0II</option>
                    <option value="W01" className="bg-[#0a0f18]">W01</option>
                    <option value="2LT" className="bg-[#0a0f18]">2LT</option>
                    <option value="LT" className="bg-[#0a0f18]">LT</option>
                    <option value="CAPT" className="bg-[#0a0f18]">CAPT</option>
                    <option value="MAJ" className="bg-[#0a0f18]">MAJ</option>
                    <option value="LT COL" className="bg-[#0a0f18]">LT COL</option>
                    <option value="COL" className="bg-[#0a0f18]">COL</option>
                    <option value="BRIG" className="bg-[#0a0f18]">BRIG</option>
                    <option value="MAJ GEN" className="bg-[#0a0f18]">MAJ GEN</option>
                    <option value="LT GEN" className="bg-[#0a0f18]">LT GEN</option>
                    <option value="GEN" className="bg-[#0a0f18]">GEN</option>
                  </select>
                </div>
                <div>
                  <label className="block text-xs text-cyan-400/70 uppercase tracking-wider mb-1 font-semibold">Service</label>
                  <select value={regData.service} onChange={e => setRegData({...regData, service: e.target.value})}
                          className="w-full bg-black/40 border border-cyan-500/20 rounded-lg p-2.5 text-sm text-cyan-100 focus:outline-none focus:border-cyan-400">
                    <option value="Kenya Army" className="bg-[#0a0f18]">Kenya Army</option>
                    <option value="Kenya Navy" className="bg-[#0a0f18]">Kenya Navy</option>
                    <option value="Kenya Airforce" className="bg-[#0a0f18]">Kenya Airforce</option>
                  </select>
                </div>
                <div>
                  <label className="block text-xs text-cyan-400/70 uppercase tracking-wider mb-1 font-semibold">Unit</label>
                  <input type="text" value={regData.unit} onChange={e => setRegData({...regData, unit: e.target.value})} required
                         className="w-full bg-black/40 border border-cyan-500/20 rounded-lg p-2.5 text-sm text-cyan-100 focus:outline-none focus:border-cyan-400" />
                </div>
                {canChooseExecutiveDashboard && (
                  <div>
                    <label className="block text-xs text-cyan-400/70 uppercase tracking-wider mb-1 font-semibold">Dashboard Access</label>
                    <select value={regData.role} onChange={e => setRegData({...regData, role: e.target.value})}
                            className="w-full bg-black/40 border border-cyan-500/20 rounded-lg p-2.5 text-sm text-cyan-100 focus:outline-none focus:border-cyan-400">
                      <option value="Soc Analyst" className="bg-[#0a0f18]">Analyst Dashboard</option>
                      <option value="Executive" className="bg-[#0a0f18]">Executive Dashboard</option>
                    </select>
                  </div>
                )}

                <div>
                  <label className="block text-xs text-cyan-400/70 uppercase tracking-wider mb-1 font-semibold">Email Address</label>
                  <input type="email" value={regData.email} onChange={e => setRegData({...regData, email: e.target.value})} required
                         className="w-full bg-black/40 border border-cyan-500/20 rounded-lg p-2.5 text-sm text-cyan-100 focus:outline-none focus:border-cyan-400" />
                </div>

                <div>
                  <label className="block text-xs text-cyan-400/70 uppercase tracking-wider mb-1 font-semibold">Password</label>
                  <input type="password" value={regData.password} onChange={e => setRegData({...regData, password: e.target.value})} required
                         className="w-full bg-black/40 border border-cyan-500/20 rounded-lg p-2.5 text-sm text-cyan-100 focus:outline-none focus:border-cyan-400" />
                </div>
                <div>
                  <label className="block text-xs text-cyan-400/70 uppercase tracking-wider mb-1 font-semibold">Confirm Password</label>
                  <input type="password" value={regData.confirm_password} onChange={e => setRegData({...regData, confirm_password: e.target.value})} required
                         className="w-full bg-black/40 border border-cyan-500/20 rounded-lg p-2.5 text-sm text-cyan-100 focus:outline-none focus:border-cyan-400" />
                </div>
                
                <div className="md:col-span-2 pt-4">
                  <button type="submit" disabled={loading}
                          className="w-full bg-cyan-500 hover:bg-cyan-400 text-slate-900 font-bold py-3 px-4 rounded-lg transition-colors flex items-center justify-center gap-2">
                    {loading ? 'Processing...' : 'Submit Registration'}
                  </button>
                </div>
              </form>
              <div className="mt-4 text-center">
                <button onClick={() => setView('login')} className="text-xs text-slate-400 hover:text-slate-300 transition-colors">
                  Already have an account? Login.
                </button>
              </div>
            </>
          )}

          {/* REGISTER SUCCESS VIEW */}
          {view === 'register_success' && registerResult && (
            <div className="text-center">
              <h2 className="text-lg font-bold text-green-400 mb-4 flex items-center justify-center gap-2">
                <Shield className="w-5 h-5" /> Registration Successful
              </h2>
              <p className="text-sm text-slate-300 mb-6">
                Your account has been created. Please configure your 2FA now to complete registration.
              </p>
              
              <div className="bg-white p-4 rounded-xl inline-block mb-2 shadow-lg">
                <img src={registerResult.qr_code} alt="Authenticator QR Code" className="w-48 h-48" />
              </div>

              <div className="mb-4 bg-black/40 border border-cyan-500/20 p-2 rounded-lg text-center max-w-xs mx-auto">
                 <p className="text-xs text-slate-400 mb-1">Or enter setup key manually:</p>
                 <code className="text-cyan-400 font-mono tracking-widest text-sm block break-all">{registerResult.totp_secret}</code>
              </div>
              
              <p className="text-xs text-cyan-400/70 uppercase tracking-wider font-semibold mb-2">
                Pair Google Authenticator
              </p>
              <p className="text-sm text-slate-400 mb-6 px-4">
                Scan this QR code with Google Authenticator. Then, enter the 6-digit code below to verify and log in.
              </p>

              <form onSubmit={handleVerify2FA} className="space-y-4 text-left">
                <div>
                  <input type="text" value={otpCode} onChange={e => setOtpCode(e.target.value)} required
                         className="w-full bg-black/40 border border-cyan-500/20 rounded-lg px-3 py-3 text-sm text-cyan-100 placeholder-slate-600 focus:outline-none focus:border-cyan-400 text-center tracking-widest text-lg font-mono"
                         placeholder="000000" maxLength={6} />
                </div>
                <button type="submit" disabled={loading}
                        className="w-full bg-cyan-500 hover:bg-cyan-400 text-slate-900 font-bold py-3 px-4 rounded-lg transition-colors flex items-center justify-center gap-2">
                  {loading ? 'Verifying...' : 'Verify & Login'}
                </button>
              </form>
              
              <div className="mt-4 text-center">
                <button onClick={() => setView('login')} className="text-xs text-slate-400 hover:text-slate-300 transition-colors">
                  Skip for now & Return to Login
                </button>
              </div>
            </div>
          )}

          {/* FORGOT PASSWORD VIEW */}
          {view === 'forgot' && (
            <>
              <h2 className="text-sm font-semibold text-amber-400 uppercase tracking-widest mb-2 flex items-center gap-2">
                <KeyRound className="w-4 h-4" /> Password Recovery
              </h2>
              <p className="text-xs text-slate-400 mb-6">
                Enter your registered email address to receive a 6-digit code and QR code via Gmail.
              </p>
              <form onSubmit={handleForgotRequest} className="space-y-5">
                <div>
                  <label className="block text-xs text-amber-400/70 uppercase tracking-wider mb-2 font-semibold">Email Address</label>
                  <div className="relative group">
                    <Mail className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-amber-500/50" />
                    <input type="email" value={resetIdentifier} onChange={e => setResetIdentifier(e.target.value)} required
                           className="w-full bg-black/40 border border-amber-500/20 rounded-lg pl-10 pr-3 py-3 text-sm text-cyan-100 placeholder-slate-600 focus:outline-none focus:border-amber-400"
                           placeholder="email@example.com" />
                  </div>
                </div>
                <button type="submit" disabled={loading}
                        className="w-full bg-amber-500 hover:bg-amber-400 text-slate-900 font-bold py-3 px-4 rounded-lg transition-colors flex items-center justify-center gap-2">
                  {loading ? 'Sending...' : 'Send Reset Code'}
                </button>
              </form>
              <div className="mt-4 text-center">
                <button onClick={() => { setError(''); setSuccess(''); setView('login') }} className="text-xs text-slate-400 hover:text-slate-300 transition-colors flex items-center justify-center gap-1 mx-auto">
                  <ArrowLeft className="w-3 h-3" /> Back to Login
                </button>
              </div>
            </>
          )}

          {/* VERIFY RESET CODE VIEW */}
          {view === 'verify_reset' && (
            <>
              <h2 className="text-sm font-semibold text-amber-400 uppercase tracking-widest mb-2 flex items-center gap-2">
                <QrCode className="w-4 h-4" /> Verify Reset Code
              </h2>
              <p className="text-xs text-slate-400 mb-6">
                Enter the 6-digit code sent to {resetIdentifier}. It expires in 30 minutes.
              </p>
              <form onSubmit={handleVerifyResetCode} className="space-y-5">
                <input type="text" inputMode="numeric" autoComplete="one-time-code"
                       value={resetCode} onChange={e => setResetCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
                       required pattern="\d{6}" maxLength={6}
                       className="w-full bg-black/40 border border-amber-500/20 rounded-lg px-3 py-3 text-center text-xl tracking-[0.5em] font-mono text-cyan-100 focus:outline-none focus:border-amber-400"
                       placeholder="000000" />
                <button type="submit" disabled={loading || resetCode.length !== 6}
                        className="w-full bg-amber-500 hover:bg-amber-400 disabled:bg-slate-700 disabled:text-slate-400 text-slate-900 font-bold py-3 px-4 rounded-lg transition-colors">
                  {loading ? 'Verifying...' : 'Verify Code'}
                </button>
              </form>
              <div className="mt-4 flex items-center justify-between">
                <button onClick={() => setView('forgot')} className="text-xs text-slate-400 hover:text-slate-300">Change email</button>
                <button onClick={handleResendResetCode} disabled={loading || resendCooldown > 0}
                        className="text-xs text-amber-400 hover:text-amber-300 disabled:text-slate-600">
                  {resendCooldown > 0 ? `Resend in ${resendCooldown}s` : 'Resend code'}
                </button>
              </div>
            </>
          )}

          {/* RESET PASSWORD VIEW */}
          {view === 'reset' && (
            <>
              <h2 className="text-sm font-semibold text-amber-400 uppercase tracking-widest mb-2 flex items-center gap-2">
                <Lock className="w-4 h-4" /> Create New Password
              </h2>
              <p className="text-xs text-slate-400 mb-6">
                Create a strong new password for your account.
              </p>
              <form onSubmit={handleResetPassword} className="space-y-4">
                <div>
                  <label className="block text-xs text-amber-400/70 uppercase tracking-wider mb-2 font-semibold">New Password</label>
                  <div className="relative group">
                    <Lock className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-amber-500/50" />
                    <input type="password" value={newPassword} onChange={e => setNewPassword(e.target.value)} required
                           className="w-full bg-black/40 border border-amber-500/20 rounded-lg pl-10 pr-3 py-3 text-sm text-cyan-100 placeholder-slate-600 focus:outline-none focus:border-amber-400"
                           placeholder="••••••••" />
                  </div>
                </div>
                <div>
                  <label className="block text-xs text-amber-400/70 uppercase tracking-wider mb-2 font-semibold">Confirm Password</label>
                  <div className="relative group">
                    <Lock className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-amber-500/50" />
                    <input type="password" value={confirmNewPassword} onChange={e => setConfirmNewPassword(e.target.value)} required
                           className="w-full bg-black/40 border border-amber-500/20 rounded-lg pl-10 pr-3 py-3 text-sm text-cyan-100 placeholder-slate-600 focus:outline-none focus:border-amber-400"
                           placeholder="••••••••" />
                  </div>
                </div>

                {/* Password Complexity Checklist */}
                <div className="bg-black/30 border border-slate-700/50 rounded-lg p-3 space-y-1.5">
                  <p className="text-xs text-slate-500 uppercase tracking-wider font-semibold mb-1">Password Requirements</p>
                  {passwordChecks.map((check, i) => (
                    <div key={i} className={`flex items-center gap-2 text-xs ${check.met ? 'text-green-400' : 'text-slate-500'}`}>
                      {check.met ? <CheckCircle className="w-3.5 h-3.5" /> : <XCircle className="w-3.5 h-3.5" />}
                      {check.label}
                    </div>
                  ))}
                </div>

                <button type="submit" disabled={loading || !allChecksMet}
                        className={`w-full font-bold py-3 px-4 rounded-lg transition-colors flex items-center justify-center gap-2 ${allChecksMet ? 'bg-amber-500 hover:bg-amber-400 text-slate-900' : 'bg-slate-700 text-slate-400 cursor-not-allowed'}`}>
                  {loading ? 'Resetting...' : 'Reset Password'}
                </button>
              </form>
              <div className="mt-4 text-center">
                <button onClick={() => { 
                  setError(''); setSuccess(''); setView('login');
                  const url = new URL(window.location);
                  url.searchParams.delete('reset_token');
                  window.history.replaceState({}, '', url);
                }} className="text-xs text-slate-400 hover:text-slate-300 transition-colors flex items-center justify-center gap-1 mx-auto">
                  <ArrowLeft className="w-3 h-3" /> Cancel & Return to Login
                </button>
              </div>
            </>
          )}

        </div>
      </div>
    </div>
  )
}
