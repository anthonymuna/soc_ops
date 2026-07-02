import { useState, useEffect } from 'react'
import { Shield, Lock, User, AlertCircle, Cpu, Mail, Phone, QrCode } from 'lucide-react'
import QRCode from 'react-qr-code'
import { loginStep1, loginStep2, requestOTP, registerUser } from '../auth'

export default function LoginPage({ onLogin }) {
  const [view, setView] = useState('login') // 'login', 'register', '2fa', 'register_success'
  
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
  
  const [error, setError] = useState('')
  const [success, setSuccess] = useState('')
  const [loading, setLoading] = useState(false)

  useEffect(() => {
    // Check if redirected from email verification
    const params = new URLSearchParams(window.location.search);
    if (params.get('verified') === 'true') {
      setSuccess("Account is verified.");
    } else if (params.get('verified') === 'false') {
      setError("Email verification failed or link expired.");
    }
  }, []);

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
      await loginStep2(serviceNumber, otpCode, selectedMethod)
      onLogin()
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
      const result = await registerUser(regData)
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
              <div className="mt-4 text-center">
                <button onClick={() => setView('register')} className="text-xs text-cyan-500 hover:text-cyan-400 transition-colors">
                  Don't have an account? Register here.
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
                {totpKey && (
                  <div className="mb-4 bg-black/40 border border-cyan-500/20 p-4 rounded-lg text-center mx-auto shadow-lg">
                    <p className="text-sm font-semibold text-cyan-400 mb-2 uppercase tracking-wider">
                      Setup Google Authenticator
                    </p>
                    <p className="text-xs text-slate-400 mb-4 px-2">
                      If you haven't paired your device yet, scan this QR code or enter the setup key manually in the Google Authenticator app:
                    </p>
                    
                    <div className="bg-white p-3 rounded-xl inline-block mb-4 shadow-lg">
                      <QRCode value={`otpauth://totp/NGAO%20SOC:${serviceNumber}?secret=${totpKey}&issuer=NGAO%20SOC`} size={150} />
                    </div>

                    <div className="bg-black/60 p-3 rounded border border-cyan-500/30">
                      <p className="text-xs text-slate-500 mb-1">Manual Setup Key:</p>
                      <code className="text-cyan-400 font-mono tracking-widest text-lg block break-all">{totpKey}</code>
                    </div>
                  </div>
                )}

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
                  <input type="text" value={regData.rank} onChange={e => setRegData({...regData, rank: e.target.value})} required
                         className="w-full bg-black/40 border border-cyan-500/20 rounded-lg p-2.5 text-sm text-cyan-100 focus:outline-none focus:border-cyan-400" />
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
                <div>
                  <label className="block text-xs text-cyan-400/70 uppercase tracking-wider mb-1 font-semibold">Role</label>
                  <select value={regData.role} onChange={e => setRegData({...regData, role: e.target.value})}
                          className="w-full bg-black/40 border border-cyan-500/20 rounded-lg p-2.5 text-sm text-cyan-100 focus:outline-none focus:border-cyan-400">
                    <option value="Soc Analyst" className="bg-[#0a0f18]">Soc Analyst</option>
                    <option value="Soldier" className="bg-[#0a0f18]">Soldier</option>
                    <option value="Executive" className="bg-[#0a0f18]">Executive</option>
                  </select>
                </div>
                <div>
                  <label className="block text-xs text-cyan-400/70 uppercase tracking-wider mb-1 font-semibold">Email Address</label>
                  <input type="email" value={regData.email} onChange={e => setRegData({...regData, email: e.target.value})} required
                         className="w-full bg-black/40 border border-cyan-500/20 rounded-lg p-2.5 text-sm text-cyan-100 focus:outline-none focus:border-cyan-400" />
                </div>
                <div>
                  <label className="block text-xs text-cyan-400/70 uppercase tracking-wider mb-1 font-semibold">Phone Number</label>
                  <input type="text" value={regData.phone_number} onChange={e => setRegData({...regData, phone_number: e.target.value})} required placeholder="+254..."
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

        </div>
      </div>
    </div>
  )
}
