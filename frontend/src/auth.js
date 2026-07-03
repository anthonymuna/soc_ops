const TOKEN_KEY = 's4_token'

export function getToken() {
  return sessionStorage.getItem(TOKEN_KEY)
}

export function setToken(token) {
  sessionStorage.setItem(TOKEN_KEY, token)
}

export function clearToken() {
  sessionStorage.removeItem(TOKEN_KEY)
}

export function isLoggedIn() {
  return Boolean(sessionStorage.getItem(TOKEN_KEY))
}

export async function loginStep1(service_number, password) {
  const r = await fetch('/api/auth/login/', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ service_number, password }),
  })
  if (!r.ok) {
    const err = await r.json().catch(() => ({}))
    throw new Error(err.error || err.detail || 'Login failed')
  }
  return await r.json()
}

export async function requestOTP(service_number, method) {
  const r = await fetch('/api/auth/request-otp/', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ service_number, method }),
  })
  if (!r.ok) {
    const err = await r.json().catch(() => ({}))
    throw new Error(err.error || 'Failed to request OTP')
  }
  return await r.json()
}

export async function loginStep2(service_number, code, method) {
  const r = await fetch('/api/auth/login-2fa/', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ service_number, code, method }),
  })
  if (!r.ok) {
    const err = await r.json().catch(() => ({}))
    throw new Error(err.error || 'Verification failed')
  }
  const data = await r.json()
  const token = data.access || data.token
  setToken(token)
  return token
}

export async function registerUser(userData) {
  const r = await fetch('/api/auth/register/', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(userData),
  })
  if (!r.ok) {
    const err = await r.json().catch(() => ({}))
    // Could be validation errors object
    const errMsg = Object.values(err).flat().join(', ') || 'Registration failed'
    throw new Error(errMsg)
  }
  return await r.json()
}

export async function updateUserCards(cards) {
  const token = getToken()
  if (!token) return
  await fetch('/api/auth/me/', {
    method: 'PATCH',
    headers: { 
      'Content-Type': 'application/json',
      Authorization: `Bearer ${token}` 
    },
    body: JSON.stringify({ visible_cards: cards })
  })
}

export async function logout() {
  const token = getToken()
  if (token) {
    await fetch('/api/auth/logout/', {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}` },
    }).catch(() => {})
  }
  clearToken()
}

export async function requestPasswordReset(identifier) {
  const r = await fetch('/api/auth/password-reset/request/', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ identifier }),
  })
  if (!r.ok) {
    const err = await r.json().catch(() => ({}))
    throw new Error(err.error || 'Request failed')
  }
  return await r.json()
}

export async function verifyPasswordResetOTP(identifier, otp) {
  const r = await fetch('/api/auth/password-reset/verify/', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ identifier, otp }),
  })
  if (!r.ok) {
    const err = await r.json().catch(() => ({}))
    throw new Error(err.error || 'Verification failed')
  }
  return await r.json()
}

export async function confirmPasswordReset(identifier, otp, new_password, confirm_password) {
  const r = await fetch('/api/auth/password-reset/confirm/', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ identifier, otp, new_password, confirm_password }),
  })
  if (!r.ok) {
    const err = await r.json().catch(() => ({}))
    throw new Error(err.error || 'Password reset failed')
  }
  return await r.json()
}
