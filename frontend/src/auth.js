const TOKEN_KEY = 's4_token'

export function getToken() {
  return sessionStorage.getItem(TOKEN_KEY)
}

export function setToken(token) {
  sessionStorage.setItem(TOKEN_KEY, token)
}

export function clearToken() {
  sessionStorage.removeItem(TOKEN_KEY)
  sessionStorage.removeItem('s4_user')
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
  const data = await r.json().catch(() => ({}))
  if (!r.ok) {
    throw new Error(data.error || data.detail || 'Login failed')
  }
  const token = data.access || data.token
  if (token) setToken(token)
  if (data.user) sessionStorage.setItem('s4_user', JSON.stringify(data.user))
  return data
}

export function getUserProfile() {
  const u = sessionStorage.getItem('s4_user')
  return u ? JSON.parse(u) : null
}

export async function refreshUserProfile() {
  const token = getToken()
  if (!token) return null
  const r = await fetch('/api/auth/me/', {
    headers: { Authorization: `Bearer ${token}` },
  })
  if (!r.ok) throw new Error('Failed to refresh profile')
  const user = await r.json()
  sessionStorage.setItem('s4_user', JSON.stringify(user))
  return user
}

export async function register(userData) {
  const r = await fetch('/api/auth/register/', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(userData),
  })
  const data = await r.json().catch(() => ({}))
  if (!r.ok) {
    const messages = Object.entries(data)
      .map(([field, errs]) => {
        const label = field === 'non_field_errors' ? '' : `${field}: `
        return `${label}${Array.isArray(errs) ? errs.join(', ') : errs}`
      })
      .join(' | ')
    throw new Error(messages || 'Registration failed')
  }
  return data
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

export async function forgotPassword(email) {
  const r = await fetch('/api/auth/forgot-password/', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email }),
  })
  const data = await r.json().catch(() => ({}))
  if (!r.ok) throw new Error(data.error || data.detail || 'Request failed')
  return data
}

export async function validateResetToken(token) {
  const r = await fetch(`/api/auth/reset-password/validate/?token=${token}`)
  return await r.json().catch(() => ({ valid: false, error: 'Network error' }))
}

export async function verifyPasswordResetCode(email, code) {
  const r = await fetch('/api/auth/forgot-password/verify/', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email, code }),
  })
  const data = await r.json().catch(() => ({}))
  if (!r.ok) throw new Error(data.error || data.detail || 'Code verification failed')
  return data
}

export async function resetPassword(token, password, password2) {
  const r = await fetch('/api/auth/reset-password/', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ token, password, password2 }),
  })
  const data = await r.json().catch(() => ({}))
  if (!r.ok) throw new Error(data.error || data.detail || 'Reset failed')
  if (data.access) setToken(data.access)
  if (data.user) sessionStorage.setItem('s4_user', JSON.stringify(data.user))
  return data
}
