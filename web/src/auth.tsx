import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from 'react'
import { api, can, setUnauthorizedHandler, type Me, type Role } from './api'

interface AuthState {
  me: Me | null
  loading: boolean
  refresh: () => Promise<void>
  logout: () => Promise<void>
  can: (min: Role) => boolean
}

const Ctx = createContext<AuthState>(null!)

export function AuthProvider({ children }: { children: ReactNode }) {
  const [me, setMe] = useState<Me | null>(null)
  const [loading, setLoading] = useState(true)
  const refresh = useCallback(async () => {
    try {
      setMe(await api.get<Me>('/me'))
    } catch {
      setMe(null)
    } finally {
      setLoading(false)
    }
  }, [])
  useEffect(() => {
    setUnauthorizedHandler(() => setMe(null)) // session expired anywhere -> back to login
    refresh()
  }, [refresh])
  const logout = useCallback(async () => {
    await api.post('/auth/logout').catch(() => {})
    setMe(null)
  }, [])
  return (
    <Ctx.Provider value={{ me, loading, refresh, logout, can: (min: Role) => !!me && can(me.role, min) }}>
      {children}
    </Ctx.Provider>
  )
}

export const useAuth = () => useContext(Ctx)
