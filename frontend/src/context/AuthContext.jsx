import React, { createContext, useContext, useState, useEffect } from 'react';
import axios from 'axios';
const AuthContext = createContext(undefined);
const decodeJwtPayload = (token) => {
    try {
        const parts = token.split('.');
        if (parts.length < 2)
            return null;
        const base64 = parts[1].replace(/-/g, '+').replace(/_/g, '/');
        const padded = base64 + '='.repeat((4 - (base64.length % 4)) % 4);
        return JSON.parse(window.atob(padded));
    }
    catch {
        return null;
    }
};
export const AuthProvider = ({ children }) => {
    // Synchronously capture ?token= from Google OAuth callback before any child route effect runs
    const initialToken = (() => {
        const urlParams = new URLSearchParams(window.location.search);
        const urlToken = urlParams.get('token');
        if (urlToken) {
            localStorage.setItem('auth_token', urlToken);
            axios.defaults.headers.common['Authorization'] = `Bearer ${urlToken}`;
            return urlToken;
        }
        const stored = localStorage.getItem('auth_token');
        if (stored) {
            axios.defaults.headers.common['Authorization'] = `Bearer ${stored}`;
        }
        return stored;
    })();
    const [user, setUser] = useState(() => {
        if (!initialToken)
            return null;
        const payload = decodeJwtPayload(initialToken);
        if (payload && payload.sub) {
            return {
                id: payload.sub,
                email: payload.email || 'user@company.com',
                name: payload.name || 'Security User',
                is_gmail_connected: true
            };
        }
        return null;
    });
    const [isLoading, setIsLoading] = useState(Boolean(initialToken));
    const clearSession = () => {
        localStorage.removeItem('auth_token');
        delete axios.defaults.headers.common['Authorization'];
        setUser(null);
    };
    const checkAuth = async () => {
        try {
            const urlParams = new URLSearchParams(window.location.search);
            const urlToken = urlParams.get('token');
            const stored = localStorage.getItem('auth_token');
            const token = urlToken || stored;
            if (urlToken) {
                localStorage.setItem('auth_token', urlToken);
                axios.defaults.headers.common['Authorization'] = `Bearer ${urlToken}`;
                urlParams.delete('token');
                const cleanedQuery = urlParams.toString();
                const nextUrl = `${window.location.pathname}${cleanedQuery ? `?${cleanedQuery}` : ''}`;
                window.history.replaceState({}, document.title, nextUrl);
            }
            else if (stored) {
                axios.defaults.headers.common['Authorization'] = `Bearer ${stored}`;
            }
            if (token) {
                const payload = decodeJwtPayload(token);
                if (payload && payload.sub) {
                    setUser({
                        id: payload.sub,
                        email: payload.email || 'user@company.com',
                        name: payload.name || 'Security User',
                        is_gmail_connected: true
                    });
                    setIsLoading(false);
                }
                // Verify/refresh user state against backend authority
                try {
                    const res = await axios.get('/api/v1/auth/me', { timeout: 3500 });
                    if (res.data) {
                        setUser(res.data);
                    }
                }
                catch (err) {
                    if (err?.response?.status === 401) {
                        clearSession();
                    }
                }
            }
            else {
                setUser(null);
            }
        }
        catch (err) {
            console.warn('Auth check error:', err);
            setUser(null);
        }
        finally {
            setIsLoading(false);
        }
    };
    useEffect(() => {
        checkAuth();
        const fallbackTimer = setTimeout(() => {
            setIsLoading(false);
        }, 2000);
        return () => clearTimeout(fallbackTimer);
    }, []);
    const loginWithGoogle = async (forceConsent = false) => {
        const frontendOrigin = window.location.origin;
        try {
            const res = await axios.get('/api/v1/auth/google/url', {
                params: {
                    force_consent: forceConsent,
                    frontend_origin: frontendOrigin
                },
                timeout: 4000
            });
            if (res.data?.auth_url) {
                window.location.href = res.data.auth_url;
                return;
            }
        }
        catch (err) {
            console.warn('Falling back to direct OAuth login redirect:', err);
        }
        const params = new URLSearchParams({
            force_consent: String(forceConsent),
            frontend_origin: frontendOrigin
        });
        window.location.href = `/api/v1/auth/google/login?${params.toString()}`;
    };
    const devLogin = async (email) => {
        setIsLoading(true);
        try {
            const res = await axios.post('/api/v1/auth/dev-login', null, {
                params: email ? { email } : {},
                timeout: 4000
            });
            if (res.data?.user && res.data?.token) {
                localStorage.setItem('auth_token', res.data.token);
                axios.defaults.headers.common['Authorization'] = `Bearer ${res.data.token}`;
                setUser(res.data.user);
                return;
            }
            throw new Error('Invalid dev-login response from backend');
        }
        catch (e) {
            clearSession();
            throw e;
        }
        finally {
            setIsLoading(false);
        }
    };
    const logout = async () => {
        setIsLoading(true);
        try {
            await axios.post('/api/v1/auth/logout');
        }
        catch (e) {
            console.error('Logout error', e);
        }
        finally {
            clearSession();
            setIsLoading(false);
        }
    };
    return (<AuthContext.Provider value={{ user, isLoading, loginWithGoogle, devLogin, logout }}>
      {children}
    </AuthContext.Provider>);
};
export const useAuth = () => {
    const context = useContext(AuthContext);
    if (!context) {
        throw new Error('useAuth must be used within an AuthProvider');
    }
    return context;
};
