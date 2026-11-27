import { useState, useEffect, useCallback } from 'react';

export type AppRoute =
  | '/'
  | '/auth'
  | '/lab'
  | '/team'
  | '/inbox'
  | '/reports'
  | '/threat-intel'
  | '/settings'
  | '/privacy'
  | '/terms';

const VALID_ROUTES: Set<string> = new Set([
  '/',
  '/auth',
  '/lab',
  '/team',
  '/inbox',
  '/reports',
  '/threat-intel',
  '/settings',
  '/privacy',
  '/terms',
]);

export function normalizeRoute(pathname: string): AppRoute {
  const cleaned = pathname.replace(/\/+$/, '') || '/';
  if (VALID_ROUTES.has(cleaned)) {
    return cleaned as AppRoute;
  }
  return '/';
}

export function useAppRouter() {
  const [route, setRoute] = useState<AppRoute>(() => normalizeRoute(window.location.pathname));

  useEffect(() => {
    const onPopState = () => {
      setRoute(normalizeRoute(window.location.pathname));
    };
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);

  const navigate = useCallback((to: AppRoute, replace = false, preserveQuery = false) => {
    const target = normalizeRoute(to);
    const nextUrl = preserveQuery && window.location.search ? `${target}${window.location.search}` : target;
    if (window.location.pathname !== target || (preserveQuery && window.location.search)) {
      if (replace) {
        window.history.replaceState({}, '', nextUrl);
      } else {
        window.history.pushState({}, '', nextUrl);
      }
    }
    setRoute(target);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }, []);

  return { route, navigate };
}
