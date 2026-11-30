import React, { useState, useEffect, useRef } from 'react';
import { EmailList } from '../components/inbox/EmailList';
import { EmailViewer } from '../components/viewer/EmailViewer';
import { api } from '../services/api';
import { useAuth } from '../context/AuthContext';
import { AlertTriangle, ExternalLink, X, ShieldAlert, CheckCircle2 } from 'lucide-react';
export const InboxView = ({ activeCategory, onCategoryChange, searchQuery, onSearchChange, selectedEmailId, onSelectEmailId, syncTrigger, onSyncComplete, }) => {
    const [emails, setEmails] = useState([]);
    const [totalCount, setTotalCount] = useState(0);
    const [pageLimit, setPageLimit] = useState(200);
    const [isLoadingMore, setIsLoadingMore] = useState(false);
    const [masterCache, setMasterCache] = useState([]);
    const [selectedEmail, setSelectedEmail] = useState(null);
    const [isLoadingList, setIsLoadingList] = useState(true);
    const [loadError, setLoadError] = useState(null);
    const [isSyncing, setIsSyncing] = useState(false);
    const [isBackgroundSyncActive, setIsBackgroundSyncActive] = useState(false);
    const [liveSyncText, setLiveSyncText] = useState(null);
    const [folderCounts, setFolderCounts] = useState({
        total: 0,
        safe: 0,
        suspicious: 0,
        phishing: 0,
    });
    const [syncNotice, setSyncNotice] = useState(null);
    const { user } = useAuth();
    const fetchSeqRef = useRef(0);
    const abortCtrlRef = useRef(null);
    const pollInFlightRef = useRef(false);
    const activeParamsRef = useRef({ category: activeCategory, query: searchQuery, limit: pageLimit });
    activeParamsRef.current = { category: activeCategory, query: searchQuery, limit: pageLimit };
    // Instant in-memory filtering helper
    const filterEmails = (list, category, query) => {
        let result = list;
        if (category && category !== 'all') {
            result = result.filter((e) => e.risk_category?.toLowerCase() === category.toLowerCase());
        }
        if (query && query.trim()) {
            const q = query.trim().toLowerCase();
            result = result.filter((e) => e.subject?.toLowerCase().includes(q) ||
                e.sender_name?.toLowerCase().includes(q) ||
                e.sender_email?.toLowerCase().includes(q) ||
                e.snippet?.toLowerCase().includes(q));
        }
        return result;
    };
    const fetchEmails = async (showLoadingSpinner = false, overrideLimit) => {
        const seq = ++fetchSeqRef.current;
        if (abortCtrlRef.current) {
            abortCtrlRef.current.abort();
        }
        const controller = new AbortController();
        abortCtrlRef.current = controller;
        const currentCat = activeParamsRef.current.category;
        const currentQuery = activeParamsRef.current.query;
        const targetLimit = overrideLimit ?? activeParamsRef.current.limit;
        if (showLoadingSpinner || (emails.length === 0 && masterCache.length === 0)) {
            setIsLoadingList(true);
        }
        setLoadError(null);
        try {
            const data = await api.getEmails({
                category: currentCat,
                query: currentQuery,
                limit: targetLimit,
            }, targetLimit, currentCat, currentQuery, controller.signal);
            if (seq !== fetchSeqRef.current)
                return;
            const fetched = data.emails || [];
            setEmails(fetched);
            if (typeof data.total_count === 'number') {
                setTotalCount(data.total_count);
            }
            if (data.folder_counts) {
                setFolderCounts(data.folder_counts);
            }
            if (currentCat === 'all' && !currentQuery) {
                setMasterCache(fetched);
            }
            setLoadError(null);
        }
        catch (err) {
            if (err?.name === 'CanceledError' || err?.code === 'ERR_CANCELED') {
                return;
            }
            if (seq !== fetchSeqRef.current)
                return;
            console.error('Failed to load mailbox', err);
            const msg = err?.code === 'ECONNABORTED'
                ? 'Request timed out while loading your mailbox. Click Retry below.'
                : err?.response?.data?.detail || err?.message || 'Unable to connect to security backend.';
            setLoadError(msg);
        }
        finally {
            if (seq === fetchSeqRef.current) {
                setIsLoadingList(false);
            }
        }
    };
    const handleLoadMore = async () => {
        const nextLimit = Math.min(500, pageLimit + 200);
        setPageLimit(nextLimit);
        setIsLoadingMore(true);
        try {
            await fetchEmails(false, nextLimit);
        }
        finally {
            setIsLoadingMore(false);
        }
    };
    const handleSyncInbox = async () => {
        setIsSyncing(true);
        setSyncNotice(null);
        try {
            const res = await api.syncEmails();
            if (res.status === 'needs_reauth') {
                setIsBackgroundSyncActive(false);
                setSyncNotice({
                    type: 'auth_needed',
                    message: 'Gmail read permission is required to fetch live emails. Click below to authorize.',
                    authUrl: res.auth_url || '/api/v1/auth/google/url'
                });
            }
            else if (res.status === 'syncing') {
                setIsBackgroundSyncActive(true);
                setSyncNotice({
                    type: 'success',
                    message: res.message || 'Syncing Gmail inbox in the background. New emails will appear shortly.'
                });
                await fetchEmails(false);
            }
            else if (res.status === 'success' || res.status === 'demo_synced') {
                setIsBackgroundSyncActive(false);
                const count = res.synced_count || 0;
                setSyncNotice({
                    type: 'success',
                    message: res.message || (count > 0 ? `Successfully imported ${count} new email(s) into your defense layer!` : 'Mailbox is up to date. All latest messages scanned.')
                });
                await fetchEmails(false);
            }
            else {
                setIsBackgroundSyncActive(false);
                setSyncNotice({
                    type: 'error',
                    message: res.message || 'Failed to sync with Gmail.'
                });
            }
        }
        catch (e) {
            console.error('Sync error', e);
            setIsBackgroundSyncActive(false);
            setSyncNotice({
                type: 'auth_needed',
                message: 'Google authorization is required to sync new emails. Please click to connect.',
                authUrl: '/api/v1/auth/google/url'
            });
        }
        finally {
            setIsSyncing(false);
        }
    };
    useEffect(() => {
        // Instant optimistic render from master cache if available
        if (masterCache.length > 0) {
            const instantFiltered = filterEmails(masterCache, activeCategory, searchQuery);
            setEmails(instantFiltered);
        }
        // Immediate non-blocking fetch from backend
        fetchEmails(masterCache.length === 0);
        // Non-overlapping fallback polling (8s during active sync, 25s steady-state)
        const pollMs = isBackgroundSyncActive ? 8000 : 25000;
        const interval = setInterval(() => {
            if (pollInFlightRef.current)
                return;
            pollInFlightRef.current = true;
            api.getEmails({ category: activeCategory, query: searchQuery, limit: pageLimit }, pageLimit)
                .then((data) => {
                if (data.emails) {
                    setEmails(data.emails);
                    if (typeof data.total_count === 'number') {
                        setTotalCount(data.total_count);
                    }
                    if (data.folder_counts) {
                        setFolderCounts(data.folder_counts);
                    }
                    if (activeCategory === 'all' && !searchQuery) {
                        setMasterCache(data.emails);
                    }
                    setLoadError(null);
                }
            })
                .catch(() => { })
                .finally(() => {
                pollInFlightRef.current = false;
            });
        }, pollMs);
        return () => {
            clearInterval(interval);
            if (abortCtrlRef.current) {
                abortCtrlRef.current.abort();
            }
        };
    }, [activeCategory, searchQuery, pageLimit, isBackgroundSyncActive]);
    // Real-time Server-Sent Events (SSE) stream for live Gmail inbox arrival & progress
    useEffect(() => {
        const token = localStorage.getItem('auth_token');
        if (!token || !user)
            return;
        const sseUrl = `/api/v1/auth/sync/stream?token=${encodeURIComponent(token)}`;
        const es = new EventSource(sseUrl);
        es.addEventListener('sync_status', (ev) => {
            try {
                const snap = JSON.parse(ev.data);
                if (snap.running) {
                    setIsBackgroundSyncActive(true);
                    if (snap.total_to_sync > 0) {
                        setLiveSyncText(`Syncing Gmail inbox: ${snap.processed || 0} / ${snap.total_to_sync} new emails scanned...`);
                    }
                    else {
                        setLiveSyncText('Checking Gmail inbox for new messages...');
                    }
                }
            }
            catch {
                // ignore parse errors
            }
        });
        es.addEventListener('sync_progress', (ev) => {
            try {
                const snap = JSON.parse(ev.data);
                setIsBackgroundSyncActive(true);
                setLiveSyncText(`Live Gmail Sync: ${snap.processed || 0} / ${snap.total_to_sync || 0} inbox emails analyzed (${snap.synced_count || 0} added)...`);
                if ((snap.batch_saved || 0) > 0 || (snap.synced_count || 0) > 0) {
                    fetchEmails(false);
                }
            }
            catch {
                // ignore parse errors
            }
        });
        es.addEventListener('sync_complete', (ev) => {
            try {
                const snap = JSON.parse(ev.data);
                setIsBackgroundSyncActive(false);
                setLiveSyncText(null);
                if ((snap.synced_count || 0) > 0) {
                    fetchEmails(false);
                }
            }
            catch {
                setIsBackgroundSyncActive(false);
                setLiveSyncText(null);
            }
        });
        es.addEventListener('sync_error', () => {
            setIsBackgroundSyncActive(false);
            setLiveSyncText(null);
        });
        return () => {
            es.close();
        };
    }, [user?.id]);
    useEffect(() => {
        if (syncTrigger && syncTrigger > 0) {
            handleSyncInbox().finally(() => {
                if (onSyncComplete)
                    onSyncComplete();
            });
        }
    }, [syncTrigger]);
    useEffect(() => {
        if (!selectedEmailId) {
            setSelectedEmail(null);
            return;
        }
        let isMounted = true;
        // First check cached summary from email list
        const cached = emails.find((e) => e.id === selectedEmailId);
        const fallbackBody = cached?.snippet?.trim() || cached?.subject?.trim() || 'Loading email content...';
        if (cached) {
            setSelectedEmail((prev) => {
                if (prev && prev.id === selectedEmailId)
                    return prev;
                return {
                    ...cached,
                    body_plain: fallbackBody,
                    body_html: cached.snippet ? `<p>${cached.snippet}</p>` : `<p>${fallbackBody}</p>`,
                    raw_headers: {},
                    security_analysis: {
                        risk_category: cached.risk_category,
                        risk_score: cached.risk_score,
                        confidence: cached.confidence,
                        latency_ms: 25,
                        ai_explanation: 'Retrieved from active defense database.',
                    }
                };
            });
        }
        // Fetch complete rich email forensics from database
        api.getEmailDetail(selectedEmailId)
            .then((detail) => {
            if (!isMounted)
                return;
            setSelectedEmail(detail);
            // Mark as read in list if currently unread
            setEmails((prev) => prev.map((e) => (e.id === selectedEmailId && e.is_unread ? { ...e, is_unread: false } : e)));
        })
            .catch((err) => {
            if (!isMounted)
                return;
            console.warn('Could not fetch remote email detail, using cached preview', err);
            if (cached) {
                setSelectedEmail({
                    ...cached,
                    body_plain: fallbackBody,
                    body_html: `<p>${fallbackBody}</p>`,
                    raw_headers: {},
                    security_analysis: {
                        risk_category: cached.risk_category,
                        risk_score: cached.risk_score,
                        confidence: cached.confidence,
                        latency_ms: 30,
                        ai_explanation: 'Retrieved from active defense database.',
                    }
                });
            }
        });
        return () => {
            isMounted = false;
        };
    }, [selectedEmailId]);
    const handleDelete = async (id) => {
        try {
            await api.deleteEmail(id);
            setEmails((prev) => prev.filter((e) => e.id !== id));
            onSelectEmailId(null);
        }
        catch (err) {
            console.error('Failed to delete email', err);
        }
    };
    const { loginWithGoogle } = useAuth();
    const handleAuthorizeClick = async (authUrl) => {
        if (authUrl && authUrl.startsWith('http') && !authUrl.includes('/api/v1/auth/google')) {
            window.location.href = authUrl;
        }
        else {
            await loginWithGoogle();
        }
    };
    return (<div className="h-full flex flex-col space-y-3">
      {/* Sync Status Banner */}
      {syncNotice && (<div className={`p-3.5 rounded-2xl flex items-center justify-between text-xs shadow-2xs border transition shrink-0 ${syncNotice.type === 'auth_needed'
                ? 'bg-amber-50/90 text-amber-950 border-amber-200'
                : syncNotice.type === 'success'
                    ? 'bg-emerald-50/90 text-emerald-950 border-emerald-200'
                    : 'bg-red-50/90 text-red-950 border-red-200'}`}>
          <div className="flex items-center gap-2.5">
            {syncNotice.type === 'auth_needed' ? (<ShieldAlert className="w-4 h-4 text-amber-600 shrink-0"/>) : syncNotice.type === 'success' ? (<CheckCircle2 className="w-4 h-4 text-emerald-600 shrink-0"/>) : (<AlertTriangle className="w-4 h-4 text-red-600 shrink-0"/>)}
            <span className="font-medium">{syncNotice.message}</span>
          </div>

          <div className="flex items-center gap-2">
            {syncNotice.type === 'auth_needed' && (<button onClick={() => handleAuthorizeClick(syncNotice.authUrl)} className="flex items-center gap-1.5 px-3 py-1.5 bg-amber-600 hover:bg-amber-700 text-white rounded-xl font-bold text-xs shadow-2xs transition cursor-pointer">
                <span>Authorize Gmail</span>
                <ExternalLink className="w-3 h-3"/>
              </button>)}
            <button onClick={() => setSyncNotice(null)} className="text-gray-400 hover:text-gray-700 p-1 rounded-lg">
              <X className="w-3.5 h-3.5"/>
            </button>
          </div>
        </div>)}

      {/* Main Mailbox View */}
      <div className="flex-1 overflow-hidden">
        {selectedEmail ? (<EmailViewer email={selectedEmail} onDelete={handleDelete} onBack={() => onSelectEmailId(null)} onEmailUpdated={(updated) => {
                setSelectedEmail(updated);
                fetchEmails();
            }}/>) : (<EmailList emails={emails} totalCount={totalCount} selectedEmailId={selectedEmailId} onSelectEmailId={(id) => onSelectEmailId(id)} isLoading={isLoadingList} isSyncing={isSyncing} isLoadingMore={isLoadingMore} liveSyncText={liveSyncText} loadError={loadError} onRetry={() => fetchEmails(true)} onLoadMore={handleLoadMore} onRefresh={handleSyncInbox} activeCategory={activeCategory} onCategoryChange={onCategoryChange} folderCounts={folderCounts}/>)}
      </div>
    </div>);
};
