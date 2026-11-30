import axios from 'axios';
const API_BASE = '/api/v1';
export const analyzeEmail = async (payload) => {
    const response = await axios.post(`${API_BASE}/orchestrator/analyze`, payload);
    return response.data;
};
export const fetchEmailPresets = async () => {
    const response = await axios.get(`${API_BASE}/orchestrator/presets`);
    return response.data;
};
export const fetchThreatIntelligence = async (query) => {
    const params = query ? { query } : {};
    const response = await axios.get(`${API_BASE}/threat-intel`, { params });
    return response.data;
};
export const fetchScanHistory = async (page = 1, limit = 20, verdict) => {
    const params = { page, limit };
    if (verdict)
        params.verdict = verdict;
    const response = await axios.get(`${API_BASE}/history`, { params });
    return response.data;
};
export const fetchScanStats = async () => {
    const response = await axios.get(`${API_BASE}/history/stats`);
    return response.data;
};
export const api = {
    getEmails: async (paramsOrPage, limit = 200, category = 'all', query = '', signal) => {
        let params = {};
        if (typeof paramsOrPage === 'object' && paramsOrPage !== null) {
            params = { page: 1, limit: 200, ...paramsOrPage };
        }
        else {
            params = { page: paramsOrPage || 1, limit, category, query };
        }
        const response = await axios.get(`${API_BASE}/emails`, {
            params,
            signal,
            timeout: 10000,
        });
        return response.data;
    },
    getEmailDetail: async (id) => {
        const response = await axios.get(`${API_BASE}/emails/${id}`, { timeout: 10000 });
        return response.data;
    },
    reanalyzeEmail: async (id) => {
        const response = await axios.post(`${API_BASE}/emails/reanalyze/${id}`, null, { timeout: 30000 });
        return response.data;
    },
    syncEmails: async () => {
        const response = await axios.post(`${API_BASE}/auth/sync`, null, { timeout: 15000 });
        return response.data;
    },
    getSyncStatus: async () => {
        const response = await axios.get(`${API_BASE}/auth/sync/status`, { timeout: 8000 });
        return response.data;
    },
    ingestEmail: async (payload) => {
        const response = await axios.post(`${API_BASE}/emails/ingest`, payload);
        return response.data;
    },
    deleteEmail: async (id) => {
        await axios.delete(`${API_BASE}/emails/${id}`);
    },
    deepEvaluateEmail: async (id) => {
        const response = await axios.post(`${API_BASE}/emails/${id}/actions/deep-evaluate`);
        return response.data;
    },
    quarantineEmail: async (id) => {
        const response = await axios.post(`${API_BASE}/emails/${id}/actions/quarantine`);
        return response.data;
    },
    unquarantineEmail: async (id) => {
        const response = await axios.post(`${API_BASE}/emails/${id}/actions/unquarantine`);
        return response.data;
    },
    blockSender: async (id) => {
        const response = await axios.post(`${API_BASE}/emails/${id}/actions/block-sender`);
        return response.data;
    },
    defangUrls: async (id) => {
        const response = await axios.post(`${API_BASE}/emails/${id}/actions/defang-urls`);
        return response.data;
    },
    executeAllPlaybook: async (id) => {
        const response = await axios.post(`${API_BASE}/emails/${id}/actions/execute-all-playbook`);
        return response.data;
    },
    getBlockedSenders: async () => {
        const response = await axios.get(`${API_BASE}/emails/actions/blocked-senders`);
        return response.data;
    },
    getDashboardStats: async (timeRange = '7d') => {
        const response = await axios.get(`${API_BASE}/dashboard/stats`, { params: { time_range: timeRange } });
        return response.data;
    },
    askEmailAssistant: async (emailId, question, metadata, conversation) => {
        const response = await axios.post(`${API_BASE}/emails/${emailId}/assistant-chat`, {
            question,
            conversation,
            ...metadata
        });
        return response.data;
    },
    getPresets: fetchEmailPresets,
    getThreatIntel: fetchThreatIntelligence,
    analyzeDirect: analyzeEmail
};
export default api;
