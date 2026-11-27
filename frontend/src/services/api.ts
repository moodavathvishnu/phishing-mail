import axios from 'axios';
import { EmailListItem, EmailDetail, DashboardStats } from '../types/email';
import { OrchestratorPipelineResult, EmailPreset, ScanStats } from '../types/agentic';

const API_BASE = '/api/v1';

export const analyzeEmail = async (payload: {
  raw_eml?: string;
  subject?: string;
  sender?: string;
  to?: string;
  return_path?: string;
  reply_to?: string;
  body_plain?: string;
  body_html?: string;
  headers?: Record<string, any>;
  urls?: string[];
}): Promise<OrchestratorPipelineResult> => {
  const response = await axios.post<OrchestratorPipelineResult>(`${API_BASE}/orchestrator/analyze`, payload);
  return response.data;
};

export const fetchEmailPresets = async (): Promise<EmailPreset[]> => {
  const response = await axios.get<EmailPreset[]>(`${API_BASE}/orchestrator/presets`);
  return response.data;
};

export const fetchThreatIntelligence = async (query?: string) => {
  const params = query ? { query } : {};
  const response = await axios.get(`${API_BASE}/threat-intel`, { params });
  return response.data;
};

export const fetchScanHistory = async (page: number = 1, limit: number = 20, verdict?: string) => {
  const params: any = { page, limit };
  if (verdict) params.verdict = verdict;
  const response = await axios.get(`${API_BASE}/history`, { params });
  return response.data;
};

export const fetchScanStats = async (): Promise<ScanStats> => {
  const response = await axios.get<ScanStats>(`${API_BASE}/history/stats`);
  return response.data;
};

export const api = {
  getEmails: async (
    paramsOrPage?: any,
    limit = 200,
    category = 'all',
    query = '',
    signal?: AbortSignal
  ): Promise<{ total_count: number; folder_counts?: { total: number; safe: number; suspicious: number; phishing: number }; emails: EmailListItem[] }> => {
    let params: any = {};
    if (typeof paramsOrPage === 'object' && paramsOrPage !== null) {
      params = { page: 1, limit: 200, ...paramsOrPage };
    } else {
      params = { page: paramsOrPage || 1, limit, category, query };
    }
    const response = await axios.get(`${API_BASE}/emails`, {
      params,
      signal,
      timeout: 10000,
    });
    return response.data;
  },

  getEmailDetail: async (id: string): Promise<EmailDetail> => {
    const response = await axios.get(`${API_BASE}/emails/${id}`, { timeout: 10000 });
    return response.data;
  },

  reanalyzeEmail: async (id: string): Promise<EmailDetail> => {
    const response = await axios.post(`${API_BASE}/emails/reanalyze/${id}`, null, { timeout: 30000 });
    return response.data;
  },

  syncEmails: async (): Promise<any> => {
    const response = await axios.post(`${API_BASE}/auth/sync`, null, { timeout: 15000 });
    return response.data;
  },

  getSyncStatus: async (): Promise<{
    running: boolean;
    total_in_inbox: number;
    total_to_sync: number;
    processed: number;
    synced_count: number;
    total_in_db: number;
    last_sync_at?: string | null;
    error?: string | null;
  }> => {
    const response = await axios.get(`${API_BASE}/auth/sync/status`, { timeout: 8000 });
    return response.data;
  },

  ingestEmail: async (payload: {
    subject?: string;
    sender?: string;
    recipient?: string;
    return_path?: string;
    reply_to?: string;
    body_plain?: string;
    body_html?: string;
    headers?: Record<string, any>;
    raw_eml?: string;
  }): Promise<{ status: string; email_id: string; verdict: string; pipeline_result: OrchestratorPipelineResult }> => {
    const response = await axios.post(`${API_BASE}/emails/ingest`, payload);
    return response.data;
  },

  deleteEmail: async (id: string): Promise<void> => {
    await axios.delete(`${API_BASE}/emails/${id}`);
  },

  deepEvaluateEmail: async (id: string): Promise<EmailDetail> => {
    const response = await axios.post(`${API_BASE}/emails/${id}/actions/deep-evaluate`);
    return response.data;
  },

  quarantineEmail: async (id: string): Promise<any> => {
    const response = await axios.post(`${API_BASE}/emails/${id}/actions/quarantine`);
    return response.data;
  },

  unquarantineEmail: async (id: string): Promise<any> => {
    const response = await axios.post(`${API_BASE}/emails/${id}/actions/unquarantine`);
    return response.data;
  },

  blockSender: async (id: string): Promise<any> => {
    const response = await axios.post(`${API_BASE}/emails/${id}/actions/block-sender`);
    return response.data;
  },

  defangUrls: async (id: string): Promise<any> => {
    const response = await axios.post(`${API_BASE}/emails/${id}/actions/defang-urls`);
    return response.data;
  },

  executeAllPlaybook: async (id: string): Promise<any> => {
    const response = await axios.post(`${API_BASE}/emails/${id}/actions/execute-all-playbook`);
    return response.data;
  },

  getBlockedSenders: async (): Promise<any[]> => {
    const response = await axios.get(`${API_BASE}/emails/actions/blocked-senders`);
    return response.data;
  },

  getDashboardStats: async (timeRange: string = '7d'): Promise<any> => {
    const response = await axios.get(`${API_BASE}/dashboard/stats`, { params: { time_range: timeRange } });
    return response.data;
  },

  askEmailAssistant: async (
    emailId: string,
    question: string,
    metadata?: {
      subject?: string;
      sender_name?: string;
      sender_email?: string;
      verdict?: string;
      risk_score?: number;
      body_snippet?: string;
      analysis?: any;
    },
    conversation?: any[]
  ): Promise<{ email_id: string; question: string; answer: string }> => {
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
