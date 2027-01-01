export const DEFAULT_API_BASE_URL = (
  process.env.NEXT_PUBLIC_API_URL ||
  (process.env.NODE_ENV === "production"
    ? "https://chaosshield-engine.onrender.com"
    : "http://localhost:8080")
).replace(/\/+$/, "");

export type DefenseAction = "BLOCK_IMMEDIATELY" | "FLAG_FOR_AUDIT" | "ALLOW_TRAFFIC";

export interface EngineStatus {
  status: string;
  service: string;
  vectorBackend: string;
  embeddingMode: string;
  remediationMode: string;
  kafkaEnabled: boolean;
  blockThreshold: number;
  auditThreshold: number;
  indexedSignatures: number;
  checkedAt: string;
}

export interface ThreatEvaluationResult {
  action: DefenseAction;
  lowestScore: number;
  matchedAttackType: string;
  message: string;
  autoPatchCode: string | null;
}

export interface ThreatSignature {
  id: string;
  attackType: string;
  source: string;
  dimensions: number;
}

export interface ThreatEventRecord {
  timestamp: string;
  payload: string;
  action: DefenseAction;
  score: number;
  matchedAttackType: string;
  vectorBackend: string;
}

export interface FilterTestResult {
  httpStatus: number;
  body: Record<string, unknown>;
}

async function fetchJson<T>(url: string, init?: RequestInit): Promise<T> {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 15000);
  try {
    const res = await fetch(url, { ...init, signal: controller.signal, cache: "no-store" });
    if (!res.ok) {
      throw new Error(`HTTP ${res.status}`);
    }
    return (await res.json()) as T;
  } finally {
    clearTimeout(timeout);
  }
}

export function createClient(baseUrl: string) {
  const clean = baseUrl.replace(/\/+$/, "");
  return {
    getStatus: () => fetchJson<EngineStatus>(`${clean}/api/threats/status`),
    getSignatures: () => fetchJson<ThreatSignature[]>(`${clean}/api/threats/signatures`),
    getEvents: () => fetchJson<ThreatEventRecord[]>(`${clean}/api/threats/events`),
    evaluate: (prompt: string) =>
      fetchJson<ThreatEvaluationResult>(`${clean}/api/threats/evaluate`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ prompt }),
      }),
    search: (type: string) =>
      fetchJson<string[]>(`${clean}/api/threats/search?type=${encodeURIComponent(type)}`),
    addSignature: (attackType: string) =>
      fetchJson<ThreatSignature & { storedIn: string }>(`${clean}/api/threats/signatures`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ attackType }),
      }),
    testFilter: async (prompt: string): Promise<FilterTestResult> => {
      const res = await fetch(`${clean}/api/inspect?prompt=${encodeURIComponent(prompt)}`, {
        cache: "no-store",
      });
      let body: Record<string, unknown> = {};
      try {
        body = (await res.json()) as Record<string, unknown>;
      } catch {
        body = { message: res.statusText };
      }
      return { httpStatus: res.status, body };
    },
  };
}
