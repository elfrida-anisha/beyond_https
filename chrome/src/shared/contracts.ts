export interface ObservedDomain {
  host: string;
  request_count: number;
  resource_types: string[];
}

export interface RedirectHop {
  from_host: string;
  to_host: string;
}

export interface PageFormMetadata {
  form_count: number;
  password_form_count: number;
  cross_host_password_form_count: number;
  bitb_detected?: boolean;
}

export interface BrowserSessionAnalysisRequest {
  top_level_host: string;
  domains: ObservedDomain[];
  cross_host_post_count: number;
  redirects: RedirectHop[];
  page_forms?: PageFormMetadata | null;
  tls_state?: 'secure' | 'insecure' | 'broken';
  tls_certificate_sha256?: string;
  include_urlscan: boolean;
  include_google_safe_browsing: boolean;
  include_domain_age: boolean;
  include_urlvet: boolean;
  include_groq_explanation: boolean;
}

export interface AnalyzeLinkRequest {
  url: string;
  include_urlscan: boolean;
  include_google_safe_browsing: boolean;
  include_domain_age: boolean;
  include_urlvet: boolean;
  include_groq_explanation: boolean;
}

export interface AnalysisSignal {
  code: string;
  summary: string;
  points: number;
}

export interface AnalysisSource {
  name: string;
  status: string;
  detail?: string;
}

export interface BrowserSessionAnalysisResponse {
  schema_version: string;
  verdict: 'low' | 'caution' | 'high' | 'unknown';
  risk_score: number;
  confidence: 'low' | 'medium' | 'high';
  signals: AnalysisSignal[];
  sources: AnalysisSource[];
  recommendation: string;
  ai_explanation?: string | null;
  checked_at: string;
}
