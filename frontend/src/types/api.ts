export interface User {
  id: string;
  email: string;
  full_name: string;
  role: string;
  department: string;
  is_active: boolean;
  theme_preference: string;
  notifications_enabled: boolean;
  last_login_at?: string | null;
  created_at: string;
}

export interface TokenResponse {
  access_token: string;
  refresh_token: string;
  token_type: string;
  expires_in: number;
  user: User;
}

export interface EvidenceItem {
  feature: string;
  observation: string;
  weight: string;
}

export interface AnalysisRecord {
  id: string;
  analysis_type: string;
  input_summary: string;
  target_value?: string | null;
  classification: string;
  risk_score: number;
  severity: string;
  confidence?: number | null;
  confidence_type: string;
  model_name: string;
  model_version: string;
  model_status: string;
  is_synthetic: boolean;
  evidence: EvidenceItem[];
  indicators: string[];
  explanation: string;
  recommendations: string[];
  signal_breakdown: Record<string, number>;
  limitations: string[];
  raw_result: Record<string, unknown>;
  created_at?: string | null;
}

export interface ModelHealthEntry {
  display_name: string;
  model_type: string;
  loaded: boolean;
  status: string;
  version: string;
  artifact_path: string;
  load_error?: string | null;
  device?: string;
  dataset: string;
}

export interface ModelHealthResponse {
  overall_status: string;
  ai_enabled: boolean;
  loaded_count: number;
  total_models: number;
  last_loaded_at?: string | null;
  models: Record<string, ModelHealthEntry>;
}

export interface DashboardOverview {
  kpis: {
    total_analyses: number;
    threats_detected: number;
    critical_alerts: number;
    phishing_detections: number;
    suspicious_urls: number;
    behavioral_anomalies: number;
    open_incidents: number;
    average_risk_score: number;
    synthetic_analyses: number;
  };
  contains_synthetic_data: boolean;
  recent_events: Array<{
    id: string;
    analysis_type: string;
    input_summary: string;
    classification: string;
    risk_score: number;
    severity: string;
    model_name: string;
    model_status: string;
    is_synthetic: boolean;
    created_at?: string | null;
  }>;
  recent_investigations: Array<{
    id: string;
    title: string;
    status: string;
    severity: string;
    category: string;
    is_synthetic: boolean;
    updated_at?: string | null;
  }>;
  model_health: ModelHealthResponse;
  defense: { mode: string; active_blocks: number; waiting_for_review: number };
}

export interface IncidentNote {
  id: string;
  author_name: string;
  content: string;
  note_type: string;
  created_at?: string | null;
}

export interface Incident {
  id: string;
  title: string;
  description: string;
  status: 'New' | 'Investigating' | 'Contained' | 'Resolved' | 'False Positive';
  severity: 'low' | 'moderate' | 'high' | 'critical';
  category: string;
  source: string;
  related_analysis_id?: string | null;
  assigned_user_id?: string | null;
  assigned_user_name?: string | null;
  resolution_notes: string;
  related_indicators: string[];
  is_synthetic: boolean;
  created_at?: string | null;
  updated_at?: string | null;
  notes_count: number;
  notes?: IncidentNote[];
}

export interface ThreatIndicator {
  id: string;
  indicator_type: string;
  indicator_value: string;
  reputation: string;
  severity: string;
  confidence?: number | null;
  source: string;
  source_reference?: string | null;
  tags: string[];
  is_synthetic: boolean;
  first_seen_at?: string | null;
  last_seen_at?: string | null;
  retrieved_at?: string | null;
}

export interface AnomalyRecord {
  id: string;
  event_id?: string | null;
  actor_id: string;
  event_type: string;
  resource: string;
  source_ip?: string | null;
  is_anomaly: boolean;
  anomaly_score: number;
  raw_decision_score?: number | null;
  severity: string;
  unusual_features: Array<{
    feature: string;
    value: number;
    baseline_mean: number;
    baseline_p95?: number;
    z_score: number;
    direction?: string;
  }>;
  investigation_status: string;
  model_version: string;
  model_status: string;
  explanation: string;
  recommended_actions: string[];
  is_synthetic: boolean;
  created_at?: string | null;
}

export interface BehavioralEvent {
  id: string;
  actor_id: string;
  event_type: string;
  resource: string;
  source_ip?: string | null;
  failed_login_count: number;
  hour_of_day: number;
  session_duration_minutes: number;
  access_frequency_per_hour: number;
  unique_resources_accessed: number;
  bytes_transferred_mb: number;
  is_synthetic: boolean;
  event_timestamp?: string | null;
}

export interface CopilotMessage {
  id: string;
  role: 'user' | 'assistant' | 'system';
  content: string;
  provider: string;
  citations: string[];
  safety_notes: string[];
  created_at?: string | null;
}

export interface SimulationScenario {
  key: string;
  title: string;
  category: string;
  difficulty: string;
  description: string;
  workflow_steps: number;
  is_synthetic: boolean;
}

export interface SimulationSession {
  id: string;
  scenario_key: string;
  scenario_title: string;
  status: string;
  summary: string;
  ai_findings: Record<string, unknown>;
  recommended_workflow: string[];
  final_assessment: string;
  score?: number | null;
  is_synthetic: boolean;
  created_at?: string | null;
  events?: Array<{
    id: string;
    sequence_order: number;
    event_title: string;
    event_type: string;
    description: string;
    severity: string;
  }>;
}

export interface ReportRecord {
  id: string;
  title: string;
  report_type: string;
  format: string;
  file_size_bytes: number;
  incident_id?: string | null;
  analysis_id?: string | null;
  summary: string;
  is_synthetic_included: boolean;
  created_at?: string | null;
}

export interface AttackStory {
  type: string;
  title: string;
  mitre: string;
  explanation: string;
  next_step: string;
}

export interface RelatedFinding {
  id: string;
  analysis_type: string;
  input_summary: string;
  risk_score: number;
  severity: string;
  shared: string[];
}

export interface DefenseResult {
  mode: string;
  incident_id: string | null;
  actions: Array<{ id: string; target_type: string; target_value: string; status: string }>;
}

export interface DefenseOverview {
  policy: { mode: 'off' | 'approve' | 'auto'; block_threshold: number; incident_threshold: number };
  counts: Record<'proposed' | 'active' | 'dismissed' | 'reverted', number>;
  feed_enabled: boolean;
  items: Array<{
    id: string;
    target_type: string;
    target_value: string;
    status: string;
    reason: string;
    risk_score: number | null;
    incident_id: string | null;
    decided_by: string | null;
    updated_at: string;
  }>;
}

export interface AuthConfig {
  allow_registration: boolean;
  signup_role: string;
  demo_account: { email: string; password: string } | null;
}
