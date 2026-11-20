export type TaskWorkflowView = {
  enabled: boolean;
  steps: Array<{
    id: number;
    kind: string;
    resource_id: number;
    state: string;
    conversation_id?: number;
    requested_by_intent_id?: number;
    depends_on: number[];
    auto_collected: boolean;
    executor_collected: boolean;
    reason?: string;
    can_retry?: boolean;
    can_cancel?: boolean;
    retry_of?: number;
    started_at?: string;
    timing?: { queue_ms: number; elapsed_ms: number; execution_ms?: number; first_response_ms?: number | null; tool_ms?: number | null };
  }>;
  analyses: Array<{
    recipients?: Array<{intent_id:number;collected:boolean}>;
    id: number;
    agent: string;
    state: string;
    auto_collected: boolean;
    executor_collected: boolean;
    requested_by_intent_id?: number;
  }>;
  findings: Array<{ finding_id: number; name: string; state: string; review_state: string; report_current: boolean }>;
  pending_evidence_reviews: number;
  auth_waiting: number;
  task_review: string;
  preflight_running?: boolean;
  queue_blocked_reason?: string;
  queue_fault?: { reason: string; task_id?: number; step_id?: number; at: string };
  summary_available?: boolean;
  capabilities?: Array<{
    agent_key: string; executor?: string; enabled: boolean; required_tools_ready: boolean; missing_tools: string[];
    configuration_ready: boolean; missing_skills: string[]; model_configured: boolean; runtime_ready: boolean;
    runtime_probe?: { state: string };
    model_probe: { state: string; reason?: string; duration_ms: number };
    mcps: Array<{ id: number; name: string; enabled: boolean; probe: { state: string; reason?: string; duration_ms: number } }>;
  }>;
  summary?: { path: string; sha256: string; format: string };
};
