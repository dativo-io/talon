CREATE TABLE IF NOT EXISTS delegated_settlements (
	runtime_id TEXT NOT NULL,
	sandbox_ref TEXT NOT NULL,
	request_id TEXT NOT NULL,
	runtime TEXT NOT NULL DEFAULT '',
	correlation_id TEXT NOT NULL,
	tenant_id TEXT NOT NULL,
	agent_name TEXT NOT NULL,
	provider TEXT NOT NULL,
	model TEXT NOT NULL DEFAULT '',
	estimate REAL NOT NULL DEFAULT 0,
	response_pii_action TEXT NOT NULL DEFAULT '',
	session_id TEXT NOT NULL DEFAULT '',
	session_source TEXT NOT NULL DEFAULT '',
	reservation_row TEXT NOT NULL DEFAULT '',
	reservation_estimate REAL NOT NULL DEFAULT 0,
	count_tokens INTEGER NOT NULL DEFAULT 0,
	policy_ref TEXT NOT NULL DEFAULT '',
	principal_json TEXT NOT NULL DEFAULT '{}',
	started_at TIMESTAMP NOT NULL,
	status TEXT NOT NULL,
	settled_at TIMESTAMP,
	settled_evidence_id TEXT NOT NULL DEFAULT '',
	settled_cost REAL NOT NULL DEFAULT 0,
	settled_block INTEGER NOT NULL DEFAULT 0,
	settled_code TEXT NOT NULL DEFAULT '',
	session_state TEXT NOT NULL DEFAULT 'none',
	session_cost REAL NOT NULL DEFAULT 0,
	session_tokens INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (runtime_id, sandbox_ref, request_id)
);
CREATE INDEX IF NOT EXISTS idx_delegated_settlements_status ON delegated_settlements(status, started_at);
CREATE INDEX IF NOT EXISTS idx_delegated_settlements_agent ON delegated_settlements(tenant_id, agent_name, status);
CREATE INDEX IF NOT EXISTS idx_delegated_settlements_session_state ON delegated_settlements(session_state);
CREATE INDEX IF NOT EXISTS idx_delegated_settlements_settled_at ON delegated_settlements(settled_at);
