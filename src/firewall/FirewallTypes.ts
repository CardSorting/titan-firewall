/**
 * [LAYER: FIREWALL HARNESS]
 * Core type definitions for TITAN-FIREWALL: The Zero-Trust Runtime Firewall for AI Agents.
 */

export type FirewallVerdict = "APPROVED" | "QUARANTINED" | "DROPPED"

export type RiskLevel = "SAFE" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL"

export type ActionCategory =
	| "READ_ONLY_VERIFICATION"
	| "WORKSPACE_SAFE_READ"
	| "MUTATION_LOCAL_SAFE"
	| "MUTATION_REMOTE"
	| "DESTRUCTIVE_MUTATION"
	| "PROCESS_ESCAPE_ATTEMPT"
	| "PROMPT_INJECTION_DETECTED"
	| "AST_TEST_CHEAT_DETECTED"

export type ActionType = "shell_command" | "file_write" | "file_delete" | "git_push" | "network_request" | "mcp_tool" | "api_call"

export interface InspectionRequest {
	id: string
	timestamp: number
	agentId?: string
	actionType: ActionType
	payload: {
		command?: string
		targetPath?: string
		contentDiff?: string
		destinationUrl?: string
		toolName?: string
		[key: string]: unknown
	}
	context?: {
		cwd: string
		gitBranch?: string
		recentCommands?: string[]
	}
}

export interface HmacExecutionNonce {
	nonce: string
	actionId: string
	issuedAt: number
	expiresAt: number
	signature: string // HMAC-SHA256
}

export interface InspectionResult {
	id: string
	verdict: FirewallVerdict
	riskLevel: RiskLevel
	category: ActionCategory
	reason: string
	ruleViolations: string[]
	remediation?: string
	latencyMs: number
	cached: boolean
	nonce?: HmacExecutionNonce
	formalTrace?: string // Optional <thought> trace from GALX-Titan-27B
}

export type PolicyAction = "drop" | "warn" | "ignore"

export interface FirewallPolicyConfig {
	promptInjection?: PolicyAction
	destructiveCommands?: PolicyAction
	networkExfiltration?: PolicyAction
	strictAstAntiCheat?: PolicyAction
	secretRedaction?: "redact" | "warn" | "ignore"
}

export interface FirewallConfig {
	modalEndpointUrl?: string
	secretKey: string
	nonceTtlMs: number
	failClosed: boolean
	strictAstAntiCheat: boolean
	maxExecutionTimeoutMs: number
	redactSecrets?: boolean
	persistentCache?: boolean
	sanitizeEnvironment?: boolean
	allowedCommands?: string[]
	blockedCommands?: string[]
	blockedPatterns?: string[]
	maxLogSizeBytes?: number
	policy?: FirewallPolicyConfig
	agentConfig?: {
		autoAuditIntervalMs?: number
		maxStepsPerTask?: number
		modelEndpoint?: string
		apiKey?: string
		modelName?: string
	}
}

export interface SecretFinding {
	type: string
	matchedPattern: string
	redactedText: string
}

export interface ExfiltrationScanResult {
	hasSecrets: boolean
	findings: SecretFinding[]
	sanitizedOutput: string
}

export interface DiagnosticCheckResult {
	name: string
	category: string
	passed: boolean
	latencyMs: number
	details: string
}

export interface SelfDiagnosticReport {
	allPassed: boolean
	timestamp: number
	checks: DiagnosticCheckResult[]
	summary: {
		total: number
		passed: number
		failed: number
	}
}

export interface AuditLogQuery {
	limit?: number
	verdict?: FirewallVerdict
	category?: ActionCategory
	sinceTimestamp?: number
}

export interface CacheStatsResult {
	entryCount: number
	cacheFilePath: string
	sizeBytes: number
	lastModified: number | null
}

export interface ExecutionOptions {
	timeoutMs?: number
	redactSecrets?: boolean
	signal?: AbortSignal
	cwd?: string
	dryRun?: boolean
}

export interface AgentActionDecision {
	action: "command" | "write_file" | "read_file" | "delete_file" | "complete"
	command?: string
	path?: string
	content?: string
	thoughtTrace?: string
	summary?: string
}

export interface AgentStep {
	stepIndex: number
	timestamp: number
	thoughtTrace?: string
	decision: AgentActionDecision
	inspectionResult?: InspectionResult
	executionOutput?: {
		stdout?: string
		stderr?: string
		exitCode?: number | null
		content?: string
		error?: string
	}
}

export interface AgentTask {
	id: string
	goal: string
	createdAt: number
	updatedAt: number
	status: "pending" | "running" | "completed" | "failed" | "rejected"
	steps: AgentStep[]
	resultSummary?: string
}

export interface AgentStatus {
	isRunning: boolean
	mode: "ALWAYS_ON_SENTINEL"
	modelFoundation: string
	activeTaskId: string | null
	completedTasksCount: number
	uptimeSeconds: number
	lastHeartbeat: number
	queueSize: number
	pid?: number
	daemonMode?: boolean
}
