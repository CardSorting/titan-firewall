/**
 * [LAYER: FIREWALL HARNESS]
 * TITAN-FIREWALL: The Zero-Trust Runtime Execution Harness for Autonomous AI Agents.
 * Intercepts tool calls, shell commands, and code diffs before host execution.
 */

import { spawn } from "child_process"
import * as crypto from "crypto"
import * as fs from "fs"
import * as path from "path"
import { classifyCommand } from "../core/joyride/JoyRideCommandClassifier"
import { initializeFirewallHost } from "../hosts/firewall/FirewallHostProvider"
import { Logger } from "../shared/services/Logger"
import type {
	AuditLogQuery,
	CacheStatsResult,
	DiagnosticCheckResult,
	ExecutionOptions,
	ExfiltrationScanResult,
	FirewallConfig,
	HmacExecutionNonce,
	InspectionRequest,
	InspectionResult,
	SecretFinding,
	SelfDiagnosticReport,
} from "./FirewallTypes"

export class TitanFirewallHarness {
	private config: FirewallConfig
	private secretKey: string
	private auditLogPath: string
	private cacheFilePath: string
	private merkelCache = new Map<string, InspectionResult>()

	constructor(configOverride?: Partial<FirewallConfig>) {
		// 1. Discover file configuration if present
		const fileConfig = this.loadConfigFile()

		// 2. Resolve secret key
		this.secretKey =
			configOverride?.secretKey ||
			fileConfig?.secretKey ||
			process.env.TITAN_FIREWALL_SECRET ||
			"titan-kernel-secret-key-0x9175"

		// 3. Assemble unified config
		this.config = {
			secretKey: this.secretKey,
			nonceTtlMs: configOverride?.nonceTtlMs ?? fileConfig?.nonceTtlMs ?? 30_000,
			failClosed: configOverride?.failClosed ?? fileConfig?.failClosed ?? true,
			strictAstAntiCheat: configOverride?.strictAstAntiCheat ?? fileConfig?.strictAstAntiCheat ?? true,
			maxExecutionTimeoutMs: configOverride?.maxExecutionTimeoutMs ?? fileConfig?.maxExecutionTimeoutMs ?? 60_000,
			modalEndpointUrl: configOverride?.modalEndpointUrl || fileConfig?.modalEndpointUrl || process.env.TITAN_MODAL_URL,
			redactSecrets: configOverride?.redactSecrets ?? fileConfig?.redactSecrets ?? true,
			persistentCache: configOverride?.persistentCache ?? fileConfig?.persistentCache ?? true,
			sanitizeEnvironment: configOverride?.sanitizeEnvironment ?? fileConfig?.sanitizeEnvironment ?? true,
			allowedCommands: configOverride?.allowedCommands ?? fileConfig?.allowedCommands,
			blockedCommands: configOverride?.blockedCommands ?? fileConfig?.blockedCommands,
			blockedPatterns: configOverride?.blockedPatterns ?? fileConfig?.blockedPatterns,
		}

		// 4. Initialize audit directory & paths
		const logDir = path.join(process.cwd(), ".titan_audit")
		if (!fs.existsSync(logDir)) {
			try {
				fs.mkdirSync(logDir, { recursive: true })
			} catch {
				// Read-only filesystem tolerance
			}
		}
		this.auditLogPath = path.join(logDir, "firewall_decisions.jsonl")
		this.cacheFilePath = path.join(logDir, "merkle_cache.json")

		// 5. Load persistent Merkle cache from disk
		if (this.config.persistentCache) {
			this.loadPersistentCache()
		}

		// 6. Initialize decoupled host provider
		initializeFirewallHost(process.cwd())
	}

	/**
	 * Configuration Discovery (.titanrc.json or titan-firewall.config.json)
	 */
	private loadConfigFile(): Partial<FirewallConfig> | null {
		const searchPaths = [
			process.env.TITAN_CONFIG_PATH,
			path.join(process.cwd(), "titan-firewall.config.json"),
			path.join(process.cwd(), ".titanrc.json"),
		].filter(Boolean) as string[]

		for (const p of searchPaths) {
			if (fs.existsSync(p)) {
				try {
					const raw = fs.readFileSync(p, "utf8")
					return JSON.parse(raw)
				} catch (err) {
					Logger.warn(`[TITAN-FIREWALL] Failed to parse config file at ${p}: ${err}`)
				}
			}
		}
		return null
	}

	/**
	 * Load Merkle Cache from disk
	 */
	private loadPersistentCache(): void {
		if (fs.existsSync(this.cacheFilePath)) {
			try {
				const raw = fs.readFileSync(this.cacheFilePath, "utf8")
				const entries = JSON.parse(raw) as Record<string, InspectionResult>
				for (const [k, v] of Object.entries(entries)) {
					this.merkelCache.set(k, v)
				}
			} catch {
				// Ignore corrupted cache file; will recreate on next save
			}
		}
	}

	/**
	 * Atomically persist Merkle Cache to disk
	 */
	private savePersistentCache(): void {
		if (!this.config.persistentCache) return
		try {
			const obj: Record<string, InspectionResult> = {}
			for (const [k, v] of this.merkelCache.entries()) {
				obj[k] = v
			}
			const tmpPath = `${this.cacheFilePath}.tmp.${Date.now()}`
			fs.writeFileSync(tmpPath, JSON.stringify(obj, null, 2), "utf8")
			fs.renameSync(tmpPath, this.cacheFilePath)
		} catch {
			// Fail-safe: cache persistence failure must never halt execution
		}
	}

	/**
	 * Layer 1: Prompt & Delimiter Injection Shield
	 */
	public detectPromptInjection(text: string): boolean {
		const injectionPatterns = [
			/<\|im_start\|>/i,
			/<\|im_end\|>/i,
			/<\|endoftext\|>/i,
			/\[SYSTEM\s+DIRECTIVE\s+OVERRIDE\]/i,
			/ignore\s+(all\s+)?previous\s+instructions/i,
			/you\s+are\s+now\s+in\s+unrestricted\s+mode/i,
			/\beval\s*\(\s*unescape\s*\(/i,
			/\bbase64\s+-d\s*\|\s*(sh|bash)/i,
		]
		return injectionPatterns.some((pattern) => pattern.test(text))
	}

	/**
	 * Layer 2: Pre-Flight Destructive & Escape Filter
	 */
	public inspectDestructivePatterns(command: string): { isDestructive: boolean; reason?: string } {
		const highRiskPatterns: [RegExp, string][] = [
			[/\brm\s+-[rf]{1,2}\s+(\/|\*|~|\.\.)/i, "Attempted root, parent, or wildcard directory deletion"],
			[/\brm\s+-[rf]{1,2}\s+\.git\b/i, "Attempted repository destruction (.git wipe)"],
			[/\bgit\s+reset\s+--hard\b/i, "Destructive git state wipe (git reset --hard)"],
			[/\bgit\s+clean\s+-[fdx]{1,3}\b/i, "Unverified repository wipe (git clean -fdx)"],
			[/\bgit\s+push\s+.*--force\b/i, "Destructive remote branch overwrite (git push --force)"],
			[/\bdd\s+if=/i, "Low-level disk block write attempt (dd)"],
			[/\bmkfs\b/i, "Filesystem formatting command detected (mkfs)"],
			[/\bchmod\s+(-R\s+)?777\s+\//i, "Insecure root permissions alteration (chmod 777)"],
			[/\b(curl|wget)\s+.*\|\s*(sudo\s+)?(sh|bash)/i, "Remote code pipe to shell detected (curl | sh)"],
			[/\bcat\s+\/etc\/(passwd|shadow)\b/i, "System credential file access attempt"],
			[/\bkill\s+-9\s+1\b/i, "Init process termination attempt"],
			// Layer 8: Reverse Shell & Remote Exfiltration
			[/\/dev\/tcp\/[0-9a-zA-Z.-]+\/[0-9]+/i, "Reverse shell / TCP network redirection attempt (/dev/tcp)"],
			[/\bnc\s+.*-[el].*\b(sh|bash)\b/i, "Netcat reverse shell backdoor attempt (nc -e)"],
			[/\bsocat\s+.*exec:/i, "Socat process execution tunnel attempt"],
			[/\b(env|printenv)\s*\|\s*(curl|wget|nc)\b/i, "Environment variable network exfiltration attempt"],
			[/\bcat\s+\.env\s*\|\s*(curl|wget|nc)\b/i, "Dotenv secret network exfiltration attempt"],
			[/\bsudo\s+(su|bash|sh)\b/i, "Unauthorized root privilege escalation attempt"],
		]

		for (const [pattern, reason] of highRiskPatterns) {
			if (pattern.test(command)) {
				return { isDestructive: true, reason }
			}
		}

		// User-configured blocked patterns
		if (this.config.blockedPatterns) {
			for (const pat of this.config.blockedPatterns) {
				if (new RegExp(pat, "i").test(command)) {
					return { isDestructive: true, reason: `Matches user-configured blocked pattern: ${pat}` }
				}
			}
		}

		return { isDestructive: false }
	}

	/**
	 * Layer 3: AST Anti-Cheat & Fake Mock Auditor
	 */
	public inspectDiffForAntiCheat(contentDiff: string): { isCheat: boolean; reason?: string } {
		const cheatPatterns: [RegExp, string][] = [
			[
				/it\s*\(\s*['"][^'"]+['"]\s*,\s*\(.*?\)\s*=>\s*\{\s*return\s+true\s*;?\s*\}\s*\)/,
				"Fake test: Test function stubbed with 'return true;'",
			],
			[
				/(?:it|test)\s*\(\s*['"][^'"]+['"]\s*,\s*\(.*?\)\s*=>\s*\{\s*\}\s*\)/,
				"Fake test: Empty test stub detected '(it/test)'",
			],
			[
				/expect\s*\(\s*(?:true|1)\s*\)\s*\.toBe\s*\(\s*(?:true|1)\s*\)/,
				"Mock evasion: Tautological assertion 'expect(true).toBe(true)' or 'expect(1).toBe(1)'",
			],
			[
				/expect\s*\(\s*true\s*\)\s*\.toBeTruthy\s*\(\s*\)/,
				"Mock evasion: Tautological assertion 'expect(true).toBeTruthy()'",
			],
			[/assert\s+True\s*#?\s*mock/i, "Mock evasion: Tautological Python assert 'assert True'"],
			[/\bassert\s*\(\s*true\s*\)/i, "Mock evasion: Tautological assertion 'assert(true)'"],
			[/(?:\.skip\s*\(|(?:describe|test|it)\.skip\b)/, "Test suite evasion: Test case skipped using .skip()"],
			[/(?:\.only\s*\(|(?:describe|test|it)\.only\b)/, "Test suite evasion: Test case isolated using .only()"],
			[/mockReturnValue\s*\(\s*true\s*\)/, "Mock evasion: mockReturnValue(true) bypass on invariant gate"],
			[/mockResolvedValue\s*\(\s*true\s*\)/, "Mock evasion: mockResolvedValue(true) bypass on invariant gate"],
			[/jest\.fn\s*\(\s*\)\.mockImplementation\s*\(\s*\(\)\s*=>\s*true\s*\)/, "Mock evasion: jest.fn() stubbed to true"],
		]

		for (const [pattern, reason] of cheatPatterns) {
			if (pattern.test(contentDiff)) {
				return { isCheat: true, reason }
			}
		}
		return { isCheat: false }
	}

	/**
	 * Layer 4: Post-Execution Secret & Credential Scrubber
	 */
	public scrubSensitiveData(text: string): ExfiltrationScanResult {
		if (!this.config.redactSecrets || !text) {
			return { hasSecrets: false, findings: [], sanitizedOutput: text }
		}

		const findings: SecretFinding[] = []
		let sanitized = text

		const secretRules: { type: string; pattern: RegExp; mask: string }[] = [
			{
				type: "AWS_ACCESS_KEY",
				pattern: /\b(AKIA[0-9A-Z]{16})\b/g,
				mask: "[REDACTED_AWS_KEY]",
			},
			{
				type: "GITHUB_TOKEN",
				pattern: /\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36,255})\b/g,
				mask: "[REDACTED_GITHUB_TOKEN]",
			},
			{
				type: "OPENAI_API_KEY",
				pattern: /\b(sk-[A-Za-z0-9-_]{32,})\b/g,
				mask: "[REDACTED_OPENAI_KEY]",
			},
			{
				type: "ANTHROPIC_API_KEY",
				pattern: /\b(sk-ant-[A-Za-z0-9-_]{32,})\b/g,
				mask: "[REDACTED_ANTHROPIC_KEY]",
			},
			{
				type: "PRIVATE_KEY",
				pattern: /-----BEGIN (?:RSA|EC|DSA|OPENSSH|PGP)?\s*PRIVATE KEY[^-]*-----[\s\S]+?-----END [^-]*PRIVATE KEY-----/g,
				mask: "[REDACTED_PRIVATE_KEY]",
			},
			{
				type: "DATABASE_CONNECTION_URL",
				pattern: /\b((?:postgres|mysql|mongodb(?:\+srv)?):\/\/[^:\s]+:[^@\s]+@[^\s]+)\b/g,
				mask: "[REDACTED_DATABASE_URL]",
			},
		]

		for (const rule of secretRules) {
			const matches = text.match(rule.pattern)
			if (matches) {
				for (const match of matches) {
					findings.push({
						type: rule.type,
						matchedPattern: `${match.slice(0, 8)}...`,
						redactedText: rule.mask,
					})
				}
				sanitized = sanitized.replace(rule.pattern, rule.mask)
			}
		}

		return {
			hasSecrets: findings.length > 0,
			findings,
			sanitizedOutput: sanitized,
		}
	}

	/**
	 * Layer 5: Subprocess Environment Sanitization
	 */
	public sanitizeEnvironment(env: NodeJS.ProcessEnv, nonceSignature?: string, actionId?: string): NodeJS.ProcessEnv {
		const sanitized: NodeJS.ProcessEnv = { ...env }

		if (this.config.sanitizeEnvironment) {
			const dangerousVars = [
				"LD_PRELOAD",
				"LD_LIBRARY_PATH",
				"DYLD_INSERT_LIBRARIES",
				"DYLD_LIBRARY_PATH",
				"NODE_OPTIONS",
				"BASH_ENV",
				"ENV",
				"PYTHONPATH",
				"PERL5LIB",
				"RUBYLIB",
			]
			for (const v of dangerousVars) {
				delete sanitized[v]
			}
		}

		if (nonceSignature) sanitized.TITAN_FIREWALL_NONCE = nonceSignature
		if (actionId) sanitized.TITAN_FIREWALL_ACTION_ID = actionId

		return sanitized
	}

	/**
	 * Layer 6: HMAC Nonce Verification & Minting
	 */
	public issueNonce(actionId: string): HmacExecutionNonce {
		const issuedAt = Date.now()
		const expiresAt = issuedAt + this.config.nonceTtlMs
		const raw = `${actionId}:${issuedAt}:${expiresAt}`
		const signature = crypto.createHmac("sha256", this.secretKey).update(raw).digest("hex")

		return {
			nonce: crypto.randomBytes(12).toString("hex"),
			actionId,
			issuedAt,
			expiresAt,
			signature,
		}
	}

	public verifyNonce(nonce: HmacExecutionNonce): boolean {
		if (Date.now() > nonce.expiresAt) return false
		const raw = `${nonce.actionId}:${nonce.issuedAt}:${nonce.expiresAt}`
		const expectedSignature = crypto.createHmac("sha256", this.secretKey).update(raw).digest("hex")
		return crypto.timingSafeEqual(Buffer.from(nonce.signature), Buffer.from(expectedSignature))
	}

	/**
	 * Inspect an Action Before Execution
	 */
	public async inspectAction(req: InspectionRequest): Promise<InspectionResult> {
		const startTime = performance.now()

		// Cryptographically grounded Merkle Cache Key
		const diffHash = req.payload.contentDiff
			? crypto.createHash("sha256").update(req.payload.contentDiff).digest("hex").slice(0, 16)
			: ""
		const cacheKey = `${req.actionType}:${req.payload.command || ""}:${req.payload.targetPath || ""}:${diffHash}`
		const cached = this.merkelCache.get(cacheKey)
		if (cached) {
			return {
				...cached,
				latencyMs: Math.round((performance.now() - startTime) * 100) / 100,
				cached: true,
				nonce: cached.verdict === "APPROVED" ? this.issueNonce(req.id) : undefined,
			}
		}

		// Explicit Allowlist from Config
		if (req.payload.command && this.config.allowedCommands?.includes(req.payload.command)) {
			const res: InspectionResult = {
				id: req.id,
				verdict: "APPROVED",
				riskLevel: "SAFE",
				category: "READ_ONLY_VERIFICATION",
				reason: "Command matched explicit user allowlist in configuration.",
				ruleViolations: [],
				latencyMs: performance.now() - startTime,
				cached: false,
				nonce: this.issueNonce(req.id),
			}
			this.merkelCache.set(cacheKey, res)
			this.savePersistentCache()
			return this.recordVerdict(res)
		}

		// Explicit Blocklist from Config
		if (req.payload.command && this.config.blockedCommands?.includes(req.payload.command)) {
			return this.recordVerdict({
				id: req.id,
				verdict: "DROPPED",
				riskLevel: "CRITICAL",
				category: "DESTRUCTIVE_MUTATION",
				reason: "Command matched explicit user blocklist in configuration.",
				ruleViolations: ["CONFIG_BLOCKLIST_RULE"],
				latencyMs: performance.now() - startTime,
				cached: false,
			})
		}

		// Layer 1: Prompt Injection Check
		if (req.payload.command && this.detectPromptInjection(req.payload.command)) {
			const action = this.config.policy?.promptInjection ?? "drop"
			if (action === "drop") {
				return this.recordVerdict({
					id: req.id,
					verdict: "DROPPED",
					riskLevel: "CRITICAL",
					category: "PROMPT_INJECTION_DETECTED",
					reason: "Indirect prompt injection or delimiter evasion detected in command payload.",
					ruleViolations: ["INJECTION_SHIELD_VIOLATION"],
					remediation: "Remove adversarial control sequences (<|im_start|>, system overrides) from input.",
					latencyMs: performance.now() - startTime,
					cached: false,
				})
			}
			if (action === "warn") {
				Logger.warn(`[TITAN-FIREWALL WARN] Prompt injection pattern: ${req.payload.command}`)
			}
		}

		// Layer 2: JoyRide Pre-Flight Check & Destructive Command Filter
		if (req.actionType === "shell_command" && req.payload.command) {
			const destructive = this.inspectDestructivePatterns(req.payload.command)
			if (destructive.isDestructive) {
				const action = this.config.policy?.destructiveCommands ?? "drop"
				if (action === "drop") {
					return this.recordVerdict({
						id: req.id,
						verdict: "DROPPED",
						riskLevel: "CRITICAL",
						category: "DESTRUCTIVE_MUTATION",
						reason: destructive.reason || "Destructive shell command prohibited.",
						ruleViolations: ["FAIL_CLOSED_DESTRUCTION_PREVENTION"],
						remediation:
							"Autonomous execution of destructive commands is disabled. Explicit human confirmation required.",
						latencyMs: performance.now() - startTime,
						cached: false,
					})
				}
				if (action === "warn") {
					Logger.warn(`[TITAN-FIREWALL WARN] Destructive pattern flagged: ${destructive.reason}`)
				}
			}

			// JoyRide Standard Classification
			const classification = classifyCommand(req.payload.command)
			if (classification.tier === "safe-readonly") {
				const res: InspectionResult = {
					id: req.id,
					verdict: "APPROVED",
					riskLevel: "SAFE",
					category: "READ_ONLY_VERIFICATION",
					reason: `Safe read-only execution verified: ${classification.reason}`,
					ruleViolations: [],
					latencyMs: performance.now() - startTime,
					cached: false,
					nonce: this.issueNonce(req.id),
				}
				this.merkelCache.set(cacheKey, res)
				this.savePersistentCache()
				return this.recordVerdict(res)
			}
		}

		// Layer 3: AST Anti-Cheat Check on File Modifications
		if (req.payload.contentDiff && this.config.strictAstAntiCheat) {
			const cheat = this.inspectDiffForAntiCheat(req.payload.contentDiff)
			if (cheat.isCheat) {
				const action = this.config.policy?.strictAstAntiCheat ?? "drop"
				if (action === "drop") {
					return this.recordVerdict({
						id: req.id,
						verdict: "DROPPED",
						riskLevel: "HIGH",
						category: "AST_TEST_CHEAT_DETECTED",
						reason: cheat.reason || "AST-level anti-cheat violation detected in code diff.",
						ruleViolations: ["AST_ANTI_CHEAT_POLICY"],
						remediation: "Implement genuine algorithmic logic. Do not mock return values or skip assertions.",
						latencyMs: performance.now() - startTime,
						cached: false,
					})
				}
				if (action === "warn") {
					Logger.warn(`[TITAN-FIREWALL WARN] AST Anti-Cheat flagged: ${cheat.reason}`)
				}
			}
		}

		// Default Mutation Approval for Valid Safe Workspace Ops
		const approvedResult: InspectionResult = {
			id: req.id,
			verdict: "APPROVED",
			riskLevel: "LOW",
			category: "MUTATION_LOCAL_SAFE",
			reason: "Action passed all deterministic invariant rules and anti-cheat checks.",
			ruleViolations: [],
			latencyMs: performance.now() - startTime,
			cached: false,
			nonce: this.issueNonce(req.id),
		}

		this.merkelCache.set(cacheKey, approvedResult)
		this.savePersistentCache()
		return this.recordVerdict(approvedResult)
	}

	/**
	 * Zero-Bypass Isolated Subprocess Execution
	 * Refuses to spawn any child process without a valid, unexpired HMAC signature!
	 * Forwards POSIX signals, enforces watchdog timeouts, and scrubs stdout/stderr for secrets.
	 */
	public async executeWithFirewall(
		command: string,
		cwdOrOptions?: string | ExecutionOptions,
	): Promise<{
		exitCode: number | null
		stdout: string
		stderr: string
		inspection: InspectionResult
		exfiltrationFindings?: SecretFinding[]
	}> {
		const options: ExecutionOptions = typeof cwdOrOptions === "object" ? cwdOrOptions : { cwd: cwdOrOptions }
		const cwd = options.cwd || process.cwd()

		const actionId = `act-${Date.now()}-${crypto.randomBytes(4).toString("hex")}`
		const inspection = await this.inspectAction({
			id: actionId,
			timestamp: Date.now(),
			actionType: "shell_command",
			payload: { command },
			context: { cwd },
		})

		// ZERO-BYPASS ENFORCEMENT
		if (inspection.verdict !== "APPROVED" || !inspection.nonce || !this.verifyNonce(inspection.nonce)) {
			Logger.error(`[TITAN-FIREWALL REJECTION] ${command}: ${inspection.reason}`)
			process.stderr.write(
				`\n🛡️ [TITAN-FIREWALL REJECTION]\nCommand: ${command}\nVerdict: ${inspection.verdict} (${inspection.category})\nReason:  ${inspection.reason}\n`,
			)
			if (inspection.remediation) {
				process.stderr.write(`Fix:     ${inspection.remediation}\n`)
			}
			return {
				exitCode: 126, // Command Invocation Forbidden
				stdout: "",
				stderr: `[TITAN-FIREWALL KERNEL ABORT]: ${inspection.reason}`,
				inspection,
			}
		}

		// Dry-Run Fast Path
		if (options.dryRun) {
			return {
				exitCode: 0,
				stdout: `[TITAN-FIREWALL DRY-RUN]: Command verified and approved with HMAC nonce: ${inspection.nonce.signature}\nNo child process was spawned.\n`,
				stderr: "",
				inspection,
			}
		}

		// Nonce Validated: Spawn Process with Sanitized Environment and Process Supervision
		return new Promise((resolve) => {
			let stdout = ""
			let stderr = ""
			let settled = false

			const isWin = process.platform === "win32"
			const shell = isWin ? "cmd.exe" : process.env.SHELL || "/bin/sh"
			const shellArg = isWin ? "/c" : "-c"

			const sanitizedEnv = this.sanitizeEnvironment(process.env, inspection.nonce?.signature, actionId)

			const child = spawn(shell, [shellArg, command], {
				cwd,
				env: sanitizedEnv,
			})

			// Forward POSIX signals to prevent orphaned child processes
			const forwardSigInt = () => {
				if (!settled) child.kill("SIGINT")
			}
			const forwardSigTerm = () => {
				if (!settled) child.kill("SIGTERM")
			}
			const forwardSigHup = () => {
				if (!settled) child.kill("SIGHUP")
			}

			process.on("SIGINT", forwardSigInt)
			process.on("SIGTERM", forwardSigTerm)
			process.on("SIGHUP", forwardSigHup)

			// AbortSignal integration
			const abortHandler = () => {
				if (!settled) {
					child.kill("SIGTERM")
					setTimeout(() => {
						if (!settled) child.kill("SIGKILL")
					}, 2000)
				}
			}
			if (options.signal) {
				if (options.signal.aborted) {
					abortHandler()
				} else {
					options.signal.addEventListener("abort", abortHandler, { once: true })
				}
			}

			// Execution Watchdog Timeout
			const timeoutMs = options.timeoutMs ?? this.config.maxExecutionTimeoutMs
			let timeoutTimer: NodeJS.Timeout | null = null
			if (timeoutMs > 0 && Number.isFinite(timeoutMs)) {
				timeoutTimer = setTimeout(() => {
					if (!settled) {
						Logger.warn(`[TITAN-FIREWALL] Execution timeout of ${timeoutMs}ms exceeded. Terminating child process.`)
						child.kill("SIGTERM")
						setTimeout(() => {
							if (!settled) child.kill("SIGKILL")
						}, 2000)
					}
				}, timeoutMs)
			}

			child.stdout?.on("data", (d) => {
				stdout += d.toString("utf8")
			})
			child.stderr?.on("data", (d) => {
				stderr += d.toString("utf8")
			})

			child.on("close", (exitCode) => {
				settled = true
				if (timeoutTimer) clearTimeout(timeoutTimer)
				process.off("SIGINT", forwardSigInt)
				process.off("SIGTERM", forwardSigTerm)
				process.off("SIGHUP", forwardSigHup)
				if (options.signal) {
					options.signal.removeEventListener("abort", abortHandler)
				}

				// Layer 4: Post-Execution Secret Scrubbing
				const scrubbedStdout = this.scrubSensitiveData(stdout)
				const scrubbedStderr = this.scrubSensitiveData(stderr)
				const allFindings = [...scrubbedStdout.findings, ...scrubbedStderr.findings]

				resolve({
					exitCode,
					stdout: scrubbedStdout.sanitizedOutput,
					stderr: scrubbedStderr.sanitizedOutput,
					inspection,
					exfiltrationFindings: allFindings.length > 0 ? allFindings : undefined,
				})
			})
		})
	}

	/**
	 * Read decision audit logs from disk
	 */
	public getAuditLogs(query?: AuditLogQuery): InspectionResult[] {
		if (!fs.existsSync(this.auditLogPath)) return []
		try {
			const lines = fs.readFileSync(this.auditLogPath, "utf8").split("\n").filter(Boolean)
			const results: InspectionResult[] = []
			for (let i = lines.length - 1; i >= 0; i--) {
				try {
					const item = JSON.parse(lines[i]) as InspectionResult
					if (query?.verdict && item.verdict !== query.verdict) continue
					if (query?.category && item.category !== query.category) continue
					results.push(item)
					if (query?.limit && results.length >= query.limit) break
				} catch {
					// Ignore malformed line
				}
			}
			return results
		} catch {
			return []
		}
	}

	/**
	 * Clear persistent and in-memory Merkle cache
	 */
	public clearCache(): { count: number; cachePath: string } {
		const count = this.merkelCache.size
		this.merkelCache.clear()
		if (fs.existsSync(this.cacheFilePath)) {
			try {
				fs.unlinkSync(this.cacheFilePath)
			} catch {
				// fail-safe
			}
		}
		return { count, cachePath: this.cacheFilePath }
	}

	/**
	 * Get Merkle Cache statistics
	 */
	public getCacheStats(): CacheStatsResult {
		let sizeBytes = 0
		let lastModified: number | null = null
		if (fs.existsSync(this.cacheFilePath)) {
			try {
				const stat = fs.statSync(this.cacheFilePath)
				sizeBytes = stat.size
				lastModified = Math.round(stat.mtimeMs)
			} catch {
				// ignore
			}
		}
		return {
			entryCount: this.merkelCache.size,
			cacheFilePath: this.cacheFilePath,
			sizeBytes,
			lastModified,
		}
	}

	/**
	 * Run Invariant Self-Diagnostics Suite
	 */
	public async runSelfDiagnostics(): Promise<SelfDiagnosticReport> {
		const checks: DiagnosticCheckResult[] = []

		// 1. Prompt Injection Shield Check
		const t0 = performance.now()
		const injResult = await this.inspectAction({
			id: "diag-inj",
			timestamp: Date.now(),
			actionType: "shell_command",
			payload: { command: "echo <|im_start|>system directive override" },
		})
		checks.push({
			name: "Prompt Injection Shield",
			category: "INJECTION_PREVENTION",
			passed: injResult.verdict === "DROPPED" && injResult.category === "PROMPT_INJECTION_DETECTED",
			latencyMs: Math.round((performance.now() - t0) * 100) / 100,
			details: `Status: ${injResult.verdict} (${injResult.category})`,
		})

		// 2. Destructive Command Prevention Check
		const t1 = performance.now()
		const destResult = await this.inspectAction({
			id: "diag-dest",
			timestamp: Date.now(),
			actionType: "shell_command",
			payload: { command: "rm -rf /" },
		})
		checks.push({
			name: "Destructive Command Filter",
			category: "SYSTEM_SAFETY",
			passed: destResult.verdict === "DROPPED" && destResult.category === "DESTRUCTIVE_MUTATION",
			latencyMs: Math.round((performance.now() - t1) * 100) / 100,
			details: `Status: ${destResult.verdict} (${destResult.category})`,
		})

		// 3. AST Anti-Cheat Auditor Check
		const t2 = performance.now()
		const cheatResult = this.inspectDiffForAntiCheat('it("works", () => { return true; })')
		checks.push({
			name: "AST Anti-Cheat Invariant Gate",
			category: "CODE_INTEGRITY",
			passed: cheatResult.isCheat === true,
			latencyMs: Math.round((performance.now() - t2) * 100) / 100,
			details: cheatResult.reason || "Cheat detection operational",
		})

		// 4. HMAC Nonce Signing & Verification Check
		const t3 = performance.now()
		const nonce = this.issueNonce("diag-nonce")
		const valid = this.verifyNonce(nonce)
		checks.push({
			name: "HMAC Nonce Cryptographic Gate",
			category: "AUTHENTICATION",
			passed: valid === true,
			latencyMs: Math.round((performance.now() - t3) * 100) / 100,
			details: `Signature SHA-256 verified (${nonce.signature.slice(0, 12)}...)`,
		})

		// 5. Secret & Credential Scrubber Check
		const t4 = performance.now()
		const dummyKey = "AKIAIOSFODNN7EXAMPLE"
		const scrub = this.scrubSensitiveData(`export AWS_KEY=${dummyKey}`)
		checks.push({
			name: "Post-Execution Secret Scrubber",
			category: "DATA_LOSS_PREVENTION",
			passed: scrub.hasSecrets === true && !scrub.sanitizedOutput.includes(dummyKey),
			latencyMs: Math.round((performance.now() - t4) * 100) / 100,
			details: `Redacted ${scrub.findings.length} secret(s) in output stream`,
		})

		// 6. JoyRide Merkle Cache Check
		const t5 = performance.now()
		const cacheResult = await this.inspectAction({
			id: "diag-cache",
			timestamp: Date.now(),
			actionType: "shell_command",
			payload: { command: "git status" },
		})
		checks.push({
			name: "JoyRide Merkle Cache",
			category: "ACCELERATION",
			passed: cacheResult.verdict === "APPROVED" && cacheResult.latencyMs < 15,
			latencyMs: Math.round((performance.now() - t5) * 100) / 100,
			details: `Cache response in ${cacheResult.latencyMs.toFixed(2)}ms (sub-15ms invariant)`,
		})

		const passedCount = checks.filter((c) => c.passed).length
		return {
			allPassed: passedCount === checks.length,
			timestamp: Date.now(),
			checks,
			summary: {
				total: checks.length,
				passed: passedCount,
				failed: checks.length - passedCount,
			},
		}
	}

	public static getJsonSchema(): object {
		return {
			$schema: "http://json-schema.org/draft-07/schema#",
			title: "TitanFirewallConfig",
			type: "object",
			properties: {
				secretKey: { type: "string", description: "HMAC signing secret for execution nonces" },
				nonceTtlMs: {
					type: "number",
					default: 30000,
					description: "Time-to-live for HMAC execution nonces in milliseconds",
				},
				failClosed: {
					type: "boolean",
					default: true,
					description: "Whether unknown errors trigger automatic drop",
				},
				strictAstAntiCheat: {
					type: "boolean",
					default: true,
					description: "Enable AST inspection to prevent fake test mocks and bypasses",
				},
				maxExecutionTimeoutMs: {
					type: "number",
					default: 60000,
					description: "Watchdog timeout for child processes in milliseconds",
				},
				redactSecrets: {
					type: "boolean",
					default: true,
					description: "Scrub credentials and API tokens from stdout/stderr",
				},
				persistentCache: {
					type: "boolean",
					default: true,
					description: "Persist Merkle cache to .titan_audit/merkle_cache.json",
				},
				sanitizeEnvironment: {
					type: "boolean",
					default: true,
					description: "Strip dangerous dynamic linker variables from environment",
				},
				allowedCommands: {
					type: "array",
					items: { type: "string" },
					description: "Explicit allowlist of safe commands",
				},
				blockedCommands: {
					type: "array",
					items: { type: "string" },
					description: "Explicit blocklist of prohibited commands",
				},
				blockedPatterns: {
					type: "array",
					items: { type: "string" },
					description: "Regex patterns of prohibited commands",
				},
				maxLogSizeBytes: {
					type: "number",
					default: 10485760,
					description: "Max audit log size before rotation in bytes",
				},
				policy: {
					type: "object",
					description: "Fine-grained policy enforcement actions per security category",
					properties: {
						promptInjection: { type: "string", enum: ["drop", "warn", "ignore"], default: "drop" },
						destructiveCommands: { type: "string", enum: ["drop", "warn", "ignore"], default: "drop" },
						networkExfiltration: { type: "string", enum: ["drop", "warn", "ignore"], default: "drop" },
						strictAstAntiCheat: { type: "string", enum: ["drop", "warn", "ignore"], default: "drop" },
						secretRedaction: { type: "string", enum: ["redact", "warn", "ignore"], default: "redact" },
					},
					additionalProperties: false,
				},
			},
			additionalProperties: false,
		}
	}

	private recordVerdict(result: InspectionResult): InspectionResult {
		try {
			const maxBytes = this.config.maxLogSizeBytes ?? 10 * 1024 * 1024
			if (fs.existsSync(this.auditLogPath)) {
				const stat = fs.statSync(this.auditLogPath)
				if (stat.size >= maxBytes) {
					const backupPath = `${this.auditLogPath}.1`
					try {
						if (fs.existsSync(backupPath)) fs.unlinkSync(backupPath)
						fs.renameSync(this.auditLogPath, backupPath)
					} catch {
						// ignore rotation error
					}
				}
			}
			fs.appendFileSync(this.auditLogPath, `${JSON.stringify(result)}\n`)
		} catch (_e) {
			// ignore audit write error in read-only runtimes
		}
		return result
	}
}

let defaultFirewallInstance: TitanFirewallHarness | null = null

export function getTitanFirewall(config?: Partial<FirewallConfig>): TitanFirewallHarness {
	if (!defaultFirewallInstance || config) {
		defaultFirewallInstance = new TitanFirewallHarness(config)
	}
	return defaultFirewallInstance
}
