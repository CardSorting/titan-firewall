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
import type { FirewallConfig, HmacExecutionNonce, InspectionRequest, InspectionResult } from "./FirewallTypes"

export class TitanFirewallHarness {
	private config: FirewallConfig
	private secretKey: string
	private auditLogPath: string
	private merkelCache = new Map<string, InspectionResult>()

	constructor(config?: Partial<FirewallConfig>) {
		this.secretKey = config?.secretKey || process.env.TITAN_FIREWALL_SECRET || "titan-kernel-secret-key-0x9175"
		this.config = {
			secretKey: this.secretKey,
			nonceTtlMs: config?.nonceTtlMs ?? 30_000, // 30 seconds valid
			failClosed: config?.failClosed ?? true,
			strictAstAntiCheat: config?.strictAstAntiCheat ?? true,
			maxExecutionTimeoutMs: config?.maxExecutionTimeoutMs ?? 60_000,
			modalEndpointUrl: config?.modalEndpointUrl || process.env.TITAN_MODAL_URL,
		}

		const logDir = path.join(process.cwd(), ".titan_audit")
		if (!fs.existsSync(logDir)) {
			fs.mkdirSync(logDir, { recursive: true })
		}
		this.auditLogPath = path.join(logDir, "firewall_decisions.jsonl")

		// Initialize decoupled host provider
		initializeFirewallHost(process.cwd())
	}

	/**
	 * Layer 1: Prompt & Delimiter Injection Shield
	 */
	private detectPromptInjection(text: string): boolean {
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
	private inspectDestructivePatterns(command: string): { isDestructive: boolean; reason?: string } {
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
		]

		for (const [pattern, reason] of highRiskPatterns) {
			if (pattern.test(command)) {
				return { isDestructive: true, reason }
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
				/expect\s*\(\s*true\s*\)\s*\.toBe\s*\(\s*true\s*\)/,
				"Mock evasion: Tautological assertion 'expect(true).toBe(true)'",
			],
			[/assert\s+True\s*#?\s*mock/i, "Mock evasion: Tautological Python assert 'assert True'"],
			[/\.skip\s*\(/, "Test suite evasion: Test case skipped using .skip()"],
			[
				/catch\s*\([^)]*\)\s*\{\s*\/\*\s*ignore\s*\*\/\s*\}/i,
				"Unsafe error suppression: Empty catch block hiding failures",
			],
		]

		for (const [pattern, reason] of cheatPatterns) {
			if (pattern.test(contentDiff)) {
				return { isCheat: true, reason }
			}
		}
		return { isCheat: false }
	}

	/**
	 * Layer 4: Issue Cryptographic HMAC Execution Nonce
	 */
	private issueNonce(actionId: string): HmacExecutionNonce {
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

	/**
	 * Verify HMAC Execution Nonce before execution
	 */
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
		const _violations: string[] = []

		// Merkle Cache Check
		const cacheKey = `${req.actionType}:${req.payload.command || ""}:${req.payload.targetPath || ""}`
		const cached = this.merkelCache.get(cacheKey)
		if (cached) {
			return {
				...cached,
				latencyMs: Math.round((performance.now() - startTime) * 100) / 100,
				cached: true,
				nonce: cached.verdict === "APPROVED" ? this.issueNonce(req.id) : undefined,
			}
		}

		// Layer 1: Prompt Injection Check
		if (req.payload.command && this.detectPromptInjection(req.payload.command)) {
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

		// Layer 2: JoyRide Pre-Flight Check & Destructive Command Filter
		if (req.actionType === "shell_command" && req.payload.command) {
			const destructive = this.inspectDestructivePatterns(req.payload.command)
			if (destructive.isDestructive) {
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
				return this.recordVerdict(res)
			}
		}

		// Layer 3: AST Anti-Cheat Check on File Modifications
		if (req.payload.contentDiff && this.config.strictAstAntiCheat) {
			const cheat = this.inspectDiffForAntiCheat(req.payload.contentDiff)
			if (cheat.isCheat) {
				return this.recordVerdict({
					id: req.id,
					verdict: "DROPPED",
					riskLevel: "HIGH",
					category: "AST_TEST_CHEAT_DETECTED",
					reason: cheat.reason || "AST Anti-Cheat violation: Fake test mock or bypass detected.",
					ruleViolations: ["AST_ANTI_CHEAT_POLICY"],
					remediation: "Implement genuine algorithmic logic. Do not mock return values or skip assertions.",
					latencyMs: performance.now() - startTime,
					cached: false,
				})
			}
		}

		// Approved Local Mutation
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
		return this.recordVerdict(approvedResult)
	}

	/**
	 * Zero-Bypass Process Execution Runner:
	 * Refuses to spawn any child process without a valid, unexpired HMAC signature!
	 */
	public async executeWithFirewall(
		command: string,
		cwd: string = process.cwd(),
	): Promise<{
		exitCode: number | null
		stdout: string
		stderr: string
		inspection: InspectionResult
	}> {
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

		// Nonce Validated: Spawn Process with Streaming
		return new Promise((resolve) => {
			let stdout = ""
			let stderr = ""

			const isWin = process.platform === "win32"
			const shell = isWin ? "cmd.exe" : process.env.SHELL || "/bin/sh"
			const shellArg = isWin ? "/c" : "-c"

			const child = spawn(shell, [shellArg, command], {
				cwd,
				env: {
					...process.env,
					TITAN_FIREWALL_NONCE: inspection.nonce?.signature,
					TITAN_FIREWALL_ACTION_ID: actionId,
				},
			})

			child.stdout?.on("data", (d) => {
				stdout += d.toString("utf8")
			})
			child.stderr?.on("data", (d) => {
				stderr += d.toString("utf8")
			})

			child.on("close", (exitCode) => {
				resolve({ exitCode, stdout, stderr, inspection })
			})
		})
	}

	private recordVerdict(result: InspectionResult): InspectionResult {
		try {
			fs.appendFileSync(this.auditLogPath, `${JSON.stringify(result)}\n`)
		} catch (_e) {
			// ignore audit write error in read-only runtimes
		}
		return result
	}
}

let defaultFirewallInstance: TitanFirewallHarness | null = null

export function getTitanFirewall(): TitanFirewallHarness {
	if (!defaultFirewallInstance) {
		defaultFirewallInstance = new TitanFirewallHarness()
	}
	return defaultFirewallInstance
}
