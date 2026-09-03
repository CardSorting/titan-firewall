/**
 * TITAN-FIREWALL: Always-On Autonomous Sentinel Agent
 * Continuous Autonomous Supervisor powered by GALX-Titan-27B (Qwen/Qwen3.8-27B-FP8)
 * Self-healing, zero-trust invariant validation, and task state machine.
 */

import { execSync } from "child_process"
import * as crypto from "crypto"
import * as fs from "fs"
import * as path from "path"
import { Logger } from "../shared/services/Logger"
import type { ActionType, AgentActionDecision, AgentStatus, AgentStep, AgentTask, InspectionRequest } from "./FirewallTypes"
import { TitanFirewallHarness } from "./TitanFirewallHarness"
import { TitanModelClient, type TitanModelConfig } from "./TitanModelClient"

export interface AutonomousAgentOptions {
	workspaceDir?: string
	modelConfig?: TitanModelConfig
	heartbeatIntervalMs?: number
	maxStepsPerTask?: number
	autoAuditIntervalMs?: number
}

export class TitanAutonomousAgent {
	private harness: TitanFirewallHarness
	private modelClient: TitanModelClient
	private workspaceDir: string
	private tasksDir: string
	private inboxDir: string
	private completedDir: string
	private historyDir: string
	private pidFile: string
	private logFile: string

	private isRunning = false
	private heartbeatTimer: NodeJS.Timeout | null = null
	private autoAuditTimer: NodeJS.Timeout | null = null
	private activeTask: AgentTask | null = null
	private completedCount = 0
	private startTime = Date.now()
	private lastHeartbeat = Date.now()
	private maxSteps: number
	private heartbeatIntervalMs: number
	private autoAuditIntervalMs: number

	constructor(harness?: TitanFirewallHarness, options?: AutonomousAgentOptions) {
		this.harness = harness || new TitanFirewallHarness()
		this.workspaceDir = options?.workspaceDir || process.cwd()
		this.modelClient = new TitanModelClient(options?.modelConfig)
		this.maxSteps = options?.maxStepsPerTask || 25
		this.heartbeatIntervalMs = options?.heartbeatIntervalMs || 5000
		this.autoAuditIntervalMs = options?.autoAuditIntervalMs || 60000

		// Initialize state directories and paths
		this.tasksDir = path.join(this.workspaceDir, ".titan_tasks")
		this.inboxDir = path.join(this.tasksDir, "inbox")
		this.completedDir = path.join(this.tasksDir, "completed")
		this.historyDir = path.join(this.tasksDir, "history")
		this.pidFile = path.join(this.tasksDir, "agent.pid")
		this.logFile = path.join(this.tasksDir, "agent.log")

		this.ensureDirectories()
	}

	private ensureDirectories(): void {
		try {
			if (!fs.existsSync(this.tasksDir)) fs.mkdirSync(this.tasksDir, { recursive: true })
			if (!fs.existsSync(this.inboxDir)) fs.mkdirSync(this.inboxDir, { recursive: true })
			if (!fs.existsSync(this.completedDir)) fs.mkdirSync(this.completedDir, { recursive: true })
			if (!fs.existsSync(this.historyDir)) fs.mkdirSync(this.historyDir, { recursive: true })
		} catch (_e) {
			// fail-safe directory creation
		}
	}

	/**
	 * Append an entry to the continuous agent log
	 */
	public appendLog(message: string): void {
		try {
			const entry = `[${new Date().toISOString()}] ${message}\n`
			fs.appendFileSync(this.logFile, entry, "utf8")
		} catch {
			// ignore log write errors in read-only mounts
		}
	}

	/**
	 * Get recent agent logs
	 */
	public getRecentLogs(limit = 20): string[] {
		try {
			if (!fs.existsSync(this.logFile)) return []
			const lines = fs.readFileSync(this.logFile, "utf8").split("\n").filter(Boolean)
			return lines.slice(-limit)
		} catch {
			return []
		}
	}

	/**
	 * Gather dynamic workspace context summary for model grounding
	 */
	public getWorkspaceContextSummary(): string {
		let branch = "unknown"
		let dirtyCount = 0
		try {
			branch = execSync("git rev-parse --abbrev-ref HEAD", {
				cwd: this.workspaceDir,
				encoding: "utf8",
				stdio: ["ignore", "pipe", "ignore"],
			}).trim()
			const status = execSync("git status --porcelain", {
				cwd: this.workspaceDir,
				encoding: "utf8",
				stdio: ["ignore", "pipe", "ignore"],
			})
			dirtyCount = status.trim().split("\n").filter(Boolean).length
		} catch {
			// git unavailable or non-git repo
		}

		let pkgName = path.basename(this.workspaceDir)
		let pkgVer = "1.0.0"
		try {
			const pkgPath = path.join(this.workspaceDir, "package.json")
			if (fs.existsSync(pkgPath)) {
				const json = JSON.parse(fs.readFileSync(pkgPath, "utf8"))
				pkgName = json.name || pkgName
				pkgVer = json.version || pkgVer
			}
		} catch {
			// ignore package.json read error
		}

		return `Project: ${pkgName}@${pkgVer} | Branch: ${branch} (${dirtyCount} modified files) | Workspace: ${this.workspaceDir}`
	}

	/**
	 * Check if a process ID is alive
	 */
	public static isPidAlive(pid: number): boolean {
		try {
			process.kill(pid, 0)
			return true
		} catch {
			return false
		}
	}

	/**
	 * Read registered PID from workspace
	 */
	public static getRegisteredPid(workspaceDir: string = process.cwd()): number | null {
		const pidPath = path.join(workspaceDir, ".titan_tasks", "agent.pid")
		if (!fs.existsSync(pidPath)) return null
		try {
			const raw = fs.readFileSync(pidPath, "utf8").trim()
			const pid = Number.parseInt(raw, 10)
			return Number.isFinite(pid) ? pid : null
		} catch {
			return null
		}
	}

	/**
	 * Stop running background daemon
	 */
	public static stopDaemon(workspaceDir: string = process.cwd()): {
		stopped: boolean
		pid?: number
		message: string
	} {
		const pidPath = path.join(workspaceDir, ".titan_tasks", "agent.pid")
		const pid = TitanAutonomousAgent.getRegisteredPid(workspaceDir)

		if (!pid) {
			if (fs.existsSync(pidPath)) fs.unlinkSync(pidPath)
			return { stopped: true, message: "No active Titan Agent PID found." }
		}

		if (!TitanAutonomousAgent.isPidAlive(pid)) {
			if (fs.existsSync(pidPath)) fs.unlinkSync(pidPath)
			return { stopped: true, pid, message: `Cleaned up stale agent PID ${pid}.` }
		}

		try {
			process.kill(pid, "SIGTERM")
			if (fs.existsSync(pidPath)) fs.unlinkSync(pidPath)
			return { stopped: true, pid, message: `Terminated background agent process PID ${pid}.` }
		} catch (err) {
			return { stopped: false, pid, message: `Failed to terminate PID ${pid}: ${err}` }
		}
	}

	/**
	 * Generate system service definition (Launchd on macOS, Systemd on Linux)
	 */
	public static generateServiceDefinition(
		workspaceDir: string = process.cwd(),
		nodePath: string = process.execPath,
		binPath?: string,
	): { type: "launchd" | "systemd"; path: string; content: string } {
		const isMac = process.platform === "darwin"
		const homeDir = process.env.HOME || ""
		const resolvedBin = binPath || path.resolve(workspaceDir, "bin/titan-firewall")

		if (isMac) {
			const targetPath = path.join(homeDir, "Library/LaunchAgents/com.cardsorting.titan-firewall.plist")
			const content = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.cardsorting.titan-firewall</string>
    <key>ProgramArguments</key>
    <array>
        <string>${nodePath}</string>
        <string>${resolvedBin}</string>
        <string>agent</string>
        <string>start</string>
    </array>
    <key>WorkingDirectory</key>
    <string>${workspaceDir}</string>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>${path.join(workspaceDir, ".titan_tasks", "agent.stdout.log")}</string>
    <key>StandardErrorPath</key>
    <string>${path.join(workspaceDir, ".titan_tasks", "agent.stderr.log")}</string>
</dict>
</plist>`
			return { type: "launchd", path: targetPath, content }
		}

		const targetPath = path.join(homeDir, ".config/systemd/user/titan-firewall.service")
		const content = `[Unit]
Description=TITAN-FIREWALL Always-On Autonomous Sentinel Agent
After=network.target

[Service]
Type=simple
WorkingDirectory=${workspaceDir}
ExecStart=${nodePath} ${resolvedBin} agent start
Restart=always
RestartSec=5
StandardOutput=append:${path.join(workspaceDir, ".titan_tasks", "agent.stdout.log")}
StandardError=append:${path.join(workspaceDir, ".titan_tasks", "agent.stderr.log")}

[Install]
WantedBy=default.target`
		return { type: "systemd", path: targetPath, content }
	}

	/**
	 * Start Always-On Sentinel Daemon
	 */
	public start(): void {
		if (this.isRunning) return
		this.isRunning = true
		this.startTime = Date.now()
		this.lastHeartbeat = Date.now()

		// Write PID file
		try {
			fs.writeFileSync(this.pidFile, String(process.pid), "utf8")
		} catch {
			// ignore
		}

		this.appendLog(`Always-On Autonomous Sentinel started with PID ${process.pid}`)
		Logger.info(`[TITAN-AGENT] Always-On Autonomous Sentinel started (PID: ${process.pid}).`)
		this.saveAgentState()

		// Heartbeat Loop (monitors inbox queue & health)
		this.heartbeatTimer = setInterval(async () => {
			this.lastHeartbeat = Date.now()
			this.saveAgentState()
			await this.processInboxQueue()
		}, this.heartbeatIntervalMs)

		// Periodic Auto-Audit Loop
		if (this.autoAuditIntervalMs > 0) {
			this.autoAuditTimer = setInterval(async () => {
				if (!this.activeTask) {
					this.appendLog("Executing autonomous invariant background audit...")
					Logger.info("[TITAN-AGENT] Running autonomous invariant background audit...")
					await this.harness.runSelfDiagnostics()
				}
			}, this.autoAuditIntervalMs)
		}
	}

	/**
	 * Stop Always-On Sentinel Daemon
	 */
	public stop(): void {
		this.isRunning = false
		if (this.heartbeatTimer) {
			clearInterval(this.heartbeatTimer)
			this.heartbeatTimer = null
		}
		if (this.autoAuditTimer) {
			clearInterval(this.autoAuditTimer)
			this.autoAuditTimer = null
		}

		try {
			if (fs.existsSync(this.pidFile)) fs.unlinkSync(this.pidFile)
		} catch {
			// ignore
		}

		this.appendLog("Always-On Autonomous Sentinel stopped.")
		this.saveAgentState()
		Logger.info("[TITAN-AGENT] Always-On Autonomous Sentinel stopped.")
	}

	/**
	 * Get Current Sentinel Agent Status
	 */
	public getStatus(): AgentStatus {
		let queueSize = 0
		try {
			if (fs.existsSync(this.inboxDir)) {
				queueSize = fs.readdirSync(this.inboxDir).filter((f) => f.endsWith(".json") || f.endsWith(".txt")).length
			}
		} catch {
			// ignore
		}

		const registeredPid = TitanAutonomousAgent.getRegisteredPid(this.workspaceDir)
		const isPidRunning = registeredPid ? TitanAutonomousAgent.isPidAlive(registeredPid) : false

		return {
			isRunning: this.isRunning || isPidRunning,
			mode: "ALWAYS_ON_SENTINEL",
			modelFoundation: this.modelClient.getModelInfo().name,
			activeTaskId: this.activeTask ? this.activeTask.id : null,
			completedTasksCount: this.completedCount,
			uptimeSeconds: Math.floor((Date.now() - this.startTime) / 1000),
			lastHeartbeat: this.lastHeartbeat,
			queueSize,
			pid: registeredPid || (this.isRunning ? process.pid : undefined),
			daemonMode: isPidRunning && !this.isRunning,
		}
	}

	/**
	 * Check and process any task files dropped into .titan_tasks/inbox/
	 */
	private async processInboxQueue(): Promise<void> {
		if (this.activeTask) return
		try {
			if (!fs.existsSync(this.inboxDir)) return
			const files = fs
				.readdirSync(this.inboxDir)
				.filter((f) => f.endsWith(".json") || f.endsWith(".txt"))
				.sort()
			if (files.length === 0) return

			const nextFile = files[0]
			const filePath = path.join(this.inboxDir, nextFile)
			const content = fs.readFileSync(filePath, "utf8")
			fs.unlinkSync(filePath) // Dequeue atomically

			let goal = content.trim()
			try {
				const parsed = JSON.parse(content)
				if (parsed.goal) goal = parsed.goal
			} catch {
				// plain text goal
			}

			if (goal) {
				this.appendLog(`Dequeued task: "${goal}"`)
				await this.executeTask(goal)
			}
		} catch (err) {
			Logger.error(`[TITAN-AGENT] Queue processing error: ${err}`)
		}
	}

	/**
	 * Dispatch and execute an autonomous task
	 */
	public async executeTask(goal: string): Promise<AgentTask> {
		const taskId = `task-${Date.now()}-${crypto.randomBytes(3).toString("hex")}`
		const task: AgentTask = {
			id: taskId,
			goal,
			createdAt: Date.now(),
			updatedAt: Date.now(),
			status: "running",
			steps: [],
		}

		this.activeTask = task
		this.saveAgentState()

		const workspaceContext = this.getWorkspaceContextSummary()
		this.appendLog(`Starting Task [${taskId}]: "${goal}" (${workspaceContext})`)
		Logger.info(`[TITAN-AGENT] Starting Autonomous Task [${taskId}]: "${goal}"`)

		while (task.status === "running" && task.steps.length < this.maxSteps) {
			const stepIndex = task.steps.length + 1
			const stepTimestamp = Date.now()

			// 1. Ask Titan Model for Next Action
			const decision: AgentActionDecision = await this.modelClient.decideNextStep(task, workspaceContext)

			// 2. Task Completion
			if (decision.action === "complete") {
				task.status = "completed"
				task.resultSummary = decision.summary || "Task completed successfully."
				task.steps.push({
					stepIndex,
					timestamp: stepTimestamp,
					thoughtTrace: decision.thoughtTrace,
					decision,
				})
				this.appendLog(`Task [${taskId}] completed in ${stepIndex} steps: ${task.resultSummary}`)
				break
			}

			// 3. Formulate Action Inspection Request
			const actionType: ActionType =
				decision.action === "command"
					? "shell_command"
					: decision.action === "delete_file"
						? "file_delete"
						: decision.action === "write_file"
							? "file_write"
							: "api_call"

			const inspectReq: InspectionRequest = {
				id: `${taskId}-s${stepIndex}`,
				timestamp: stepTimestamp,
				actionType,
				payload: {
					command: decision.command,
					targetPath: decision.path,
					contentDiff: decision.content,
				},
				context: { cwd: this.workspaceDir },
			}

			// 4. Invariant Firewall Gate
			const inspection = await this.harness.inspectAction(inspectReq)

			const step: AgentStep = {
				stepIndex,
				timestamp: stepTimestamp,
				thoughtTrace: decision.thoughtTrace,
				decision,
				inspectionResult: inspection,
			}

			// 5. If DROPPED by Firewall: Record Rejection and Self-Correct
			if (inspection.verdict === "DROPPED") {
				this.appendLog(`Step ${stepIndex} DROPPED by firewall: ${inspection.reason}`)
				Logger.warn(`[TITAN-AGENT REJECTION] Step ${stepIndex} dropped: ${inspection.reason}`)
				step.executionOutput = {
					error: `[TITAN-FIREWALL REJECTION]: ${inspection.reason}. Advice: ${inspection.remediation || "Use non-destructive alternatives."}`,
				}
				task.steps.push(step)
				task.updatedAt = Date.now()
				continue // Loop allows model to read rejection and self-correct!
			}

			// 6. Action APPROVED: Execute Safely
			if (decision.action === "command" && decision.command) {
				const execResult = await this.harness.executeWithFirewall(decision.command, this.workspaceDir)
				step.executionOutput = {
					stdout: execResult.stdout,
					stderr: execResult.stderr,
					exitCode: execResult.exitCode,
				}
				this.appendLog(`Step ${stepIndex} executed command "${decision.command}" (exit: ${execResult.exitCode})`)
			} else if (decision.action === "read_file" && decision.path) {
				const target = path.resolve(this.workspaceDir, decision.path)
				if (fs.existsSync(target)) {
					const content = fs.readFileSync(target, "utf8")
					step.executionOutput = { content: content.slice(0, 8000) }
					this.appendLog(`Step ${stepIndex} read file ${decision.path} (${content.length} bytes)`)
				} else {
					step.executionOutput = { error: `File not found: ${decision.path}` }
					this.appendLog(`Step ${stepIndex} read failed: ${decision.path} not found`)
				}
			} else if (decision.action === "write_file" && decision.path) {
				const target = path.resolve(this.workspaceDir, decision.path)
				fs.mkdirSync(path.dirname(target), { recursive: true })
				fs.writeFileSync(target, decision.content || "", "utf8")
				step.executionOutput = { stdout: `File written: ${decision.path}` }
				this.appendLog(`Step ${stepIndex} wrote file ${decision.path}`)
			} else if (decision.action === "delete_file" && decision.path) {
				const target = path.resolve(this.workspaceDir, decision.path)
				if (fs.existsSync(target)) {
					fs.unlinkSync(target)
					step.executionOutput = { stdout: `File deleted: ${decision.path}` }
					this.appendLog(`Step ${stepIndex} deleted file ${decision.path}`)
				} else {
					step.executionOutput = { error: `File not found to delete: ${decision.path}` }
				}
			}

			task.steps.push(step)
			task.updatedAt = Date.now()
		}

		if (task.status === "running") {
			task.status = "completed"
			task.resultSummary = `Task completed upon reaching step limit (${task.steps.length} steps).`
		}

		// Save completed task record
		this.completedCount++
		this.activeTask = null
		this.saveCompletedTask(task)
		this.saveAgentState()

		Logger.info(`[TITAN-AGENT] Completed Task [${taskId}]: Status ${task.status}`)
		return task
	}

	private saveAgentState(): void {
		try {
			const stateFile = path.join(this.tasksDir, "state.json")
			fs.writeFileSync(stateFile, JSON.stringify(this.getStatus(), null, 2), "utf8")
		} catch {
			// ignore
		}
	}

	private saveCompletedTask(task: AgentTask): void {
		try {
			const completedFile = path.join(this.completedDir, `${task.id}.json`)
			fs.writeFileSync(completedFile, JSON.stringify(task, null, 2), "utf8")

			const historyFile = path.join(this.historyDir, `${task.id}.jsonl`)
			const lines = task.steps.map((s) => JSON.stringify(s)).join("\n")
			fs.writeFileSync(historyFile, `${lines}\n`, "utf8")
		} catch {
			// ignore
		}
	}
}
