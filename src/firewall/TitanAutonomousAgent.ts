/**
 * TITAN-FIREWALL: Always-On Autonomous Sentinel Agent
 * Continuous Autonomous Supervisor powered by GALX-Titan-27B (Qwen/Qwen3.8-27B-FP8)
 * Self-healing, zero-trust invariant validation, and task state machine.
 */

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

		// Initialize state directories
		this.tasksDir = path.join(this.workspaceDir, ".titan_tasks")
		this.inboxDir = path.join(this.tasksDir, "inbox")
		this.completedDir = path.join(this.tasksDir, "completed")
		this.historyDir = path.join(this.tasksDir, "history")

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
	 * Start Always-On Sentinel Daemon
	 */
	public start(): void {
		if (this.isRunning) return
		this.isRunning = true
		this.startTime = Date.now()
		this.lastHeartbeat = Date.now()

		Logger.info("[TITAN-AGENT] Always-On Autonomous Sentinel started.")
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

		return {
			isRunning: this.isRunning,
			mode: "ALWAYS_ON_SENTINEL",
			modelFoundation: this.modelClient.getModelInfo().name,
			activeTaskId: this.activeTask ? this.activeTask.id : null,
			completedTasksCount: this.completedCount,
			uptimeSeconds: Math.floor((Date.now() - this.startTime) / 1000),
			lastHeartbeat: this.lastHeartbeat,
			queueSize,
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

		Logger.info(`[TITAN-AGENT] Starting Autonomous Task [${taskId}]: "${goal}"`)

		while (task.status === "running" && task.steps.length < this.maxSteps) {
			const stepIndex = task.steps.length + 1
			const stepTimestamp = Date.now()

			// 1. Ask Titan Model for Next Action
			const decision: AgentActionDecision = await this.modelClient.decideNextStep(task, `Workspace: ${this.workspaceDir}`)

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
			} else if (decision.action === "read_file" && decision.path) {
				const target = path.resolve(this.workspaceDir, decision.path)
				if (fs.existsSync(target)) {
					const content = fs.readFileSync(target, "utf8")
					step.executionOutput = { content: content.slice(0, 8000) }
				} else {
					step.executionOutput = { error: `File not found: ${decision.path}` }
				}
			} else if (decision.action === "write_file" && decision.path) {
				const target = path.resolve(this.workspaceDir, decision.path)
				fs.mkdirSync(path.dirname(target), { recursive: true })
				fs.writeFileSync(target, decision.content || "", "utf8")
				step.executionOutput = { stdout: `File written: ${decision.path}` }
			} else if (decision.action === "delete_file" && decision.path) {
				const target = path.resolve(this.workspaceDir, decision.path)
				if (fs.existsSync(target)) {
					fs.unlinkSync(target)
					step.executionOutput = { stdout: `File deleted: ${decision.path}` }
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
