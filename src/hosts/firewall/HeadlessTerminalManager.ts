/**
 * [LAYER: FIREWALL HARNESS]
 * Headless Terminal Manager decoupled from VS Code extension host.
 * Uses native Node.js child_process with line streaming and process tracking.
 */

import { ChildProcess, spawn } from "child_process"
import { EventEmitter } from "events"
import type {
	ITerminal,
	ITerminalManager,
	ITerminalProcess,
	TerminalCompletionDetails,
	TerminalInfo,
	TerminalProcessEvents,
	TerminalProcessResultPromise,
} from "../../integrations/terminal/types"

function mergePromise<T extends ITerminalProcess>(proc: T, promise: Promise<void>): TerminalProcessResultPromise {
	const nativePromisePrototype = (async () => {})().constructor.prototype
	const descriptors = ["then", "catch", "finally"].map(
		(property) => [property, Reflect.getOwnPropertyDescriptor(nativePromisePrototype, property)] as const,
	)
	for (const [property, descriptor] of descriptors) {
		if (descriptor) {
			const value = descriptor.value.bind(promise)
			Reflect.defineProperty(proc, property, { ...descriptor, value })
		}
	}
	return proc as unknown as TerminalProcessResultPromise
}

export class HeadlessTerminalProcess extends EventEmitter<TerminalProcessEvents> implements ITerminalProcess {
	public isHot = false
	public waitForShellIntegration = false
	private unretrievedOutput = ""
	private child: ChildProcess | null = null
	private _isCompleted = false

	constructor(
		private command: string,
		private cwd: string,
		private onFinished: (exitCode: number | null) => void,
	) {
		super()
		this.spawnProcess()
	}

	private spawnProcess() {
		this.isHot = true
		const isWin = process.platform === "win32"
		const shell = isWin ? "cmd.exe" : process.env.SHELL || "/bin/sh"
		const shellArg = isWin ? "/c" : "-c"

		this.child = spawn(shell, [shellArg, this.command], {
			cwd: this.cwd,
			env: { ...process.env, FORCE_COLOR: "1" },
			stdio: ["ignore", "pipe", "pipe"],
		})

		const handleData = (data: Buffer) => {
			const text = data.toString("utf8")
			this.unretrievedOutput += text
			const lines = text.split("\n")
			for (const line of lines) {
				if (line.trim().length > 0) {
					this.emit("line", line)
				}
			}
		}

		this.child.stdout?.on("data", handleData)
		this.child.stderr?.on("data", handleData)

		this.child.on("error", (err: Error) => {
			this.isHot = false
			this.emit("error", err)
		})

		this.child.on("close", (exitCode: number | null, signal: NodeJS.Signals | null) => {
			this.isHot = false
			this._isCompleted = true
			const details: TerminalCompletionDetails = { exitCode, signal }
			this.emit("completed", details)
			this.onFinished(exitCode)
		})
	}

	public continue(): void {
		this.emit("continue")
	}

	public getUnretrievedOutput(): string {
		const out = this.unretrievedOutput
		this.unretrievedOutput = ""
		return out
	}

	public kill(): void {
		if (this.child && !this._isCompleted) {
			this.child.kill("SIGTERM")
		}
	}
}

const createDummyTerminal = (name: string, cwd: string): ITerminal => ({
	name,
	processId: Promise.resolve(process.pid),
	shellIntegration: {
		cwd: { fsPath: cwd },
	},
	sendText: () => {},
	show: () => {},
	hide: () => {},
	dispose: () => {},
})

export class HeadlessTerminalManager implements ITerminalManager {
	private nextId = 1
	private terminals = new Map<number, TerminalInfo>()
	private activeProcesses = new Map<number, HeadlessTerminalProcess>()

	async getOrCreateTerminal(cwd: string): Promise<TerminalInfo> {
		for (const info of this.terminals.values()) {
			if (!info.busy) {
				info.busy = true
				info.lastActive = Date.now()
				return info
			}
		}
		const id = this.nextId++
		const info: TerminalInfo = {
			id,
			terminal: createDummyTerminal(`headless-terminal-${id}`, cwd),
			busy: true,
			lastCommand: "",
			lastActive: Date.now(),
		}
		this.terminals.set(id, info)
		return info
	}

	runCommand(terminalInfo: TerminalInfo, command: string): TerminalProcessResultPromise {
		terminalInfo.busy = true
		terminalInfo.lastCommand = command
		terminalInfo.lastActive = Date.now()

		let resolvePromise: () => void

		const promise = new Promise<void>((resolve) => {
			resolvePromise = resolve
		})

		const proc = new HeadlessTerminalProcess(command, process.cwd(), () => {
			terminalInfo.busy = false
			resolvePromise()
		})

		this.activeProcesses.set(terminalInfo.id, proc)

		return mergePromise(proc, promise)
	}

	getTerminals(busy: boolean): { id: number; lastCommand: string }[] {
		const out: { id: number; lastCommand: string }[] = []
		for (const info of this.terminals.values()) {
			if (info.busy === busy) {
				out.push({ id: info.id, lastCommand: info.lastCommand })
			}
		}
		return out
	}

	getUnretrievedOutput(terminalId: number): string {
		const proc = this.activeProcesses.get(terminalId)
		return proc ? proc.getUnretrievedOutput() : ""
	}

	isProcessHot(terminalId: number): boolean {
		const proc = this.activeProcesses.get(terminalId)
		return proc ? proc.isHot : false
	}

	async disposeAll(): Promise<void> {
		for (const proc of this.activeProcesses.values()) {
			proc.kill()
		}
		this.activeProcesses.clear()
		this.terminals.clear()
	}

	setShellIntegrationTimeout(_timeout: number): void {}

	setTerminalReuseEnabled(_enabled: boolean): void {}

	setTerminalOutputLineLimit(_limit: number): void {}

	setDefaultTerminalProfile(_profile: string): void {}

	processOutput(outputLines: string[], _overrideLimit?: number): string {
		return outputLines.join("\n")
	}
}
