/**
 * [LAYER: FIREWALL HARNESS]
 * FirewallHostProvider: Decouples HostProvider from VS Code.
 * Allows TITAN-FIREWALL to run as a headless runtime verification sentinel.
 */

import * as fs from "fs"
import * as os from "os"
import * as path from "path"
import { Logger } from "../../shared/services/Logger"
import { type CommentReviewControllerCreator, HostProvider, type WebviewProviderCreator } from "../host-provider"
import type { HostBridgeClientProvider } from "../host-provider-types"
import { HeadlessDiffViewProvider } from "./HeadlessDiffViewProvider"
import { HeadlessTerminalManager } from "./HeadlessTerminalManager"

const noopAsync = async () => ({}) as Record<string, never>

export function createHeadlessHostBridge(workspaceRoot: string): HostBridgeClientProvider {
	return {
		workspaceClient: {
			getWorkspacePaths: async () => ({ paths: [workspaceRoot] }),
			getDiagnostics: async () => ({ fileDiagnostics: [] }),
			saveOpenDocumentIfDirty: noopAsync,
			openProblemsPanel: noopAsync,
			openInFileExplorerPanel: noopAsync,
			openTerminalPanel: noopAsync,
			openDietCodeSidebarPanel: noopAsync,
			openFolder: noopAsync,
		},
		envClient: {
			getHostVersion: async () => ({ platform: "titan-firewall-headless" }),
			getTelemetrySettings: async () => ({}),
			getIdeRedirectUri: async () => ({ value: "http://localhost:8080/auth" }),
			clipboardWriteText: noopAsync,
			clipboardReadText: async () => ({ value: "" }),
			openExternal: noopAsync,
			debugLog: async (params: { message: string }) => {
				Logger.debug(`[TITAN-DEBUG] ${params.message}`)
			},
			subscribeToTelemetrySettings: () => () => {},
		},
		windowClient: {
			showMessage: async (params: { message: string; type?: string }) => {
				Logger.log(`[TITAN-${params.type?.toUpperCase() || "INFO"}] ${params.message}`)
			},
			getOpenTabs: async () => ({ paths: [] as string[] }),
			getVisibleTabs: async () => ({ paths: [] as string[] }),
			getActiveEditor: async () => ({ filePath: "" }),
			showOpenDialogue: noopAsync,
			openFile: noopAsync,
			showTextDocument: noopAsync,
			openSettings: noopAsync,
			showInputBox: async () => ({ value: "" }),
		},
		diffClient: {
			openMultiFileDiff: noopAsync,
		},
	} as unknown as HostBridgeClientProvider
}

export function initializeFirewallHost(workspaceRoot: string = process.cwd()): HostProvider {
	if (HostProvider.isInitialized()) {
		HostProvider.reset()
	}

	const storageDir = path.join(os.homedir(), ".titan-firewall", "storage")
	fs.mkdirSync(storageDir, { recursive: true })

	const terminalManager = new HeadlessTerminalManager()
	const noopWebviewCreator: WebviewProviderCreator = () => ({}) as ReturnType<WebviewProviderCreator>
	const noopCommentCreator: CommentReviewControllerCreator = () => ({}) as ReturnType<CommentReviewControllerCreator>

	return HostProvider.initialize(
		noopWebviewCreator,
		() => new HeadlessDiffViewProvider(),
		noopCommentCreator,
		() => terminalManager,
		createHeadlessHostBridge(workspaceRoot),
		(msg: string) => Logger.log(`[TITAN-LOG] ${msg}`),
		async (p: string) => `http://localhost:8080${p}`,
		async (bin: string) => bin,
		workspaceRoot,
		storageDir,
	)
}
