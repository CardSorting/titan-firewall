/**
 * Module for managing test mode state across the extension.
 * Headless-safe test mode management.
 */

import * as fs from "fs"
import * as path from "path"
import type { Controller } from "@/core/controller"
import { HostProvider } from "@/hosts/host-provider"
import { Logger } from "@/shared/services/Logger"
import { createTestServer, shutdownTestServer } from "./TestServer"

// State variable
let isTestMode = false

/**
 * Sets the test mode state
 * @param value Whether test mode is enabled
 */
export function setTestMode(value: boolean): void {
	isTestMode = value
}

/**
 * Checks if the extension is running in test mode
 * @returns True if in test mode, false otherwise
 */
export function isInTestMode(): boolean {
	return isTestMode
}

/**
 * Check if we're in test mode by looking for evals.env file in workspace folders
 */
async function checkForTestMode(): Promise<boolean> {
	if (!HostProvider.isInitialized()) {
		return false
	}
	try {
		const workspaceFolders = await HostProvider.workspace.getWorkspacePaths({})
		for (const folder of workspaceFolders.paths) {
			const evalsEnvPath = path.join(folder, "evals.env")
			if (fs.existsSync(evalsEnvPath)) {
				Logger.log(`Found evals.env file at ${evalsEnvPath}, activating test mode`)
				return true
			}
		}
	} catch {
		// ignore
	}

	return false
}

interface UriLike {
	fsPath: string
}

/**
 * Initialize test mode detection and setup file watchers
 * @param webviewProvider The webview provider instance
 */
export async function initializeTestMode(webviewProvider?: Controller): Promise<{ dispose(): void }[]> {
	const disposables: { dispose(): void }[] = []

	// Check if we're in test mode
	const IS_TEST = await checkForTestMode()

	// Set test mode state for other parts of the code
	if (IS_TEST) {
		Logger.log("Test mode detected: Setting test mode state to true")
		setTestMode(true)

		try {
			// eslint-disable-next-line @typescript-eslint/no-require-imports
			const vscode = require("vscode")
			vscode?.commands?.executeCommand?.("setContext", "dietcode.isTestMode", true)
		} catch {
			// headless
		}

		// Set up test server if in test mode
		if (webviewProvider) {
			createTestServer(webviewProvider)
		}
	}

	try {
		// eslint-disable-next-line @typescript-eslint/no-require-imports
		const vscode = require("vscode")
		if (vscode?.workspace?.createFileSystemWatcher) {
			const evalsEnvWatcher = vscode.workspace.createFileSystemWatcher("**/evals.env")

			evalsEnvWatcher.onDidCreate(async (uri: UriLike) => {
				Logger.log(`evals.env file created at ${uri.fsPath}`)
				if (!isInTestMode()) {
					setTestMode(true)
					vscode?.commands?.executeCommand?.("setContext", "dietcode.isTestMode", true)
					if (webviewProvider) {
						createTestServer(webviewProvider)
					}
				}
			})

			evalsEnvWatcher.onDidDelete(async (uri: UriLike) => {
				Logger.log(`evals.env file deleted at ${uri.fsPath}`)
				if (!(await checkForTestMode())) {
					setTestMode(false)
					vscode?.commands?.executeCommand?.("setContext", "dietcode.isTestMode", false)
					shutdownTestServer()
				}
			})

			disposables.push(evalsEnvWatcher)
		}
	} catch {
		// headless
	}

	return disposables
}

/**
 * Clean up test mode resources
 */
export function cleanupTestMode(): void {
	shutdownTestServer()
}
