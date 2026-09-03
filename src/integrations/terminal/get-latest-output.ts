import { readTextFromClipboard, writeTextToClipboard } from "@utils/env"
import { HostProvider } from "@/hosts/host-provider"

/**
 * Gets the contents of the active terminal
 * @returns The terminal contents as a string
 */
export async function getLatestTerminalOutput(): Promise<string> {
	if (HostProvider.isInitialized()) {
		try {
			const tm = HostProvider.get().createTerminalManager()
			if (tm) {
				const busyTerms = tm.getTerminals(true)
				const idleTerms = tm.getTerminals(false)
				const target = busyTerms[0] || idleTerms[0]
				if (target) {
					return tm.getUnretrievedOutput(target.id)
				}
			}
		} catch {
			// fallback
		}
	}

	try {
		// eslint-disable-next-line @typescript-eslint/no-require-imports
		const vscode = require("vscode")
		if (!vscode?.commands?.executeCommand) {
			return ""
		}

		// Store original clipboard content to restore later
		const originalClipboard = await readTextFromClipboard()

		try {
			// Select terminal content
			await vscode.commands.executeCommand("workbench.action.terminal.selectAll")

			// Copy selection to clipboard
			await vscode.commands.executeCommand("workbench.action.terminal.copySelection")

			// Clear the selection
			await vscode.commands.executeCommand("workbench.action.terminal.clearSelection")

			// Get terminal contents from clipboard
			let terminalContents = (await readTextFromClipboard()).trim()

			// Check if there's actually a terminal open
			if (terminalContents === originalClipboard) {
				return ""
			}

			// Clean up command separation
			const lines = terminalContents.split("\n")
			const lastLine = lines.pop()?.trim()
			if (lastLine) {
				let i = lines.length - 1
				while (i >= 0 && !lines[i].trim().startsWith(lastLine)) {
					i--
				}
				terminalContents = lines.slice(Math.max(i, 0)).join("\n")
			}

			return terminalContents
		} finally {
			// Restore original clipboard content
			await writeTextToClipboard(originalClipboard)
		}
	} catch {
		return ""
	}
}
