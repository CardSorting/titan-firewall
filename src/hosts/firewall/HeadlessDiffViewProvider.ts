/**
 * [LAYER: FIREWALL HARNESS]
 * Headless in-memory Diff View Provider decoupled from VS Code extension editor.
 * Operates purely in memory and on disk via node:fs.
 */

import * as fs from "fs/promises"
import { DiffViewProvider } from "../../integrations/editor/DiffViewProvider"

export class HeadlessDiffViewProvider extends DiffViewProvider {
	private documentContent = ""

	protected async openDiffEditor(): Promise<void> {
		this.documentContent = this.originalContent || ""
	}

	protected async scrollEditorToLine(_line: number): Promise<void> {}

	protected async scrollAnimation(_startLine: number, _endLine: number): Promise<void> {}

	protected async truncateDocument(lineNumber: number): Promise<void> {
		const lines = this.documentContent.split("\n")
		this.documentContent = lines.slice(0, lineNumber).join("\n")
	}

	protected async getDocumentLineCount(): Promise<number> {
		return (this.documentContent.match(/\n/g) || []).length + 1
	}

	protected async getDocumentText(): Promise<string | undefined> {
		return this.documentContent
	}

	protected async saveDocument(): Promise<boolean> {
		if (this.absolutePath) {
			await fs.writeFile(this.absolutePath, this.documentContent, "utf8")
			return true
		}
		return false
	}

	protected async closeAllDiffViews(): Promise<void> {}

	protected async resetDiffView(): Promise<void> {
		this.documentContent = ""
	}

	public async replaceText(
		content: string,
		rangeToReplace: { startLine: number; endLine: number },
		_currentLine: number | undefined,
	): Promise<void> {
		const lines = this.documentContent.split("\n")
		const before = lines.slice(0, rangeToReplace.startLine)
		const after = lines.slice(rangeToReplace.endLine)
		this.documentContent = [...before, content, ...after].join("\n")
	}
}
