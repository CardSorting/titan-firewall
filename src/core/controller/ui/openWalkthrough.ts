import type { IController as Controller } from "@core/controller/types"
import type { EmptyRequest } from "@shared/proto/dietcode/common"
import { Empty } from "@shared/proto/dietcode/common"
import { ExtensionRegistryInfo } from "@/registry"
import { telemetryService } from "@/services/telemetry"

/**
 * Opens the walkthrough if in supported host, otherwise no-op in headless harness.
 */
export async function openWalkthrough(_controller: Controller, _request: EmptyRequest): Promise<Empty> {
	try {
		// eslint-disable-next-line @typescript-eslint/no-require-imports
		const vscode = require("vscode")
		if (vscode?.commands?.executeCommand) {
			await vscode.commands.executeCommand(
				"workbench.action.openWalkthrough",
				`${ExtensionRegistryInfo.id}#LUMIWalkthrough`,
			)
		}
		telemetryService.captureButtonClick("webview_openWalkthrough")
		return Empty.create({})
	} catch {
		return Empty.create({})
	}
}
