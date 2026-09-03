import type { IController as Controller } from "@core/controller/types"
import type { EmptyRequest } from "@shared/proto/dietcode/common"
import { VsCodeLmModelsArray } from "@shared/proto/dietcode/models"
import { convertVsCodeNativeModelsToProtoModels } from "../../../shared/proto-conversions/models/vscode-lm-models-conversion"

/**
 * Fetches available models from VS Code LM API if running within host, otherwise returns empty in headless harness.
 */
export async function getVsCodeLmModels(_controller: Controller, _request: EmptyRequest): Promise<VsCodeLmModelsArray> {
	try {
		// eslint-disable-next-line @typescript-eslint/no-require-imports
		const vscode = require("vscode")
		const lm = vscode?.lm
		const models = lm ? await lm.selectChatModels({}) : []
		const protoModels = convertVsCodeNativeModelsToProtoModels(models || [])
		return VsCodeLmModelsArray.create({ models: protoModels })
	} catch {
		return VsCodeLmModelsArray.create({ models: [] })
	}
}
