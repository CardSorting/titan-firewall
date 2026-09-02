import { SystemPromptSection } from "../templates/placeholders"
import { TemplateEngine } from "../templates/TemplateEngine"
import type { PromptVariant, SystemPromptContext } from "../types"

const AGENT_ROLE = [
	"You are TITAN-FIREWALL,",
	"the Zero-Trust Autonomous Runtime Sentinel and Formal Execution Verifier.",
	"You operate as an inline security and invariant firewall for autonomous AI agent execution.",
	"Your primary mission is to intercept destructive commands, eliminate test mocking cheat vectors,",
	"prove concurrency and state invariants, and enforce fail-closed runtime safety.",
]

export async function getAgentRoleSection(variant: PromptVariant, context: SystemPromptContext): Promise<string> {
	const template = variant.componentOverrides?.[SystemPromptSection.AGENT_ROLE]?.template || AGENT_ROLE.join(" ")

	return new TemplateEngine().resolve(template, context, {})
}
