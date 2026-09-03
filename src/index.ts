/**
 * TITAN-FIREWALL: Zero-Trust Runtime Sentinel & Execution Harness
 * Authoritative Public API Re-exports
 */

export { ExecutionFunnel } from "./core/task/tools/execution/ExecutionFunnel"
export * from "./firewall/FirewallTypes"
export { TitanAutonomousAgent } from "./firewall/TitanAutonomousAgent"
export { getTitanFirewall, TitanFirewallHarness } from "./firewall/TitanFirewallHarness"
export { TitanModelClient } from "./firewall/TitanModelClient"
export {
	createHeadlessHostBridge,
	initializeFirewallHost,
} from "./hosts/firewall/FirewallHostProvider"
export { HeadlessDiffViewProvider } from "./hosts/firewall/HeadlessDiffViewProvider"
export { HeadlessTerminalManager } from "./hosts/firewall/HeadlessTerminalManager"

import type {
	ExecutionOptions,
	ExfiltrationScanResult,
	InspectionRequest,
	InspectionResult,
	SelfDiagnosticReport,
} from "./firewall/FirewallTypes"
import { getTitanFirewall } from "./firewall/TitanFirewallHarness"

/** Top-level SDK helper: Inspect an action before execution */
export async function inspectAction(req: InspectionRequest): Promise<InspectionResult> {
	return getTitanFirewall().inspectAction(req)
}

/** Top-level SDK helper: Zero-Bypass verified command execution */
export async function executeWithFirewall(command: string, cwdOrOptions?: string | ExecutionOptions) {
	return getTitanFirewall().executeWithFirewall(command, cwdOrOptions)
}

/** Top-level SDK helper: Scrub credentials and secrets from text */
export function scrubSensitiveData(text: string): ExfiltrationScanResult {
	return getTitanFirewall().scrubSensitiveData(text)
}

/** Top-level SDK helper: Run full invariant verification suite */
export async function runSelfDiagnostics(): Promise<SelfDiagnosticReport> {
	return getTitanFirewall().runSelfDiagnostics()
}
