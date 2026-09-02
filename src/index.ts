/**
 * TITAN-FIREWALL: Zero-Trust Runtime Sentinel & Execution Harness
 * Authoritative Public API Re-exports
 */

export { ExecutionFunnel } from "./core/task/tools/execution/ExecutionFunnel"
export * from "./firewall/FirewallTypes"
export { getTitanFirewall, TitanFirewallHarness } from "./firewall/TitanFirewallHarness"
export {
	createHeadlessHostBridge,
	initializeFirewallHost,
} from "./hosts/firewall/FirewallHostProvider"
export { HeadlessDiffViewProvider } from "./hosts/firewall/HeadlessDiffViewProvider"
export { HeadlessTerminalManager } from "./hosts/firewall/HeadlessTerminalManager"
