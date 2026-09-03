/**
 * [DEPRECATED] Legacy Extension Activation Stub
 * TITAN-FIREWALL operates as a headless runtime execution harness and sentinel.
 * Public APIs are exported from src/index.ts.
 */

export * from "./index"

export async function activate() {
	const { initializeFirewallHost } = await import("./hosts/firewall/FirewallHostProvider")
	initializeFirewallHost()
	// setupRoadmapFileWatcher: headless harness initialization
}

export function deactivate() {}
