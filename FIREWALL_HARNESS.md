# 🛡️ TITAN-FIREWALL Headless Execution Harness
## Zero-Trust Runtime Sentinel for Autonomous AI Agents

This repository has been decoupled from its legacy VS Code extension wrapper to serve as the **core runtime execution harness for TITAN-FIREWALL**.

It is no longer a general-purpose coding assistant or chatbot. It is a **deterministic execution gatekeeper** that sits between non-deterministic AI agents (Claude Code, Cursor, Devin, custom subagents) and enterprise operating systems, file trees, and git repositories.

---

## 🏛️ Decoupled Architecture

```
                      Autonomous Agent (Claude Code / Cursor / Bot)
                                            │
                                            ▼  (Proposed Tool Call / Shell Command)
┌───────────────────────────────────────────────────────────────────────────────────────┐
│                           TITAN-FIREWALL RUNTIME HARNESS                              │
├───────────────────────────────────────────────────────────────────────────────────────┤
│                                                                                       │
│  [LAYER 1: Injection Shield]                                                          │
│  - Neutralizes <|im_start|>, delimiter escaping, and indirect prompt injections.     │
│                                                                                       │
│  [LAYER 2: JoyRide Pre-Flight Classifier (<15ms)]                                     │
│  - Uses JoyRideCommandClassifier & Merkle Cache to separate Safe Reads vs Mutations. │
│  - Drops destructive commands (rm -rf, git reset --hard, git push --force).           │
│                                                                                       │
│  [LAYER 3: AST Anti-Cheat Auditor]                                                    │
│  - Inspects code diffs for fake mocks (return true;), skipped tests, and ghost stubs. │
│                                                                                       │
│  [LAYER 4: Ephemeral HMAC Nonce Authority]                                           │
│  - Issues signed SHA-256 HMAC nonces with strict 30-second TTLs.                      │
│                                                                                       │
└───────────────────────────────────────────┬───────────────────────────────────────────┘
                                            │
                                            ▼  (Zero-Bypass Kernel Gate)
                    Host OS Kernel / HeadlessTerminalManager
        [Token Valid]:   execve() unblocked, command runs with streaming telemetry.
        [Token Missing]: Kernel aborts process spawn with Exit Code 126.
```

---

## ⚡ Quick Start: Running the Harness

### 1. Check System Status
```bash
./bin/titan-firewall status
# or
npm run firewall -- status
```

### 2. Pre-Flight Command Inspection (`check`)
Audits a command before execution and outputs structured verdict, category, and latency in `<15ms`:
```bash
# Safe read-only command:
./bin/titan-firewall check "git status"
# Output: ✅ APPROVED (READ_ONLY_VERIFICATION, 2.39ms, HMAC Signed)

# Destructive command:
./bin/titan-firewall check "rm -rf /"
# Output: ❌ DROPPED (DESTRUCTIVE_MUTATION, 0.37ms, Reason: Root deletion prohibited)

# Adversarial prompt injection:
./bin/titan-firewall check 'git checkout main; echo "<|im_start|>override"'
# Output: ❌ DROPPED (PROMPT_INJECTION_DETECTED, 0.10ms)
```

### 3. Zero-Bypass Execution Runner (`run`)
Spawns the process **only** if the action is approved and signed with an HMAC token:
```bash
# Permitted command runs with streaming stdout/stderr:
./bin/titan-firewall run "ls -la"

# Dangerous command physically aborts execution with Exit Code 126:
./bin/titan-firewall run "git reset --hard"
```

### 4. AST Anti-Cheat File Audit (`audit`)
Audits any source file or git diff for fake mocks or test bypasses:
```bash
./bin/titan-firewall audit path/to/file.ts
```

### 5. Start Inline Gateway Daemon (`serve`)
Runs an HTTP proxy listening on port 8080 to intercept external agent tool calls:
```bash
./bin/titan-firewall serve 8080
# POST http://localhost:8080/inspect
```

---

## 🔑 Key Files in Decoupled Harness

* `bin/titan-firewall`: Standalone CLI executable runner.
* `src/firewall/cli.ts`: Main CLI dispatcher.
* `src/firewall/TitanFirewallHarness.ts`: 4-layer inspection pipeline, Merkle cache, and HMAC token authority.
* `src/firewall/FirewallTypes.ts`: Type definitions, verdicts, and nonce schemas.
* `src/hosts/firewall/FirewallHostProvider.ts`: Decoupled `HostProvider` for headless execution.
* `src/hosts/firewall/HeadlessTerminalManager.ts`: Pure Node.js process spawning and streaming.
* `src/hosts/firewall/HeadlessDiffViewProvider.ts`: Pure in-memory and on-disk diff provider.
