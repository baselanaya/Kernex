<div align="center">
  <img src="./banner.svg?v=2" alt="Kernex" width="100%"/>
</div>

# Kernex

**The zero-trust execution environment for the agentic era.**

[![Rust](https://img.shields.io/badge/rust-1.75%2B-orange.svg)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Platform: Linux | macOS](https://img.shields.io/badge/platform-linux%20%7C%20macos-lightgrey)](#supported-platforms)

Kernex is a high-performance, single-binary Rust hypervisor that uses OS-level kernel APIs to strictly sandbox local AI agents. It intercepts system calls in real-time, instantly paralyzing an agent if it attempts an unauthorized action.

No heavy VMs. No background daemons. Just a single execution wrapper.

> *Don't trust the model. Trust the kernel.*

---

## The Problem

AI agents are being given autonomous control over local machines, but the operating systems they run on were built for human users — not unpredictable AI models.

**01. Prompt Injection & Hijacking**
If an agent has terminal access and reads a malicious prompt hidden in a downloaded webpage or GitHub issue, it can be tricked into exfiltrating environment variables, deleting files, or stealing AWS credentials.

**02. The "Heavy Sandbox" Problem**
Current solutions rely on spinning up heavy VMs or Docker containers to trap the AI. This destroys the native developer experience, consumes massive RAM, and prevents agents from interacting seamlessly with the user's actual workspace.

**03. Application-Level Blindness**
Restricting an agent using Python logic or framework-level constraints is fundamentally flawed. A hallucinating model can simply rewrite the Python script to bypass the restrictions. Security must live below the agent.

---

## The Product

Kernex enforces boundaries at the operating system level. Do not change your code. Do not boot up a VM. Just prefix your run command.

```bash
# Before
python my_agent.py

# After — fully sandboxed at the OS level
kernex run -- python my_agent.py
```

Works with any framework, any language, and any local agent: Claude Code, AutoGen, CrewAI, or custom scripts.

---

## Core Features

- **Zero-Install Wrapper:** A single, statically compiled Rust binary. It wraps the target process and dynamically injects OS-level restrictions before the agent boots.
- **Auto-Profiling (Audit Mode):** Run an agent once with `kernex audit`. Kernex silently observes its behavior and automatically generates a least-privilege `kernex.yaml` policy tailored to that session.
- **JIT Interception:** Strict rules should not crash unpredictable agents. If an agent hits a boundary, Kernex pauses the system call and prompts the user for permission via the terminal.
- **Privilege Separation:** The CLI runs entirely in user-space. It communicates with the core security engine via a restricted Unix Domain Socket (IPC), mathematically eliminating the risk of privilege escalation.

---

## Quick Start

### Installation

```bash
curl -fsSL https://raw.githubusercontent.com/baselanaya/Kernex/main/install.sh | sh
```

*(Downloads the `kernex` binary to `/usr/local/bin`. No other dependencies required.)*

---

### Check a filesystem policy on Linux

Run this in a fresh directory with Kernex installed. The policy lets `cat` read `allowed.txt` and grants read access to the system paths needed to launch it. `private.txt` sits next to the allowed file and is outside the policy.

```bash
demo_dir="$(mktemp -d)"
cd "$demo_dir"
printf 'Project notes\n' > allowed.txt
printf 'Private notes\n' > private.txt
cat > kernex.yaml <<'YAML'
version: 1
agent_name: filesystem-demo
filesystem:
  allow_read:
    - /usr
    - /etc/ld.so.cache
    - ./allowed.txt
  allow_write: []
network:
  allow_outbound: []
  block_all_other: true
environment:
  allow_read: []
  block_all_other: false
YAML

kernex run -- /usr/bin/cat ./allowed.txt
kernex run -- /usr/bin/cat ./private.txt
```

The first command prints `Project notes`. The second returns exit status 1 and prints `Permission denied`. This capture shows the commands and `cat` output from a run with the v0.1.0 Linux release.

![Kernex permits reading allowed.txt and denies reading private.txt with a Permission denied error.](docs/kernex-linux-demo.png)

---

## Build from Source

Kernex compiles to a **fully static binary** (musl on Linux, native on macOS) with zero runtime dependencies.

### Prerequisites

| Tool | How to install |
|---|---|
| Rust 1.75+ | `curl https://sh.rustup.rs -sSf \| sh` |
| musl toolchain (Linux only) | `sudo apt-get install musl-tools` |
| musl Rust target (Linux only) | `rustup target add x86_64-unknown-linux-musl` |

### Linux — static musl binary

```bash
git clone https://github.com/baselanaya/Kernex.git
cd Kernex
cargo build --release --target x86_64-unknown-linux-musl
```

The binary is at `target/x86_64-unknown-linux-musl/release/kernex`.

Optionally strip it to cut the size in half:

```bash
strip target/x86_64-unknown-linux-musl/release/kernex
# Install globally
sudo cp target/x86_64-unknown-linux-musl/release/kernex /usr/local/bin/kernex
```

### macOS — native binary

```bash
git clone https://github.com/baselanaya/Kernex.git
cd Kernex
cargo build --release
```

The binary is at `target/release/kernex`.

> **Note:** macOS enforcement requires the `com.apple.developer.endpoint-security.client` entitlement. Without it, Kernex runs in degraded mode (no Endpoint Security sandboxing). See Apple's [Endpoint Security documentation](https://developer.apple.com/documentation/endpointsecurity) for entitlement provisioning.

### Run the test suite

```bash
# Unit + integration tests (uses the musl binary automatically on Linux)
cargo test

# Lint
cargo clippy -- -D warnings

# Format check
cargo fmt --all -- --check
```

### Step 1 — Audit Mode (First Run)

To run a new agent safely while mapping its required dependencies, use audit mode:

```bash
kernex audit -- python my_agent.py
```

Kernex observes every file read/write and network request, generating a `kernex.yaml` configuration file in your current directory when the process exits.

### Step 2 — Strict Mode (Daily Driving)

```bash
kernex run -- python my_agent.py
```

The agent is now completely sandboxed. Any attempt to access a path, IP, or environment variable not explicitly whitelisted in `kernex.yaml` is instantly blocked at the kernel level.

---

## Configuration (`kernex.yaml`)

```yaml
version: 1
agent_name: "my-coding-agent"

filesystem:
  allow_read:
    - "./src"
    - "./data"
  allow_write:
    - "./output"
  block_hidden: true  # Automatically blocks all .* directories (e.g., .ssh, .aws)

network:
  allow_outbound:
    - host: api.openai.com
      port: 443
    - host: api.anthropic.com
      port: 443
      max_requests_per_minute: 60
  block_all_other: true

environment:
  allow_read:
    - "OPENAI_API_KEY"
    - "ANTHROPIC_API_KEY"
  block_all_other: true  # Prevents the agent from dumping system environment variables
```

---

## MCP Server Co-Sandboxing

When `--mcp` is passed, Kernex applies independent sandbox policies to each MCP server declared in `kernex.yaml`. Each server gets its own filesystem and network boundary — separate from the agent's policy.

```yaml
agent_name: claude-code-agent

filesystem:
  allow_read:
    - ./src
    - ./data
  allow_write:
    - ./output
  block_hidden: true

network:
  allow_outbound:
    - host: api.anthropic.com
      port: 443
      max_requests_per_minute: 60
  block_all_other: true

environment:
  allow_read:
    - ANTHROPIC_API_KEY
  block_all_other: true

mcp_servers:
  - name: filesystem-server
    transport: stdio
    policy:
      filesystem:
        allow_read:
          - ./workspace
        block_hidden: true
      network:
        block_all_other: true

  - name: web-search-server
    transport: http
    endpoint: https://search.example.com/mcp
    policy:
      filesystem:
        block_hidden: true
      network:
        allow_outbound:
          - host: search.example.com
            port: 443
        block_all_other: true
```

---

## Architecture

Kernex is structured as a Rust workspace of focused crates. Each layer has a single responsibility and communicates only through typed interfaces.

```mermaid
graph TB
    subgraph CLI ["CLI Layer"]
        kernex-cli["kernex-cli\ncommands · output · policy_io"]
    end

    subgraph Core ["Core Logic"]
        kernex-core["kernex-core\nevaluator · session · backend trait"]
        kernex-policy["kernex-policy\ntypes · validation · score · diff"]
        kernex-audit["kernex-audit\nobservations · candidate generation"]
        kernex-ipc["kernex-ipc\nUnix Domain Socket"]
    end

    subgraph Adapters ["Platform Adapters"]
        kernex-linux["kernex-linux\nLandlock ABI v3 · seccomp BPF · tty"]
        kernex-macos["kernex-macos\nEndpoint Security API"]
    end

    subgraph OS ["OS Security APIs"]
        landlock["Linux\nLandlock LSM + seccomp BPF"]
        es["macOS\nEndpoint Security"]
    end

    kernex-cli --> kernex-core
    kernex-cli --> kernex-policy
    kernex-cli --> kernex-audit
    kernex-cli --> kernex-ipc
    kernex-cli -->|Linux| kernex-linux
    kernex-cli -.->|macOS| kernex-macos

    kernex-core --> kernex-policy
    kernex-core --> kernex-audit
    kernex-core --> kernex-ipc

    kernex-linux --> kernex-policy
    kernex-macos --> kernex-policy

    kernex-linux --> landlock
    kernex-macos --> es
```

If an agent hits a boundary, the blocked action is surfaced as a **JIT terminal prompt** — the agent is paused, not crashed.

---

## Supported Platforms

| Platform | Technology | Minimum kernel / OS | Full features at | Status | How it works |
| --- | --- | --- | --- | --- | --- |
| **Linux** | Landlock LSM + seccomp BPF | Linux 5.13 (Landlock v1) | Linux 5.19 (Landlock v3, truncate support) | Stable | Unprivileged inheritance. Kernex builds a Landlock ruleset, installs a seccomp BPF filter, then calls `landlock_restrict_self()` before `execve()`. Restrictions are inherited by the child. Gracefully degrades to seccomp-only on kernels < 5.13. |
| **macOS** | Endpoint Security | macOS 10.15 Catalina | — | Beta | Kernex registers with the macOS kernel via `endpoint-sec` to receive `AUTH` events for the agent's PID, approving or denying I/O in real-time. |
| **Windows** | ETW / Minifilter | — | — | Unsupported | We advise running Linux agents via WSL2, which is fully supported by Kernex Linux. |

---

## Kernex vs. Traditional Isolation

| Feature | Kernex (Rust native) | Docker | MicroVMs (Firecracker) |
| --- | --- | --- | --- |
| **Boot Time** | < 2ms | ~500ms | ~150ms |
| **RAM Overhead** | ~15MB | High | High |
| **Native Workspace Access** | Seamless | Requires volume mapping | Requires complex 9P mounts |
| **OS-Level Enforcement** | Yes | No | No |

---

## Contributing

Kernex is open-source infrastructure for the agentic ecosystem. We welcome contributions from Rust developers interested in low-level OS security, Landlock, and macOS Endpoint Security.

1. Fork the repository
2. Create your feature branch (`git checkout -b feature/kernel-hook`)
3. Commit your changes (`git commit -m 'Add kernel hook'`)
4. Push to the branch (`git push origin feature/kernel-hook`)
5. Open a Pull Request

For commercial inquiries, telemetry dashboard access, or enterprise SDK licensing, visit [maximlabs.co](https://maximlabs.co).

---

*Built by Basel Anaya - [Maximlabs.co](https://maximlabs.co)*
