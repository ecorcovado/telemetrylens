# TelemetryLens

[![CI](https://github.com/ecorcovado/telemetrylens/actions/workflows/ci.yml/badge.svg)](https://github.com/ecorcovado/telemetrylens/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Built with Tauri v2](https://img.shields.io/badge/Tauri-v2%20%2B%20Rust-orange.svg)](https://v2.tauri.app/)
[![100% Offline](https://img.shields.io/badge/Privacy-100%25%20Offline-blue.svg)](#)

**TelemetryLens** is a lightweight, 100% offline cross-platform desktop workbench for Windows Event Log (`.evtx`) triage and visual execution-graph analysis.

Reading raw Sysmon and Windows Event Viewer XML trees during an incident is slow and error-prone. TelemetryLens compiles `.evtx` records directly in Rust into an interactive directed graph of **Processes**, **Files**, **Network Connections**, and **Registry Modifications**—complete with chronological replay, JSON baseline diffing, and modular MITRE ATT&CK detection rules.

---

## Core Capabilities

* **Interactive Execution Graph (`Sysmon EID 1, 3, 11, 12–14`):** Maps parent-child `ProcessGuid` chains, outbound IP:Port connections, file drops, and registry edits into a Dagre-directed React Flow canvas, automatically collapsing noisy high-volume actions (`>3` identical target operations) without hiding child processes.
* **Modular JSON Detection Rules (`rules/`):** Evaluates events against human-readable JSON rule packs mapped to **MITRE ATT&CK** (Office spawning shells `T1566.001`, encoded PowerShell `T1059.001`, LOLBin transfers `T1105`, credential dumping `T1003`, Registry Run-key persistence `T1547.001`, and suspicious C2 / OT Modbus-ICS ports `T0885`). Hot-swap custom rule packs in the UI via **Load Rules**.
* **Deterministic Baseline Diff Engine:** Load an expected host policy (`samples/baseline_workstation.json`) to highlight unbaselined binaries and unauthorized outbound IPs, then click **View Deviation Path** to drop unrelated graph noise to 5% opacity.
* **Chronological Timeline Replay:** Scrub step-by-step across event timestamps without shifting node coordinates so you can watch how an intrusion unfolded sequentially.
* **Built-In Process Explainability:** Sidebar reference notes explain common Windows binaries (`svchost.exe`, `lsass.exe`, `rundll32.exe`, `mmc.exe`, `powershell.exe`) for junior analysts and students.

---

## Architecture

```
  ┌────────────────────────┐   ┌───────────────────────────┐   ┌──────────────────────────┐
  │   Windows .evtx File   │   │  JSON Detection RulePack  │   │   Host Baseline Policy   │
  │ (samples/sysmon_demo)  │   │ (rules/default_sysmon...) │   │ (samples/baseline_...)   │
  └───────────┬────────────┘   └─────────────┬─────────────┘   └────────────┬─────────────┘
              │                              │                              │
              ▼                              ▼                              ▼
  ┌───────────────────────────────────────────────────────────────────────────────────────┐
  │               Pure-Rust Core Engine (src-tauri/crates/telemetrylens-core/)            │
  │  • parser.rs  — Native evtx crate streaming + high-volume non-process node grouping   │
  │  • rules.rs   — MITRE ATT&CK rule matcher (process, command line, network, registry)  │
  │  • models.rs  — Typed GraphData schema (reusable headless library + Tauri IPC)        │
  └──────────────────────────────────────────┬────────────────────────────────────────────┘
                                             │ Tauri v2 IPC
                                             ▼
  ┌───────────────────────────────────────────────────────────────────────────────────────┐
  │                      React 19 + TypeScript + React Flow UI                            │
  │  • Dagre hierarchical graph layout       • Chronological replay slider                │
  │  • Deviation-path isolation (5% dim)     • Threat score & MITRE reason inspector      │
  └───────────────────────────────────────────────────────────────────────────────────────┘
```

---

## Quick Start

### 1. Prerequisites
* [Node.js](https://nodejs.org/) (v18+ / v20+ LTS)
* [Rust & Cargo](https://www.rust-lang.org/tools/install) (stable toolchain)
* Platform build dependencies for [Tauri v2](https://v2.tauri.app/start/prerequisites/) (WebView2 is pre-installed on Windows 10/11)

### 2. Run in Development Mode
```bash
git clone https://github.com/ecorcovado/telemetrylens.git
cd telemetrylens
npm install
npm run tauri dev
```

### 3. Build a Standalone Desktop Installer (`.msi` / `.exe` / `.dmg` / `.AppImage`)
```bash
npm run tauri build
```

### 4. Try It Immediately With Bundled Samples
1. Launch TelemetryLens (or download the latest binary from **Releases**).
2. *(Optional)* Click **Load Baseline** and select `samples/baseline_workstation.json`.
3. *(Optional)* Click **Load Rules** and select `rules/default_sysmon_rules.json` (loaded by default on startup).
4. Click **Import EVTX** and select `samples/sysmon_demo.evtx`.
5. Click any highlighted node to inspect its `CommandLine`, MITRE ATT&CK rule hits, and **View Deviation Path**, or drag the **Chronological Replay** slider at the bottom.

---

## Running Tests

```bash
# Rust parser, baseline diff & detection rule unit tests (headless core crate)
cd src-tauri
cargo test -p telemetrylens-core

# Frontend TypeScript & Vite production build check
cd ..
npm run build
```

---

## Authoring Custom Detection Rules (`rules/*.json`)

Anyone can add new detections without writing Rust—just add an entry to a JSON rule pack:

```json
{
  "id": "TL-007",
  "title": "Scheduled Task Creation via schtasks.exe",
  "mitre_attack": "T1053.005",
  "event_id": 1,
  "severity_score": 30,
  "image_any": ["schtasks.exe"],
  "command_line_contains_any": ["/create", "/sc "],
  "description": "Detects command-line creation of scheduled tasks for persistence or lateral execution."
}
```

---

## Contributing

Contributions of all skill levels are welcome—from **15-line JSON detection rules** and **sanitized homelab `.evtx` attack samples** to **new Windows Security / PowerShell / OT log parsers** and **UI enhancements**! See [CONTRIBUTING.md](CONTRIBUTING.md) to get started.

## License

Released under the [MIT License](LICENSE).
