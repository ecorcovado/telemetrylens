# Contributing to TelemetryLens

Thanks for helping make **TelemetryLens** useful for SOC analysts, DFIR responders, students, and homelabbers! We intentionally designed the codebase so you can contribute whether you write **JSON detection rules**, **TypeScript/React**, or **Rust**.

---

## Beginner-Friendly Ways to Contribute (No Rust Required)

### 1. Add Detection Rules (`rules/default_sysmon_rules.json`)
Have a favorite MITRE ATT&CK / LOLBin detection from your homelab?
- Open `rules/default_sysmon_rules.json` and add a new rule object (`id`, `title`, `mitre_attack`, `event_id`, `severity_score`, and matchers such as `parent_image_any`, `image_any`, `command_line_contains_any`, `target_object_contains_any`, or `destination_port_any`).
- Add a quick unit test in `src-tauri/crates/telemetrylens-core/src/rules.rs` verifying both a true positive and a benign false-positive check.

### 2. Contribute Sanitized Attack `.evtx` Samples & Baselines (`samples/`)
- Capture small, focused `.evtx` samples from an **isolated disposable VM** (e.g., Atomic Red Team `T1059.001`, Kerberoasting, Scheduled Task persistence, LOLBin downloads).
- **Important:** Never upload logs from a real employer, client, or personal production machine containing real usernames, domains, tokens, or PII.

### 3. Expand the Process Explainability Glossary (`src/App.tsx`)
- Add clear, accurate descriptions of Windows system processes and common LOLBins (`certutil.exe`, `mshta.exe`, `wmic.exe`, `schtasks.exe`, `services.exe`, `winlogon.exe`) to `PROCESS_GLOSSARY`.

---

## Core Engineering Contributions (Rust & TypeScript)

- **Additional Event IDs (`src-tauri/crates/telemetrylens-core/src/parser.rs`):** Support Windows Security (`4624`, `4688`, `4698`, `4769`), PowerShell Script Block Logging (`4104`), Sysmon DNS (`22`), or Image/Driver Loads (`6`, `7`).
- **UI & Investigation Workflow (`src/App.tsx`):** Search/filter bar by process or MITRE ID, dark/light theme polish, horizontal (`LR`) vs vertical (`TB`) layout toggle, and **1-click Markdown / HTML Incident Report export**.

---

## Local Verification Before Opening a Pull Request

```bash
# 1. Verify TypeScript types and Vite bundle
npm install
npm run build

# 2. Run Rust core engine unit tests
cd src-tauri
cargo test -p telemetrylens-core
```
