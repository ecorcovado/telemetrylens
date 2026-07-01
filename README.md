# TelemetryLens

An automated telemetry analysis and deterministic anomaly detection application built to parse Windows event logs. 

TelemetryLens processes complex system logs, translating raw data into structured visual execution graphs to assist with incident response workflows.

## Core Features

* **Deterministic Baseline Diff Engine:** Validates incoming events against structured JSON policies, immediately isolating unbaselined processes or unauthorized network destinations.
* **Chronological Timeline Replay:** Features a static layout timeline slider allowing analysts to step through events sequentially to observe attack propagation without layout shifting.
* **Heuristic Threat Scoring:** Evaluates process behaviors (e.g., sensitive registry modifications, unexpected parent-child processes) and visually scales risk severity using responsive color transitions.
* **Visual Path Isolation:** Supports dynamic focus path highlighting, dropping the visual weight of unrelated graph elements to 5% opacity to uncover root execution paths.

## Tech Stack

* **Backend:** Rust, Tauri v2 (IPC Bridge, Native Dialog APIs)
* **Frontend:** TypeScript, React, React Flow, Dagre Layout Engine, Tailwind CSS

---

## Quick Start Guide

### 1. Prerequisites
To run the development environment, you need the following installed on your machine:
* [Node.js](https://nodejs.org/) (v18+)
* [Rust & Cargo](https://www.rust-lang.org/tools/install)

### 2. Setup & Installation
Clone the repository and install the frontend dependencies:
```bash
git clone [https://github.com/ecorcovado/telemetrylens.git](https://github.com/ecorcovado/telemetrylens.git)
cd telemetrylens
npm install
