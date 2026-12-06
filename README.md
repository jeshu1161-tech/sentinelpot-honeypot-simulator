# SentinelPot v2.0 — Honeypot Attack & Threat Analysis Simulator

A self-contained **Java 17 / Spring Boot** security product that simulates multi-service honeypot deployments, generates realistic cyberattack campaigns in an isolated virtual sandbox, maps telemetry to **MITRE ATT&CK**, enforces active defense IP quarantine, correlates attacker kill-chains, and exports case-study reports.

## Key Features
- **Virtual Decoy Sensors**: `SSH-01` (:2222), `WEB-01` (:8080), `SMB-01` (:445), `DB-01` (:3306) with safe, synthetic decoy responses and per-node enable/disable toggles.
- **Simulation Engine**: Scenario presets (*Mixed Background Noise*, *Credential Stuffing Wave*, *Web Exploitation Surge*, *APT Recon & Lateral Movement*), configurable intensity (1x–5x), and a **Manual Attack Injector**.
- **Real-Time Threat Analyzer**: Extracts IOCs + SHA-256 payload fingerprints, maps MITRE ATT&CK techniques (`T1110`, `T1190`, `T1059`, `T1083`, `T1082`, `T1046`, `T1021`), and scores risk (0–100).
- **Active Defense & Alerts**: Optional **Auto-Defense** (auto-quarantines IPs with Risk Score >= 90), manual **Block/Unblock IP**, and a live **Critical Security Alerts** banner with acknowledgment.
- **SOC Web Dashboard**: Live Server-Sent Events (SSE) feed, real-time Risk Timeline chart, MITRE & service charts, origin country breakdown, search/severity/node filters, Event Inspector, and **Threat Actor Kill-Chain Dossier**.
- **Case Study & Telemetry Export**: One-click Markdown (`.md`) Case Study Report and `.csv` event export.

## Quick Start (Windows)
Option 1 — Double-click `run-sentinelpot.bat` after building the JAR.

Option 2 — Run via Maven:
```powershell
cd honeypot-simulator
$env:JAVA_HOME = "C:\Program Files\Java\jdk-17"
.\mvnw.cmd spring-boot:run
```
Then open **http://localhost:8080** in your browser.

## Run Tests & Build JAR
```powershell
.\mvnw.cmd test package
```
