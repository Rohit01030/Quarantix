# Quarantix

**AI-Assisted APK Malware Analysis & Forensic Sandbox**

![Platform](https://img.shields.io/badge/platform-Kali%20Linux-557C94) ![Python](https://img.shields.io/badge/python-3.12%2B-blue) ![Status](https://img.shields.io/badge/status-in%20development-orange)

Quarantix is a locally hosted web platform for safely analysing suspicious Android APKs and producing auditable, evidence-grade reports. It is a B.Tech project designed for cybersecurity professionals and cyber crime investigators.

> **Project status:** in development. Features described here are goals until ticked in the [Roadmap](#roadmap).

## Contents
[Goals](#goals) · [Features](#features) · [Architecture](#architecture) · [Tech stack](#tech-stack) · [Requirements](#requirements) · [Installation](#installation) · [Usage](#usage) · [Safety](#safety) · [Roadmap](#roadmap) · [Limitations](#limitations) · [Legal](#legal)

## Goals
- Analyse untrusted APKs without risk to the analyst's system or network.
- Keep every result traceable and explainable enough to support a case file.
- Run entirely locally, with no cost and no external AI or analysis API.
- Perform real analysis only. There is no simulation mode.

## Features

### Static analysis
- Decompilation, manifest and permission auditing
- Suspicious API pattern detection and YARA matching
- Certificate validation and local hash reputation lookup

### Dynamic analysis
- Execution in an isolated Android emulator
- Frida API call monitoring, with ADB install and snapshot revert cycles
- Custom DNS sinkhole, HTTP catch-all and scapy pcap parser

### Data science
- Random Forest / XGBoost classification on permission, API, opcode and certificate features
- Anomaly detection, and DBSCAN campaign clustering using ssdeep/TLSH
- DGA and beaconing detection in captured traffic
- SHAP/LIME explanations and versioned datasets and models

### AI interpretation and reporting
- A local LLM explains the extracted findings in plain language
- Case management, audit log and evidence-grade reports

## Architecture

```mermaid
flowchart TD
  A[APK upload] --> B[SHA-256 and case record]
  B --> C[Static analysis]
  C --> D[Dynamic analysis in isolated sandbox]
  D --> E[ML scoring and clustering]
  E --> F[Local AI interpretation]
  F --> G[Evidence report]
```

MobSF is the core static and dynamic engine. Quarantix adds case management, hardened isolation, custom YARA rules, ML, AI interpretation and reporting. Deterministic tools produce the evidence; the AI only interprets it.

## Tech stack
| Area | Tools |
|---|---|
| OS | Kali Linux (bare metal) |
| Core engine | MobSF |
| Static | androguard, apktool, YARA |
| Dynamic | Android emulator, Frida, ADB, scapy |
| Isolation | Linux network namespaces, iptables |
| ML | scikit-learn, XGBoost, SHAP, LIME, ssdeep, TLSH |
| Local AI | Ollama |

## Requirements
| Item | Recommended (development machine) |
|---|---|
| RAM | 16 GB |
| GPU | NVIDIA, 4 GB VRAM (RTX 3050 Ti) |
| Storage | 200 GB or more free on SSD |
| CPU | VT-x or AMD-V enabled in BIOS |

## Installation

### 1. Dual boot preparation
Back up your data, save the BitLocker recovery key, disable Fast Startup and shrink the Windows partition before installing Kali alongside it. Do not select "erase disk". Never mount the Windows partition while using the sandbox.

### 2. System packages
```bash
sudo apt update && sudo apt full-upgrade -y
sudo apt install -y git curl adb apktool yara iptables iproute2 tcpdump \
  cpu-checker python3-venv python3-dev build-essential default-jdk
sudo kvm-ok
sudo usermod -aG kvm $USER     # log out and back in
```

### 3. NVIDIA driver
```bash
sudo apt install -y linux-headers-amd64 nvidia-driver
sudo reboot
nvidia-smi
```

### 4. Android emulator
Install Android Studio for Linux. In Device Manager create an AVD named `quarantix` with **API 30, without Google Play**. Add the SDK to your shell profile (`~/.zshrc`):
```bash
export ANDROID_HOME="$HOME/Android/Sdk"
export PATH="$PATH:$ANDROID_HOME/emulator:$ANDROID_HOME/platform-tools"
```

### 5. MobSF
MobSF requires Python **3.12–3.13**. On Kali Rolling (which defaults to Python 3.14), install Python 3.13 alongside it and run MobSF inside its own `.venv`:
```bash
sudo apt install -y python3.13 python3.13-venv python3.13-dev
git clone https://github.com/MobSF/Mobile-Security-Framework-MobSF.git ~/mobsf
cd ~/mobsf
/usr/bin/python3.13 -m venv .venv
source .venv/bin/activate
./setup.sh
```

### 6. Local AI (needed from Phase 6)
```bash
curl -fsSL https://ollama.com/install.sh | sh
```
Choose a model of about 3B parameters to fit 4 GB VRAM.

### 7. Quarantix
```bash
git clone <your-repository-url> quarantix
cd quarantix
./scripts/setup_venv.sh
cp .env.example .env
# Edit .env and set a strong SECRET_KEY (>= 32 chars) and ADMIN_PASSWORD (>= 12 chars)
```

## Usage
**Verify Phase 0 prerequisites** (read-only, bash/zsh compatible):
```bash
./scripts/check_phase0.sh
```

**Run Quarantix web app** (localhost-only `http://127.0.0.1:8080`, authentication required):
```bash
./scripts/run_web.sh
```

**Run unit & integration tests:**
```bash
.venv/bin/pytest -v
```

**Set up, verify, and test network isolation (Phase 2):**
```bash
sudo ./isolation/setup_netns.sh
sudo ./isolation/apply_firewall.sh
sudo ./isolation/verify_isolation.sh
sudo .venv/bin/pytest tests/test_isolation.py -v
# Start emulator + ADB + MobSF inside quarantix-ns:
./scripts/start_sandbox.sh
# Tear down namespace when done:
sudo ./isolation/teardown_netns.sh
```

**MobSF + AVD check** (harmless APKs only until Phase 2 passes):
```bash
# terminal 1
cd ~/mobsf && scripts/start_avd.sh quarantix

# terminal 2 (bind to localhost during Phase 0 check)
cd ~/mobsf && source .venv/bin/activate && ./run.sh 127.0.0.1:8000
```

**Planned workflow:** create a case, upload an APK, run static then dynamic analysis, review findings and export the report.

## Safety
- Do **not** run real malware until Phase 2 isolation passes its leak tests.
- Samples run only in the emulator, never on the host.
- Dynamic analysis must abort if isolation cannot be verified.
- Emulators reduce risk but do not remove it. Keep no personal data on the analysis system.
- Never commit samples, captures or case data to this repository.

## Roadmap
- [x] Phase 0: Kali, KVM, emulator and MobSF working
- [x] Phase 1: web app, cases, hashing, audit log
- [x] Phase 2: isolation and leak tests
- [ ] Phase 3: static analysis and YARA rules
- [ ] Phase 4: dynamic analysis and traffic parsing
- [ ] Phase 5: ML and explainability
- [ ] Phase 6: local AI interpretation
- [ ] Phase 7: reports

## Limitations
- Some malware detects emulators and hides its behaviour.
- A clean result does not prove an APK is safe.
- ML and AI outputs need review by an analyst.
- Legal admissibility depends on procedure and jurisdiction, not software alone.

## Developer
**Rohit Kumar**, B.Tech CSE, Delhi Technical Campus, Greater Noida

## Legal
For authorised, educational and defensive use only. MobSF is licensed under GPL-3.0; review those obligations before distributing Quarantix. A license for this repository has not yet been chosen.
