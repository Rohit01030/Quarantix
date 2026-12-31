# Quarantix

**AI-Assisted APK Malware Analysis & Forensic Sandbox**

> Upload a suspicious Android APK and find out what it actually does, without ever running it on a real device. The platform analyzes it inside an isolated sandbox and produces an explainable, evidence-grade report.

![Status](https://img.shields.io/badge/status-in%20development-yellow)
![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![Engine](https://img.shields.io/badge/engine-MobSF-informational)
![License](https://img.shields.io/badge/license-TBD-lightgrey)

> **Project status:** early development. Sections marked **(planned)** describe the target design, not finished code. See the [Roadmap](#roadmap) for what exists today.

## Table of Contents

- [Overview](#overview)
- [Why This Exists](#why-this-exists)
- [Key Features](#key-features)
- [How It Works](#how-it-works)
- [Design Principles](#design-principles)
- [Architecture](#architecture)
- [Tech Stack](#tech-stack)
- [Repository Structure](#repository-structure)
- [Complete Setup Guide (Kali & Windows)](#complete-setup-guide-kali--windows)
- [Configuration](#configuration)
- [Hardware & Performance](#hardware--performance)
- [Usage](#usage)
- [Roadmap](#roadmap)
- [Testing](#testing)
- [Building With Antigravity](#building-with-antigravity)
- [Security, Safety & Intended Use](#security-safety--intended-use)
- [Licensing Note](#licensing-note)
- [Team](#team)
- [Acknowledgments & References](#acknowledgments--references)

## Overview

Quarantix is a **web-based security platform**, not an Android app. A user opens the dashboard in a browser, uploads a suspicious `.apk`, and the backend does the rest:

1. Hashes the file and starts a chain-of-custody log
2. Runs **static analysis** (no execution) through [MobSF](https://github.com/MobSF/Mobile-Security-Framework-MobSF)
3. Detonates the APK in a **network-isolated Android sandbox** and records its behavior
4. Passes the findings to an **AI interpretation layer** that classifies the sample and explains why
5. Produces a risk-scored report for the analyst

Android appears only *inside* the sandbox, as the place where the suspicious app is allowed to run. The thing being delivered is the analyzer.

## Why This Exists

- India accounts for about **26%** of global mobile malware attacks, the highest of any country (Zscaler ThreatLabz, 2025).
- Android banking-trojan attacks rose about **56%** year over year, and new malicious APK packages rose about **271%** (Kaspersky, 2025).
- Victims and investigators have no safe way to check what a suspicious APK does before it causes harm.
- Antivirus engines and VirusTotal-style checks are mostly signature-based and give limited behavioral insight. Open-source sandboxes give raw findings but no case management, chain of custody, or explained verdicts.

## Key Features

| Feature | Description |
|---|---|
| Safe detonation | APKs run only inside an isolated emulator with no route to the host, the LAN, or the real internet |
| Static + dynamic analysis | Permissions, decompiled code, certificates and YARA matches, plus runtime API calls and network behavior |
| AI interpretation | Classification and anomaly detection on top of the raw findings (classical ML baseline first, deep models after) |
| Explainability | Every verdict traces back to concrete evidence (SHAP / attention, plus finding IDs) |
| Grounded report narration | A **local** language model (or a plain template) summarizes only what the pipeline actually extracted. It cannot add claims of its own |
| Chain of custody | SHA-256 on intake, append-only audit log, case numbers on every sample |
| Two access tiers | Full evidence-grade view for professionals and police, simplified "is this safe?" verdict for the public |

## How It Works

```mermaid
flowchart LR
    U["Analyst / Officer<br/>(browser)"] --> API["FastAPI backend"]
    API --> I["Intake<br/>SHA-256 + custody log"]
    I --> Q[("Job queue<br/>Celery + Redis")]
    Q --> M["MobSF<br/>static analysis"]
    Q --> S
    subgraph ISO["Isolated sandbox: no route to host or internet"]
        S["Android emulator<br/>+ Frida hooks"]
        N["Fake internet<br/>INetSim / mitmproxy"]
        S <--> N
    end
    M --> F[("Findings store<br/>PostgreSQL, append-only")]
    S --> F
    F --> AI["AI interpretation<br/>classify + explain"]
    AI --> R["Report<br/>dashboard + PDF"]
    R --> U
```

## Design Principles

1. **Deterministic capture, AI interpretation.** Decompilation, execution, and traffic capture must be exact and reproducible, because they are the evidence. AI is applied only one layer above, to interpret those facts. AI never produces the facts.
2. **Isolation first.** Sample execution happens only inside the sandbox. Nothing the sample does may reach the host machine, the real network, a real SIM, or a real account.
3. **Grounded generation.** The language model may only restate and connect findings the pipeline extracted. Every sentence in a generated report must cite a finding ID. Ungrounded output is rejected.
4. **Evidence integrity.** The original file is never modified. Raw tool output is stored unchanged. Every action is written to an audit log.
5. **Build on proven tools.** MobSF handles decompilation, manifest analysis and instrumentation. The custom work is the case management, isolation hardening, AI layer and reporting around it.
6. **Local-first AI.** Every model, including the report-writing language model, runs on your own machine. No paid or external AI API is used, so there is no cost, no rate limit, no API that changes under you, and no case data leaves the machine.
7. **Real analysis only.** There is no simulation mode. Mocks and fake data are allowed only inside unit tests, never in the running product.

## Architecture

| Layer | Responsibility | Built with |
|---|---|---|
| Web dashboard | Upload, queue status, report viewing | React or Vue |
| API / backend | Auth, intake, case management, orchestration | FastAPI |
| Job queue | Runs analyses one at a time per sandbox worker | Celery + Redis |
| Static analysis | Decompile, permissions, certificate, YARA | MobSF |
| Sandbox | Emulator, snapshot and revert, fake internet, traffic capture | Android emulator (AVD), INetSim, mitmproxy, tcpdump |
| Instrumentation | Runtime API-call logging | Frida (through MobSF dynamic analyzer) |
| Findings store | Immutable raw results, audit log, case data | PostgreSQL |
| AI layer | Feature extraction, classification, explainability, grounded summary | scikit-learn, XGBoost, PyTorch, SHAP, local LLM via Ollama (template fallback) |
| Reporting | Risk score, IOCs, evidence package | Dashboard + PDF export |

## Tech Stack

| Area | Tools |
|---|---|
| Language | Python 3.11+, JavaScript (Frida scripts, frontend) |
| Backend | FastAPI, Celery, Redis, PostgreSQL |
| Analysis engine | MobSF (REST API), Androguard, apktool, YARA |
| Sandbox | Android emulator, KVM / VirtualBox, INetSim, mitmproxy, tcpdump / Wireshark |
| AI / ML | scikit-learn, XGBoost, PyTorch, PyTorch Geometric, SHAP, Ollama or llama.cpp (local LLM) |
| Frontend | React or Vue (decision pending) |
| Packaging | Docker, Docker Compose |

## Repository Structure

Proposed layout (planned):

```
.
├── README.md
├── AGENTS.md                # rules for AI coding agents (Antigravity, Cursor, Claude Code, ...)
├── docker-compose.yml
├── .env.example
├── backend/
│   ├── app/
│   │   ├── api/             # FastAPI routes
│   │   ├── intake/          # hashing, custody log, validation
│   │   ├── orchestrator/    # Celery tasks, MobSF client
│   │   ├── findings/        # DB models, immutable storage
│   │   └── reports/         # report assembly, PDF export
│   └── tests/
├── sandbox/                 # emulator control, snapshots, network isolation, Frida scripts
├── ml/
│   ├── features/            # feature extraction from MobSF + sandbox output
│   ├── models/              # baseline + deep models
│   ├── explain/             # SHAP / attention
│   └── notebooks/
├── frontend/                # dashboard
└── docs/                    # architecture, threat model, setup guides
```

## Complete Setup Guide (Kali & Windows)

This guide gets one machine ready for **every phase** (0 to 8) in a single pass. Use **Kali Linux** for the full project, including the sandbox. Windows is fine for everything except the isolated sandbox.

> **Safety first:** use only **benign** APKs while following this guide. Do not run any real malware sample until the Phase 3 isolation design is approved and its egress test passes.

### Which OS for what

| Task | Kali Linux | Windows |
|---|---|---|
| Antigravity, Git, backend, dashboard, ML training | Yes | Yes |
| MobSF static analysis (Phases 0 to 2) | Yes (Docker) | Yes (Docker Desktop or native install) |
| Android emulator + MobSF dynamic analysis (Phase 3) | **Yes (recommended)** | Possible, not validated for this project |
| Isolated sandbox network and egress test (Phase 3) | **Yes** | **Not covered by this plan** |
| Local language model (Phase 6) | Yes | Yes |

**Recommended:** dual-boot Kali and Windows. Do all development and every sandbox run in Kali, and keep Windows for everything else. Install Kali directly on the hardware, not in a VM or WSL2: the emulator needs hardware virtualization, and nested virtualization causes problems.

### Machine requirements

| Item | Requirement |
|---|---|
| RAM | 16 GB (MobSF's own docs list 8 GB+ RAM, a 3 GHz CPU and 80 GB+ free disk) |
| CPU | Hardware virtualization (Intel VT-x or AMD-V) turned on in the BIOS, plus AES-NI (Antigravity needs it on x86_64) |
| Disk | At least 200 GB for Kali if you dual-boot (MobSF alone lists 80 GB+; datasets, emulator images and packet captures add more) |
| GPU | Optional. A GPU with 4 GB VRAM speeds up the local language model |
| Internet | Needed during setup for downloads |

### Part A: Kali Linux setup

**A1. Install Kali on the hardware.** Back up your files first. For dual-boot: turn off BitLocker (save the recovery key), shrink the Windows partition in Disk Management, turn off Windows Fast Startup, boot the Kali installer, choose **manual partitioning** and use only the free space. Never choose "use entire disk". In the BIOS, turn on Intel VT-x or AMD-V. Secure Boot may need to be off for the NVIDIA driver.

**A2. Update the system.**

```bash
sudo apt update && sudo apt full-upgrade -y
sudo reboot
```

Do this well before a demo, and avoid big upgrades right before one. Kali is a rolling release and updates can change drivers.

**A3. Check virtualization (KVM) and AES-NI.**

```bash
sudo apt install -y cpu-checker
kvm-ok                       # expect: "KVM acceleration can be used"
sudo usermod -aG kvm $USER   # then log out and log back in
grep -qw aes /proc/cpuinfo && echo "AES-NI ok" || echo "AES-NI missing"
```

**A4. Install the base tools.**

```bash
sudo apt install -y git curl wget unzip jq openssl socat build-essential \
  python3 python3-venv python3-pip python3-dev nodejs npm default-jdk
git config --global user.name "Your Name"
git config --global user.email "you@example.com"
python3 --version    # needs 3.11 or newer
node --version       # needs 18 or newer
```

`default-jdk` is needed only for the Android command-line tools. `socat` is used to connect MobSF's Docker container to the emulator.

**A5. Install Docker.** Kali's package is named `docker.io` (the plain `docker` package is a different program).

```bash
sudo apt install -y docker.io docker-compose
sudo systemctl enable docker --now
sudo usermod -aG docker $USER    # then log out and log back in
docker run --rm hello-world
docker compose version || docker-compose --version
```

MobSF needs Docker 20.10 or newer on Linux. If `docker compose` (with a space) is not available, use `docker-compose` (with a hyphen) wherever this README says `docker compose`.

**A6. NVIDIA driver (optional).** Skip this if you do not want GPU acceleration. The project works without it.

```bash
sudo apt install -y nvidia-detect && nvidia-detect
sudo apt install -y nvidia-driver
sudo reboot
nvidia-smi     # should list your GPU
```

Kali's guide also installs `nvidia-cuda-toolkit`. That is large and should not be needed here, because PyTorch and Ollama ship their own CUDA libraries. If `nvidia-smi` fails, check Secure Boot and hybrid-graphics settings. If it still fails, continue without the GPU.

**A7. Install Antigravity.** Google's Linux builds are tarballs from the download page. The old APT repository only carries an outdated 1.x IDE, so do not rely on `apt install antigravity` for the current version.

```bash
# 1. Open https://antigravity.google/download and download the Linux x86_64 "Antigravity IDE" tarball
# 2. Extract it (the folder name may contain a space)
sudo mkdir -p /opt/antigravity-ide
sudo tar -xzf ~/Downloads/Antigravity*IDE*.tar.gz -C /opt/antigravity-ide
# 3. Electron needs its sandbox helper owned by root with the setuid bit
sudo chown root:root "/opt/antigravity-ide/Antigravity IDE/chrome-sandbox"
sudo chmod 4755 "/opt/antigravity-ide/Antigravity IDE/chrome-sandbox"
# 4. Start it
"/opt/antigravity-ide/Antigravity IDE/antigravity-ide"
```

Google does not publish checksums for these tarballs, so download only from the official page. Linux builds need glibc 2.28 or newer, which current Kali has. A community-written guide for Debian ([LinuxCapable](https://linuxcapable.com/how-to-install-google-antigravity-on-debian-linux/)) shows tested helper scripts that also create a launcher and menu entry. For a terminal-only option, Google offers the `agy` command-line tool from the same download page. If Antigravity exits at startup with `SIGILL`, your CPU (or virtual CPU) is missing AES-NI (see A3).

**A8. Create the project folder.**

```bash
mkdir -p ~/projects && cd ~/projects
git clone <your-repo-url> quarantix    # or: mkdir quarantix && cd quarantix && git init
cd quarantix
mkdir -p samples data reports
printf '.env\nsamples/\ndata/\nreports/\n*.pt\n*.joblib\n.venv/\nnode_modules/\n' >> .gitignore
```

Put `README.md` and `AGENTS.md` in this folder, then open the folder in Antigravity.

**A9. Phase 0: start MobSF and run the smoke test.**

```bash
mkdir -p ~/.MobSF && sudo chown -R 9901:9901 ~/.MobSF
docker pull opensecurity/mobile-security-framework-mobsf:latest

export MOBSF_API_KEY="$(openssl rand -hex 32)"
echo "MOBSF_API_KEY=$MOBSF_API_KEY" >> .env

docker run -d --name mobsf -p 8000:8000 \
  -v ~/.MobSF:/home/mobsf/.MobSF \
  -e MOBSF_API_KEY="$MOBSF_API_KEY" \
  opensecurity/mobile-security-framework-mobsf:latest
```

Open `http://127.0.0.1:8000`. The web login is `mobsf` / `mobsf` by default. MobSF's REST API docs are at `/api_docs`. Put a benign APK at `samples/sample.apk`, then run:

```bash
# 1. upload (returns JSON that includes the file hash)
HASH=$(curl -s -F "file=@samples/sample.apk" http://localhost:8000/api/v1/upload \
  -H "Authorization: $MOBSF_API_KEY" | jq -r .hash)
echo "$HASH"

# 2. scan
curl -s -X POST http://localhost:8000/api/v1/scan \
  --data "scan_type=apk&file_name=sample.apk&hash=$HASH" \
  -H "Authorization: $MOBSF_API_KEY" -o reports/scan.json

# 3. fetch the JSON report
curl -s -X POST http://localhost:8000/api/v1/report_json \
  --data "hash=$HASH" -H "Authorization: $MOBSF_API_KEY" -o reports/report.json
```

**Done when** `reports/report.json` exists and lists the app's permissions and signing certificate. Useful commands: `docker logs mobsf`, `docker stop mobsf`, `docker start mobsf`.

**A10. Before Phase 3: the Android emulator.** MobSF's dynamic analyzer supports only **rooted Android 5.0 to 11 (up to API 30)** emulators, and it cannot use images that include the Google Play Store. Newer images do not give it a writable `/system`.

*Option 1: Android Studio (what MobSF's docs use)*

```bash
# Download the Linux .tar.gz from https://developer.android.com/studio, then:
sudo tar -xzf ~/Downloads/android-studio-*-linux.tar.gz -C /opt
/opt/android-studio/bin/studio.sh
```

Finish the setup wizard (it installs the SDK and emulator). Then open **Device Manager → Create Device**, pick *Pixel 5*, and on the system image tab choose **API 30 (Android 11), x86_64, "Google APIs"** (not "Google Play"). Name it `Pixel_5_API_30`. Start it once, check that it boots, and close it.

*Option 2: command line only*

```bash
# Download "commandlinetools-linux-*_latest.zip" from https://developer.android.com/studio#command-line-tools-only
mkdir -p ~/Android/Sdk/cmdline-tools
unzip ~/Downloads/commandlinetools-linux-*_latest.zip -d ~/Android/Sdk/cmdline-tools
mv ~/Android/Sdk/cmdline-tools/cmdline-tools ~/Android/Sdk/cmdline-tools/latest

export ANDROID_HOME="$HOME/Android/Sdk"
export PATH="$PATH:$ANDROID_HOME/cmdline-tools/latest/bin:$ANDROID_HOME/platform-tools:$ANDROID_HOME/emulator"
yes | sdkmanager --licenses
sdkmanager "platform-tools" "emulator" "platforms;android-30" "system-images;android-30;google_apis;x86_64"
avdmanager create avd -n Pixel_5_API_30 -k "system-images;android-30;google_apis;x86_64" -d pixel_5
```

Add the two `export` lines to `~/.bashrc` so they persist. Then connect the emulator to MobSF, using the script that ships in MobSF's repository:

```bash
git clone https://github.com/MobSF/Mobile-Security-Framework-MobSF.git ~/tools/MobSF   # only for scripts/start_avd.sh
cd ~/tools/MobSF
scripts/start_avd.sh                    # lists your AVDs
scripts/start_avd.sh Pixel_5_API_30     # starts it and prints MOBSF_ANALYZER_IDENTIFIER
```

The script prints the identifier to use (for Docker on Linux it is typically `host.docker.internal:5556`). Restart MobSF with dynamic-analysis support:

```bash
docker rm -f mobsf
docker run -d --name mobsf -p 8000:8000 -p 1337:1337 \
  --add-host=host.docker.internal:host-gateway \
  -e MOBSF_ANALYZER_IDENTIFIER=host.docker.internal:5556 \
  -e MOBSF_API_KEY="$MOBSF_API_KEY" \
  -v ~/.MobSF:/home/mobsf/.MobSF \
  opensecurity/mobile-security-framework-mobsf:latest
```

In the MobSF web UI, open **Dynamic Analyzer**, click **MobSFy Android Runtime** the first time, then start an analysis of a scanned benign APK. Remember to keep the sandbox isolated (see below) before using anything real.

**A11. Before Phase 3: sandbox network tools.**

```bash
sudo apt install -y inetsim mitmproxy tcpdump wireshark iproute2 iptables
```

These are used to build the fake internet, capture traffic, and write the egress test. If Wireshark asks whether non-root users may capture packets, say yes and add yourself to the `wireshark` group. `frida-tools` is optional (`pip install frida-tools` inside the virtual environment below), because MobSF installs Frida on the emulator by itself.

**A12. Python environment, backend and ML packages (Phases 1 to 6).**

```bash
cd ~/projects/quarantix
python3 -m venv .venv && source .venv/bin/activate
pip install --upgrade pip wheel

# backend
pip install fastapi "uvicorn[standard]" sqlalchemy "psycopg[binary]" alembic celery redis \
  pydantic-settings python-multipart httpx requests pytest pytest-asyncio ruff reportlab

# machine learning
pip install numpy pandas scikit-learn xgboost shap matplotlib joblib
pip install torch torchvision      # check pytorch.org for the command that matches your GPU
pip install torch_geometric        # only needed for the optional Phase 5 graph models
python -c "import torch; print(torch.__version__, 'CUDA:', torch.cuda.is_available())"
```

You do not need to install PostgreSQL or Redis yourself. They run in Docker Compose from Phase 1 and 2. For the dashboard, Node.js 18+ (A4) is enough.

**Datasets (before Phase 4).** Download research datasets into `data/` (this folder is git-ignored). [Drebin](https://www.sec.cs.tu-bs.de/~danarp/drebin/) access may require a request, and [CICMalDroid 2020](https://www.unb.ca/cic/datasets/maldroid-2020.html) is another option. Where a dataset offers pre-extracted feature files (such as CSV), use those, so you never handle real malware APKs on your host machine.

**A13. Before Phase 6: Ollama (local language model).** No API key and no cost.

```bash
curl -fsSL https://ollama.com/install.sh | sh
ollama --version
ollama pull <model-name>                   # pick a ~3-4B parameter quantized model that fits in 4 GB of VRAM
ollama run <model-name> "Say hello"        # quick test; the local API listens on http://localhost:11434
```

If the model is too slow, set `REPORT_MODE=template` to generate reports without any language model.

**A14. Verify everything.**

```bash
kvm-ok
groups | tr ' ' '\n' | grep -E '^(kvm|docker)$'
git --version && python3 --version && node --version
docker --version && docker run --rm hello-world
curl -s -o /dev/null -w "MobSF HTTP %{http_code}\n" http://127.0.0.1:8000/
emulator -list-avds && adb devices
command -v inetsim mitmproxy tcpdump wireshark socat
ollama --version
nvidia-smi        # optional
```

### Part B: Windows setup

Windows is fine for Antigravity, the backend, the dashboard, ML work and the local model. The isolated sandbox and its egress test are built and verified on Kali, not on Windows.

**B1. Turn on virtualization.** Enable Intel VT-x or AMD-V in the BIOS. In Windows, open *Turn Windows features on or off* and enable **Windows Hypervisor Platform** (the Android emulator uses it for acceleration). Restart when asked.

**B2. Install the tools** (PowerShell, then close and reopen the terminal):

```powershell
winget install -e --id Git.Git
winget install -e --id Python.Python.3.12
winget install -e --id OpenJS.NodeJS.LTS
winget install -e --id Microsoft.OpenJDK.21
winget install -e --id Google.AndroidStudio
winget install -e --id Ollama.Ollama
winget install -e --id Docker.DockerDesktop
```

Docker Desktop is free for personal use and education, but organizations such as government agencies need a paid subscription. That is fine for your college project. A police deployment should use Docker Engine on Linux instead.

**B3. Antigravity.** Download the Windows installer from `https://antigravity.google/download` and run it. Open the `quarantix` folder in it.

**B4. Project folder and Python environment.**

```powershell
mkdir $HOME\projects; cd $HOME\projects
git clone <your-repo-url> quarantix; cd quarantix
mkdir samples, data, reports
py -3.12 -m venv .venv
.venv\Scripts\Activate.ps1
pip install --upgrade pip wheel
pip install fastapi "uvicorn[standard]" sqlalchemy "psycopg[binary]" alembic celery redis pydantic-settings python-multipart httpx requests pytest pytest-asyncio ruff reportlab
pip install numpy pandas scikit-learn xgboost shap matplotlib joblib torch torchvision
```

Create `.gitignore` with the same entries as in step A8.

**B5. MobSF for static analysis (Phases 0 to 2).** Either run it in Docker Desktop with the same `docker run` command from A9 (use a backtick `` ` `` instead of `\` to continue lines), or install it natively. MobSF's docs list these Windows requirements: Git, Python 3.12+, OpenJDK 21+, Microsoft Visual C++ Build Tools, OpenSSL (non-light) and wkhtmltopdf (added to `PATH`). Then:

```powershell
git clone https://github.com/MobSF/Mobile-Security-Framework-MobSF.git
cd Mobile-Security-Framework-MobSF
setup.bat
run.bat 127.0.0.1:8000
```

Close any folders or editors that have the MobSF folder open before running `setup.bat`.

**B6. Emulator on Windows (optional).** In Android Studio create the same `Pixel_5_API_30` device from A10 (API 30, x86_64, Google APIs, not Google Play). MobSF ships `scripts\start_avd.ps1` to start it. For a native MobSF install, set the identifier before starting MobSF (`set MOBSF_ANALYZER_IDENTIFIER=emulator-5554`). This path has not been validated for the isolated sandbox. Use Kali for Phase 3.

**B7. Ollama.** Already installed in B2. Run `ollama pull <model-name>` and `ollama run <model-name> "Say hello"`.

### Phase-by-phase readiness

| Phase | Must be ready | Quick check |
|---|---|---|
| 0 | Docker, MobSF container, benign APK | `reports/report.json` exists |
| 1 | Python venv, backend packages | `pytest` runs |
| 2 | Docker Compose (PostgreSQL and Redis run in it) | `docker compose version` works |
| 3 | KVM, Android SDK, `Pixel_5_API_30` AVD, MobSF dynamic run, INetSim, mitmproxy, tcpdump | `emulator -list-avds`, MobSF Dynamic Analyzer lists the app, egress test passes |
| 4 | ML packages, datasets in `data/` | `python -c "import xgboost, shap"` and the dataset files exist |
| 5 (stretch) | PyTorch, torch_geometric | `torch.cuda.is_available()` (GPU optional) |
| 6 | Ollama and a small model | `ollama run <model-name> "Say hello"` |
| 7 | Node.js 18+ and npm | `node --version` |
| 8 (stretch) | Nothing extra | n/a |

### Troubleshooting

| Problem | Fix |
|---|---|
| `kvm-ok` says KVM cannot be used | Turn on VT-x or AMD-V in the BIOS. It does not work inside a VM |
| `permission denied` on `/dev/kvm` or the Docker socket | Add yourself to the `kvm` and `docker` groups, then log out and back in |
| MobSF says "Android Runtime not found" | Start the AVD first, with `scripts/start_avd.sh`. Set `MOBSF_ANALYZER_IDENTIFIER` to the value it prints. On Linux, add `--add-host=host.docker.internal:host-gateway` and use Docker 20.10+ |
| MobSF still cannot reach the emulator | Try running the container on the host network (`--net=host`) with the identifier `127.0.0.1:<port>` |
| `INSTALL_FAILED_NO_MATCHING_ABIS` | The APK has native libraries for ARM only. Use a matching APK or an ARM-based AVD |
| Dynamic analysis fails on a new emulator | MobSF needs a rooted, non-Play image up to API 30. Create the Android 11 (API 30) "Google APIs" AVD |
| Antigravity exits at startup | Check AES-NI (A3). Check that `chrome-sandbox` is `root:root` with mode `4755` |
| `nvidia-smi` fails | Check Secure Boot and hybrid-graphics settings, or continue without the GPU and use `REPORT_MODE=template` |
| Out of memory during a run | Close other programs, run one analysis at a time, and run the language model only after the sandbox run finishes |

### Run the full platform (planned)

Not available until the phases are built. The target command is:

```bash
cp .env.example .env          # then edit values
docker compose up --build     # or: docker-compose up --build
# dashboard: http://localhost:3000   API docs: http://localhost:8080/docs
```

## Configuration

`.env.example` (planned):

```env
# MobSF
MOBSF_URL=http://mobsf:8000
MOBSF_API_KEY=changeme
MOBSF_ANALYZER_IDENTIFIER=host.docker.internal:5556   # printed by MobSF's scripts/start_avd.sh

# Backend
DATABASE_URL=postgresql://apk:changeme@db:5432/apk
REDIS_URL=redis://redis:6379/0
SECRET_KEY=changeme
MAX_UPLOAD_MB=100

# Sandbox
SANDBOX_NETWORK=apk-sandbox-net     # internal-only network, no external route
SANDBOX_TIMEOUT_SECONDS=300

# AI layer (all local)
MODEL_DIR=./ml/models/artifacts
REPORT_MODE=llm                      # llm = local model, template = no language model
LLM_BASE_URL=http://localhost:11434  # local Ollama server, no API key needed
LLM_MODEL=<model-name>
```

Never commit `.env`. Only `.env.example` belongs in the repo.

## Hardware & Performance

Quarantix is designed to run on a single developer laptop. The reference target is **16 GB RAM, a GPU with 4 GB of VRAM, and a 1 TB SSD**.

| Component | Rough memory use |
|---|---|
| Operating system | 4-5 GB |
| MobSF | 2-3 GB |
| Android emulator during a run | 3-4 GB |
| Backend, PostgreSQL, Redis | about 1 GB |
| Local language model (report step) | 3-5 GB |

These are estimates, so measure them on your own machine. Rules that keep it within budget:

- Run **one sandbox analysis at a time** (queue worker concurrency of 1).
- Run the report-writing model **after** the sandbox run finishes, never at the same time.
- Use a small quantized model (about 3-4B parameters). Larger models spill out of 4 GB of VRAM and become much slower.
- Give the emulator about 3 GB of RAM. If you use WSL2 on Windows, set a memory limit for it.
- XGBoost and Random Forest train on the CPU. For the optional deep models in Phase 5, start with small models and small batches.
- Report writing speed depends on your hardware. `REPORT_MODE=template` is always available as a fast fallback.

## Usage

For an end user there is nothing to install. They open the dashboard URL in a browser:

1. **Upload** the APK (police users also enter a case number)
2. **Wait** while the platform analyzes it automatically
3. **Review** the verdict, risk score, permissions, network indicators and the explanation behind the verdict
4. **Export** the evidence report (professional and police tier)

| Tier | Who | What they see | Where it runs |
|---|---|---|---|
| Professional | Security researchers | Full technical report | Org-hosted instance |
| Police | Cyber crime investigators | Full report + chain of custody + case linkage | Access-controlled internal deployment, never public |
| Public | General users | Simplified "is this safe?" verdict only | Public instance with rate limits |

The public tier shows a reduced result on purpose. Full technical findings on a public sandbox help malware authors test and tune their samples against it.

## Roadmap

**MVP for the college submission: Phases 0 to 4, 6 and 7.** Phases 5 and 8 are stretch goals.

- [ ] **Phase 0: Engine smoke test.** MobSF runs, a benign APK is scanned through the API, the JSON report is saved. *Done when:* the report parses and key fields (permissions, certificate) are readable in code.
- [ ] **Phase 1: Intake and chain of custody.** Upload endpoint, SHA-256, case ID, append-only audit log, file never executed. *Done when:* an upload returns a hash and case ID and writes an audit row.
- [ ] **Phase 2: Orchestrator.** A Celery job calls MobSF static analysis and stores the raw JSON unchanged. *Done when:* a queued sample ends with a stored report and a status update.
- [ ] **Phase 3: Sandbox isolation.** Emulator with snapshot and revert, fake internet, packet capture, Frida hooks. *Done when:* an egress test proves the sandbox cannot reach the host, the LAN, or the internet, and a sample run produces API-call and traffic logs.
- [ ] **Phase 4: Features and baseline ML.** Feature extraction from static and dynamic output, XGBoost or Random Forest baseline on public datasets, SHAP explanations. *Done when:* the model reports precision and recall on a held-out set and explains a prediction.
- [ ] **Phase 5 (stretch): Deep models.** CNN or GNN for static interpretation, LSTM or Transformer on API-call sequences. *Done when:* they match or beat the baseline on the same held-out set.
- [ ] **Phase 6: Grounded report generation.** A local language model narrates the findings (with a template fallback), and every sentence cites a finding ID. *Done when:* a validator rejects any sentence without a valid citation, and a report can be produced in both `llm` and `template` modes.
- [ ] **Phase 7: Dashboard and PDF report.** Upload page, queue view, report page, PDF export. *Done when:* a user can go from upload to a downloadable report entirely in the browser.
- [ ] **Phase 8 (stretch): Public tier and hardening.** Simplified verdict, rate limits, CAPTCHA, separate public infrastructure.

## Testing

- Use **benign** APKs for development and CI.
- Train and evaluate models on public research datasets (Drebin, CICMalDroid), and respect their access terms. Drebin access may require a request.
- Real malware samples are handled **only inside the sandbox**. They are never committed to this repository, never opened on the host, and never run outside the isolated environment.
- Required checks: unit tests for intake, hashing and the audit log; an integration test for the MobSF client; an **egress test** proving sandbox isolation; a validator test for report grounding.

```bash
pytest backend/tests
```

## Building With Antigravity

This is the step-by-step plan for building Quarantix with [Google Antigravity](https://antigravity.google/). The same flow works with Cursor or Claude Code. Build **one phase at a time** and finish it before starting the next. The phases and their "done when" conditions are in the [Roadmap](#roadmap).

### One-time setup

1. Create the GitHub repository and put `README.md` and `AGENTS.md` in the **root** folder.
2. Add a `.gitignore` that excludes `.env`, `samples/`, `data/`, `reports/`, and trained model files. Nothing sensitive or large should be committed.
3. Open the repository folder in Antigravity. It loads `AGENTS.md` automatically, and `AGENTS.md` points the agent to this README.
4. Check that it worked. Ask the agent: *"Which rules from AGENTS.md will you follow, and what is Phase 0?"* The answer should mention the safety rules and the MobSF smoke test.
5. Do the setup the agent cannot do for you by following the [Complete Setup Guide](#complete-setup-guide-kali--windows).
6. Make a first commit, so every phase starts from a clean state.

### The loop for every phase

1. Start a **new conversation** for the phase and paste its prompt from below.
2. If the agent shows a plan first, read it before it writes code. Reject any plan that touches a later phase.
3. Make it write the tests first, then the code, then run the tests.
4. Review the diff yourself, especially anything that touches isolation, networking, the audit log, or file handling.
5. Check the phase's "done when" condition in the Roadmap, then tick its checkbox.
6. Commit with a clear message, for example `phase 1: intake and chain of custody`.

If the agent drifts, tell it: *"Re-read AGENTS.md and stop. Only do Phase N."*

### Phase prompts

Paste each prompt as written.

**Phase 0: Engine smoke test**

> Read README.md and AGENTS.md. Do Phase 0 only. Write `scripts/mobsf_smoke_test.py`, which uploads a benign sample APK to a locally running MobSF through its REST API, runs a static scan, saves the JSON report to `reports/`, and prints the app's permissions and signing certificate. Read the MobSF URL and API key from environment variables. Do not execute the APK. Stop when the report is saved and parsed.

*You do:* start MobSF with the Docker command from [step A9 of the Complete Setup Guide](#complete-setup-guide-kali--windows), put its API key in `.env`, and place a benign APK in `samples/`.

**Phase 1: Intake and chain of custody**

> Do Phase 1 only. Create the FastAPI skeleton under `backend/app` and a `POST /samples` endpoint that accepts an APK, validates type and size (`MAX_UPLOAD_MB`), stores the original unchanged outside any web-served folder, computes its SHA-256, assigns a case ID, and writes an append-only audit-log row in PostgreSQL. Never execute or open the file. Write pytest tests first for hashing, validation, and the audit log. Done when an upload returns the hash and case ID and an audit row exists.

**Phase 2: Orchestrator**

> Do Phase 2 only. Add Celery and Redis. When a sample is uploaded, queue a job that calls MobSF static analysis through a separate MobSF client module, stores the raw JSON report unchanged in the findings store, and updates the sample status (queued, running, done, failed). Add a status endpoint. Limit the worker to one analysis at a time. Test the MobSF client against a mocked MobSF. Done when a queued sample ends with a stored report and status `done`.

**Phase 3: Sandbox isolation (the most safety-critical phase)**

> Do Phase 3 only, and **plan before you code**. Design the sandbox in `sandbox/`: an internal-only network with no route to the host, the LAN, or the internet (for example a Docker network with `internal: true` or a VM-level host-only network); an Android 11 (API 30) emulator that uses a Google APIs image without the Play Store, because MobSF's dynamic analyzer supports only rooted Android up to API 30, and that is reverted to a clean snapshot after every run; a fake internet (INetSim) with packet capture; and runtime API-call logging through MobSF's dynamic analyzer. Write an **egress test** that proves the sandbox cannot reach the host, the LAN, or the internet. Do not run any APK outside the sandbox. Show me the network design and wait for my approval before writing code.

*You do:* review the network design line by line, run the egress test yourself, and use only a benign APK for the first runs. Real malware samples go in only after the egress test passes, and only inside the sandbox.

**Phase 4: Features and baseline ML**

> Do Phase 4 only. In `ml/features/`, extract features from the stored MobSF static report and the sandbox logs (permissions, API-call counts, certificate attributes, network indicators). In `ml/models/`, train an XGBoost or Random Forest baseline on the public dataset I place in `data/`, and report precision and recall on a held-out split. Add SHAP explanations for single predictions. Do not invent dataset numbers; report only what the code computes. Done when metrics are printed and one prediction is explained.

*You do:* download the dataset (Drebin access may require a request; CICMalDroid is another option) and place it in `data/`.

**Phase 5 (stretch): Deep models**

> Do Phase 5 only. Add a CNN or GNN for static interpretation and an LSTM or Transformer over API-call sequences in `ml/models/`. Train and evaluate them on the same held-out split as the baseline, and produce a side-by-side comparison table from code. Done when the comparison table is generated by the code, not typed by hand.

**Phase 6: Grounded report generation**

> Do Phase 6 only. Give every extracted finding a stable ID. Build a report generator behind one `LLMClient` interface with two backends: a local model served by Ollama (read `LLM_BASE_URL` and `LLM_MODEL` from environment variables; no API keys and no external services) and a template-based fallback with no model (`REPORT_MODE=template`). The generator may only summarize the extracted findings, and every sentence must cite finding IDs. Add a validator that rejects any sentence without a valid citation, and retry the local model a limited number of times before falling back to the template. Test the validator with grounded and ungrounded examples. Done when ungrounded sentences are rejected and both modes produce a report.

*You do:* install Ollama, pull a small model (about 3-4 billion parameters), and set `LLM_MODEL` in `.env`.

**Phase 7: Dashboard and PDF report**

> Do Phase 7 only. Build the React dashboard in `frontend/`: an upload page, a queue and status page, and a report page showing the verdict, risk score, permissions, network indicators, and the explanation. Add PDF export from the backend. Keep all API calls in one client module. Done when I can go from upload to a downloadable PDF entirely in the browser.

**Phase 8 (stretch): Public tier and hardening**

> Do Phase 8 only. Add a simplified public verdict endpoint that hides detailed findings, with per-IP rate limits, file-size caps, and CAPTCHA. Keep it separate from case data. Add tests that prove the limits are enforced. Done when the limits are enforced in tests.

### What you do yourself

| Task | When |
|---|---|
| Install Docker, Node.js, Python | Before Phase 0 |
| Start MobSF and copy its API key into `.env` | Phase 0 |
| Install Android Studio and create an Android 11 (API 30) emulator without the Play Store | Before Phase 3 |
| Review the network isolation design and run the egress test | Phase 3 |
| Download datasets | Before Phase 4 |
| Install Ollama and pull a small local model | Before Phase 6 |
| Keep real malware out of the host machine and out of git | Always |

## Security, Safety & Intended Use

This project is for **authorized security research, education, and law-enforcement investigation**. It analyzes suspicious files. It is not a tool for creating, modifying, or distributing malware.

- Never run a sample on a development laptop, a real phone, or any machine with real accounts, SIM cards, or personal data.
- Keep the sandbox network internal-only, with no route out. Verify this with a test every time the network setup changes.
- Treat every uploaded file as hostile: validate size and type, store it outside the web root, and never execute it in the backend process.
- Keep secrets in environment variables. Do not hard-code keys.
- If this is ever deployed publicly, the public tier must run on infrastructure separate from any police or case data.

## Licensing Note

MobSF is licensed under **GPL-3.0**. Keeping it as a separate service that this platform calls over its REST API is the intended design, but the license implications of redistributing a combined work are a legal question. Check with someone qualified before distributing this platform outside your own organization. The project's own license is still to be decided.

## Team

| Name | Role |
|---|---|
| Rohit Kumar | Developer |

B.Tech Computer Science & Engineering, 7th semester, Delhi Technical Campus, Greater Noida (affiliated to GGSIPU).

## Acknowledgments & References

- [MobSF: Mobile Security Framework](https://github.com/MobSF/Mobile-Security-Framework-MobSF)
- [Frida](https://frida.re/), [YARA](https://virustotal.github.io/yara/), [INetSim](https://www.inetsim.org/), [mitmproxy](https://mitmproxy.org/), [Androguard](https://github.com/androguard/androguard), [SHAP](https://github.com/shap/shap)
- Arp, D., Spreitzenbarth, M., Hübner, M., Gascon, H., & Rieck, K. (2014). *DREBIN: Effective and Explainable Detection of Android Malware in Your Pocket.* NDSS.
- CICMalDroid 2020 dataset, Canadian Institute for Cybersecurity
- Zscaler ThreatLabz Mobile Threat Report (2025) and Kaspersky mobile threat statistics (2025), for the figures in [Why This Exists](#why-this-exists)
