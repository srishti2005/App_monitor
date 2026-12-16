![CI](https://github.com/srishti2005/App_monitor/actions/workflows/ci.yml/badge.svg)
# AI App Monitor (Windows MVP)

Windows process monitoring + C allocation instrumentation + local Ollama RCA.

## Scope and limitations
- Native C collector uses Windows Toolhelp/PSAPI APIs to discover accessible processes and sample PID, process name, working-set bytes, private bytes and estimated CPU%.
- It emits start/stop/sample JSON Lines. Access-denied/protected processes are skipped.
- Allocation tracking only sees allocations made through `aim_malloc/calloc/realloc/free` by apps linked to `aimonitor.dll`; it cannot observe arbitrary third-party heap calls. Process memory growth alone is not proof of a leak.
- Native collector runs on Windows host; Docker runs API, React and Ollama. This avoids trying to inspect Windows host processes from a Linux container.
- Ollama model is downloaded once; inference then runs locally.

## Requirements
Windows 10/11, Visual Studio 2022 C++ workload, CMake 3.20+, Python 3.10+, Docker Desktop (Linux containers), Node 20+, Git.

## Build C components (Developer PowerShell for VS 2022)
```powershell
cmake -S c-monitor -B c-monitor/build -A x64
cmake --build c-monitor/build --config Release
ctest --test-dir c-monitor/build -C Release --output-on-failure
```
Outputs are in `c-monitor/build/Release/`.

Run collector: `c-monitor\build\Release\process_collector.exe --interval-ms 2000`. It emits JSONL; stop with Ctrl+C.

## Start stack
```powershell
Copy-Item .env.example .env
docker compose up --build -d
docker compose exec ollama ollama pull qwen2.5:3b
```
API docs http://localhost:8000/docs; dashboard http://localhost:5173.

## Run host agent (separate PowerShell)
```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r host-agent\requirements.txt
python host-agent\agent.py --collector .\c-monitor\build\Release\process_collector.exe --api http://localhost:8000
```
Optionally launch an app through the agent: add `--launch C:\Windows\System32\notepad.exe`. Agent leaves the launched app running when stopped.

## API
- `GET /health`, `GET /processes`, `GET /events`, `GET /incidents`
- `POST /ingest` accepts one collector event
- `POST /rca?lookback_minutes=30` requests evidence-grounded local LLM investigation; deterministic fallback is returned if Ollama is unavailable.

## Tests and CI
CTest checks allocation registry. Backend pytest checks health and ingestion. GitHub Actions builds on Windows, tests Python/frontend and runs Trivy/Bandit. Before production: pin Actions to reviewed SHAs, add authentication, retention controls, signed artifacts, SBOM, protected branches, and stronger integration tests.

## Security
Do not expose API/Ollama to untrusted networks. Process metadata can be sensitive. API currently has no authentication and is intended for local development only. Run elevated only when needed and authorized.

## End-to-end leak demo (PowerShell, from the repo root)
```powershell
docker compose up --build -d
# terminal 2: run the host agent (see above); it tails .\allocation-events.jsonl
# terminal 3:
$env:AIMONITOR_LOG="$PWD\allocation-events.jsonl"
.\c-monitor\build\Release\test_allocator.exe --hold
```
Open http://localhost:5173 (or `GET /leaks`). Three live allocations show as `active`, then `long_lived` after 60 s.
Lower the repeat threshold with `/leaks?repeat=1` to see `SUSPECTED_LEAK`.
Tags starting `longlived:` are treated as intentional.
