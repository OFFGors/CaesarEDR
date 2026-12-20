# Caesar-EDR

Lightweight, multi-layer Endpoint Detection and Response (EDR) system for Windows built with `.NET 8`, WinAPI, Sysmon, ETW, a CPU-only ONNX ML scorer (**Shadow**), and optional local LLM triage via Ollama.

## Architecture

Caesar-EDR processes Windows telemetry through a 4-stage pipeline:

1. **L1 — Deterministic Rule Engine (`CaesarSensor/Detection`)**
   - Real-time Sysmon (`Microsoft-Windows-Sysmon/Operational`), `.NET` ETW (`AssemblyLoad`), PowerShell ScriptBlock (`4104`), and Honeypot Canary SACL telemetry.
   - WinTrust signature verification, PE static analysis (entropy, overlay, suspicious imports, Mark-of-the-Web), NTFS ACL / path trust classification (`AdminProtectedAppData`, `OwnedTempSubdir`), and parent-child risk correlation.
2. **L2 — Shadow (`OnnxLevel2Scorer`, CPU-only LightGBM -> ONNX)**
   - 80 orthogonal behavioral and contextual features (`FeatureExtractorV3`), ~1–2 ms inference, 0 MB VRAM, SHA-256 manifest verification (`caesar_l2_v3.meta.json`).
   - Trained with 5-fold Stratified Group CV, static-proxy shortcut auditing, and a Golden Holdout Quality Gate (including live host telemetry and live simulations).
3. **L3 — Local LLM Triage (`CaesarBrain`, Optional)**
   - Local loopback-pinned Ollama (`http://127.0.0.1:11434/api/chat`, default `qwen3:4b`) with IPv4/IPv6 listener PID pinning, GPU contention guard (`GpuContentionMonitor`, auto-pauses/unloads during 3D/gaming workloads), and fail-closed remote-URL protection.
   - Works cleanly without Ollama (`L1 + Shadow`).
4. **L4 — Consensus Policy Engine (`ConsensusPolicyEngine`) & Containment**
   - Combines L1, **Shadow**, and L3 verdicts before taking action (`AUDIT` by default; `SoftQuarantine`, `KillAndQuarantine`, `PendingUserApproval`, and host firewall isolation in `--enforce`).
   - Protected by `CaesarWatchdog` (Session 0 service health + Sysmon tamper monitoring) and hardened DACLs (`SYSTEM:F`, `Administrators:F`).

## Requirements

- Windows 10/11 x64 (Administrator privileges for service installation)
- [.NET 8 SDK](https://dotnet.microsoft.com/download/dotnet/8.0)
- Sysinternals Sysmon (installed and configured automatically by `Scripts\install.ps1` with Authenticode verification, or uses your existing Sysmon installation)
- *(Optional)* [Ollama](https://ollama.com/) with `ollama pull qwen3:4b` for L3 triage

## Quick Start (Safe `AUDIT` Mode)

Open PowerShell as Administrator (or run normally to trigger UAC):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\Scripts\install.ps1
```

What `install.ps1` does:
1. Checks `.NET 8 SDK`.
2. Detects existing Sysmon (`Sysmon64`, `Sysmon`, or custom service name) and applies `Sysmon\caesar_sysmon.xml`, or downloads official Sysinternals Sysmon, verifies Microsoft's Authenticode signature, and installs it.
3. Publishes `CaesarSensor`, `CaesarWatchdog`, and `CaesarTui` to `C:\ProgramData\CaesarEDR\bin\` with strict NTFS ACLs (`SYSTEM` + `Administrators`, least-privilege `Users:RX` only on `bin\Tui` and `bin\Cli`).
4. Installs and starts `CaesarEDR` and `CaesarWatchdog` in **`AUDIT` mode** (observe-only, no process termination).
5. Registers `caesar` in System `PATH` and creates a `Caesar-EDR Console` shortcut on the Public Desktop.

### CLI Commands

```powershell
caesar              # Open Caesar-EDR TUI Console (auto-starts services if stopped)
caesar status       # Live sensor status, PID, Shadow & LLM state
caesar metrics      # Event rates, cache hit rate, SQLite & LLM metrics
caesar watch        # Stream live sensor events in the terminal
caesar approvals    # Review pending operator decisions
caesar stop         # Stop CaesarWatchdog & CaesarEDR cleanly
```

### Uninstall

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\Scripts\uninstall.ps1
```

Add `-PurgeData` only if you also want to delete `C:\ProgramData\CaesarEDR` (`incidents.db`, `Quarantine/`, `baseline.json`).

## Building, Testing & Retraining Shadow

```powershell
# Build the entire solution (Sensor, Watchdog, TUI, Tests, ML Trainer)
dotnet build .\CaesarEDR.sln

# Run xUnit security & architecture test suite
dotnet test .\CaesarSensor.Tests\CaesarSensor.Tests.csproj

# Regenerate anti-shortcut v3 corpus and retrain Shadow locally
.\Ml\Run-ShadowRetrain.ps1
```

## Warning & Disclaimer

> **Run in a Virtual Machine ONLY!**
>
> This is an experimental, vibe-coded project, and honestly I'm pretty burned out on maintaining it. It hooks deep into Windows (Sysmon, WinAPI, DACLs, WFP, services, process suspension/termination) and **can break your main machine** if anything goes sideways.
>
> - **Do NOT install or run this on your daily driver or a production workstation — use an isolated VM only.**
> - Always start in default **`AUDIT` mode** before even thinking about `--enforce`.
> - Provided as-is, with zero warranties. Use entirely at your own risk.

## Credits & Shoutouts

Built with **Google Antigravity** (pure vibe-coding energy).

Huge bro-level thanks to the models that carried this project across countless late nights:
- **Gemini 4 Carbon**
- **Gemini 4 Neon**
- **Gemini 4 Hydrogen**
- **Gemini Helium**
- ...and a little bit of **Opus 5.5**
