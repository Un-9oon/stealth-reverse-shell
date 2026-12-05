# Stealth Reverse Shell Toolkit

A fully evasive WSS reverse shell framework for **Linux** and **Windows**, written in Rust. Designed for authorized red team engagements, penetration testing, and security research in controlled lab environments.

> **⚠️ DISCLAIMER:** This toolkit is intended for authorized security testing, CTF challenges, and educational purposes only. Unauthorized use against systems you do not own or have explicit written permission to test is illegal and punishable under applicable cybercrime laws.

---

## Tools

| Tool | Platform | Stealth Rating | Description |
|------|----------|----------------|-------------|
| [**ERS**](./ERS/) | Linux | 20/20 | WSS reverse shell with Tor, split-process IPC, BoringSSL Chrome JA3 fingerprint |
| [**ERS-W**](./ERS-W/) | Windows | 24/24 | WSS reverse shell with sandbox detection, anti-debug, registry persistence |

---

## Highlights

### ERS (Linux)
- **9 Defense Evasion techniques** — XOR obfuscation, fileless execution, process masquerading, sleep mask encryption, sandbox/VM detection, anti-core-dump
- **Split-process architecture** — network handler + command executor via anonymous Unix socketpair IPC
- **Tor onion routing** — auto-install, auto-start hidden service, zero IP attribution
- **Chrome 120 JA3 fingerprint** — BoringSSL configured to match Chrome's TLS fingerprint exactly
- **12 in-process builtins** — zero `fork`/`exec` for common recon commands
- **LOLBin routing** — commands routed through `systemd-run` / `script` / `nsenter`

### ERS-W (Windows)
- **8 Defense Evasion techniques** — XOR obfuscation, 494 post-build binary patches, sandbox detection, anti-debug, self-deletion
- **WSS over TLS** with rustls (pure Rust TLS) + Chrome 120 User-Agent
- **18 built-in commands** including `persist`, `pe` (privilege escalation scan), registry/network operations
- **Registry Run Key persistence** — copies to `%APPDATA%\WindowsUpdateSvc.exe`

---

## Quick Start

### ERS (Linux — Tor mode)
```bash
cd ERS
sudo bash setup.sh
# Automatically: installs deps → creates Tor hidden service → builds + scrubs binary → starts listener
```

### ERS-W (Windows — cross-compile from Linux)
```bash
cd ERS-W
rustup target add x86_64-pc-windows-gnu
sudo apt install gcc-mingw-w64-x86-64
bash build.sh
python3 listener.py 443
```

---

## Outcome telemetry (AI foundation)

The listeners can record **sanitized** session events for the read-only
outcome-analysis pipeline described in `PROJECT_SPEC.json`. This is the
data layer only: it never records command text, raw output, credentials,
environment dumps or destination identities, and it never gives the
analysis layer control over a session.

```bash
# Linux listener (telemetry on by default)
python3 ERS/listener.py 443 --run-id lab-2026-12-05

# Windows listener, plain ws for an isolated lab
python3 ERS-W/listener.py 4443 --notls --run-id lab-2026-12-05

# Validate a recording before using it
python3 -m analysis.validate telemetry/lab-2026-12-05/events.jsonl
python3 -m unittest discover -s analysis/tests -t .

# Offline evaluation on the committed synthetic fixture (not measured evidence)
python3 -m analysis.evaluate \
  --events analysis/lab/fixtures/synthetic_events.jsonl \
  --oracle analysis/lab/oracle/synthetic_oracle.jsonl \
  --model rules
```

Telemetry is written to `telemetry/<run-id>/events.jsonl` (git-ignored).
See [`analysis/README.md`](./analysis/README.md) for the event contract
and the current research status.

---

## Companion Project

| Repository | Description |
|---|---|
| [**stealth-privesc**](https://github.com/Un-9oon/stealth-privesc) | Stealth Privilege Escalation Scanner — Linux (SPES) + Windows (SPES-W) |

---

## MITRE ATT&CK Coverage

27+ techniques across Defense Evasion, Execution, Command & Control, Persistence, and Discovery tactics. See individual tool READMEs for full mappings.

---

## Lab Environment

Built and tested in:
- **Attacker:** Kali Linux (host)
- **Victim:** Ubuntu VM / Windows VM (VirtualBox)
- **Network:** NAT + host-only adapter

## License

For educational and authorized security research purposes only.
