# Stealth Reverse Shell Toolkit

An evasion-focused WSS reverse shell framework for **Linux** and **Windows**, written in Rust. Designed for authorized red team engagements, penetration testing, and security research in controlled lab environments.

> **⚠️ DISCLAIMER:** This toolkit is intended for authorized security testing, CTF challenges, and educational purposes only. Unauthorized use against systems you do not own or have explicit written permission to test is illegal and punishable under applicable cybercrime laws.

---

## Tools

| Tool | Platform | Author rating † | Description |
|------|----------|-----------------|-------------|
| [**ERS**](./ERS/) | Linux | 20/20 | WSS reverse shell with Tor, split-process IPC, BoringSSL Chrome JA3 fingerprint |
| [**ERS-W**](./ERS-W/) | Windows | 24/24 | WSS reverse shell with sandbox detection, anti-debug, registry persistence |

† Ratings come from the author's local audit scripts. They are not
independent, statistical or reproducible measurements — see
[Evidence status](#evidence-status).

---

## Highlights

### ERS (Linux)
- **10 listed defense-evasion techniques** — XOR obfuscation, fileless execution, process masquerading, sleep mask encryption, sandbox/VM detection, anti-core-dump
- **Split-process architecture** — network handler + command executor via anonymous Unix socketpair IPC
- **Tor onion routing** — auto-install and auto-start a hidden service; Tor mode avoids exposing the operator's direct IP (a design property, not an audited guarantee)
- **Chrome-like JA3** — BoringSSL is configured with a Chrome 120 cipher/extension set; this is intended to mimic the fingerprint, not an independently verified match
- **12 in-process builtins** — common recon commands avoid `fork`/`exec`
- **LOLBin routing** — commands routed through `systemd-run` / `script` / `nsenter`

### ERS-W (Windows)
- **8 defense-evasion techniques** — XOR obfuscation, same-length post-build binary scrubbing, sandbox detection, anti-debug, self-deletion
- **WSS over TLS** with rustls (pure Rust TLS) + Chrome 120 User-Agent
- **Built-in command set** including `persist`, `pe` (privilege escalation scan), and registry/network operations
- **Registry Run Key persistence** — copies to `%APPDATA%\WindowsUpdateSvc.exe`

---

## Evidence status

This repository mixes a working lab toolkit with design claims. Keep the two
separate when citing it:

- **Stealth ratings and audit tables** are author-run local checks. Tool
  versions, dates and lab configuration are not recorded, and there is no
  independent or statistical measurement. Treat them as design notes, not
  detection rates.
- **MITRE ATT&CK tables** are descriptive mappings, not an evaluation of
  effectiveness.
- **The AI layer is read-only.** Sanitized telemetry, a strict schema and an
  offline evaluation scaffold are implemented and tested. No real dataset,
  reviewed labels or measured classifier accuracy exists yet.
- **Defensive log comparison is available offline.** `analysis.detection_compare`
  matches reviewed lab windows to sanitized defender alerts and reports
  detections, misses, false-alarm windows, latency and unmatched alert
  candidates. It does not collect logs or control the toolkit; no measured
  results exist until reviewed lab data is supplied.
- The historical report's original numerical scores are **not** adopted as
  validated results (see [`reports/README.md`](./reports/README.md)).

The evidence standard for any future performance claim is: recorded
configuration, fixed seeds, code/data hashes, group-held-out splits and a
reproducible command. Anything short of that is labelled a hypothesis or a
self-assessment.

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
and the current research status, including the defensive detection comparison
input format and report command.

---

## Companion Project

| Repository | Description |
|---|---|
| [**stealth-privesc**](https://github.com/Un-9oon/stealth-privesc) | Stealth Privilege Escalation Scanner — Linux (SPES) + Windows (SPES-W) |

---

## MITRE ATT&CK Coverage

13 mapped sub-techniques across Defense Evasion, Execution, Command & Control,
Persistence and Discovery tactics. The per-tool tables document the mapping;
they do not measure technique effectiveness.

---

## Lab Environment

Built and tested in:
- **Attacker:** Kali Linux (host)
- **Victim:** Ubuntu VM / Windows VM (VirtualBox)
- **Network:** NAT + host-only adapter

## License

Released under the [MIT License](./LICENSE). The toolkit is intended for
authorized security testing and controlled-lab research only; see
[`SECURITY.md`](./SECURITY.md) for responsible-use and disclosure policy.
