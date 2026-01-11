# MutexMap

![Release](https://img.shields.io/github/v/release/ShinuToki/mutexmap-rs?color=brightgreen)
![License](https://img.shields.io/badge/license-MIT-blue.svg)
![Rust](https://img.shields.io/badge/rust-stable-orange.svg)

Windows DFIR CLI tool for enumerating kernel synchronization objects (Mutexes & Semaphores) with YARA-based threat detection.

MutexMap scans the Windows Object Manager namespace to enumerate Mutant (Mutex) and Semaphore objects, then applies YARA rules to detect known malware IOCs.

> **Why enumerate Mutexes?** Malware often creates named mutexes to ensure only one instance is running at a time (e.g., `Global\WannaCry`). Unlike processes, these objects can persist or be created by injected code, making them valuable indicators for detecting implants, RATs, and ransomware.

[![asciicast](https://asciinema.org/a/hNGr7XXKb3L4gCHa.svg)](https://asciinema.org/a/hNGr7XXKb3L4gCHa)

## Features

- **Kernel Object Enumeration** - Scans `\BaseNamedObjects` and session-specific directories
- **YARA Detection** - Built-in rules for 20+ malware families (RATs, ransomware, stealers)
- **Allowlist Filtering** - Reduce noise from known legitimate applications
- **Smart Export** - Dump analyzed results to JSON/CSV with detection verdicts
- **Single Binary** - No dependencies, portable executable

## Installation

### Download Pre-built Binary

Download the latest `mutexmap.exe` from the [Releases](https://github.com/ShinuToki/mutexmap-rs/releases) page.

### Build from Source

```powershell
git clone https://github.com/ShinuToki/mutexmap-rs.git
cd mutexmap-rs
cargo build --release

```

The binary will be at `target/release/mutexmap.exe`.

## Usage

> **Note:** Run as Administrator for full access to kernel objects.

### Scan for Threats

```powershell
# Scan and show only suspicious/critical detections (default)
mutexmap scan

# Scan and show ALL objects (verbose)
mutexmap scan --verbose

# Scan with custom YARA rules
mutexmap scan --rules custom_rules.yar

# Scan without built-in filters (show raw kernel objects)
mutexmap scan --no-defaults

```

### Export Results

The `dump` command runs the scan logic and saves the output. It respects filters and YARA rules.

```powershell
# Export analyzed results to JSON (includes detection verdicts)
mutexmap dump --format json --output results.json --rules custom.yar

# Export raw csv (no filters, no rules)
mutexmap dump --format csv --output raw_dump.csv --no-defaults

# Pipe to stdout
mutexmap dump --format json | jq .

```

### Lookup a Specific Name

Check a specific name against the Allowlist and YARA rules. Useful for debugging.

```powershell
# Check status (Clean, Suspicious, or Allowlisted)
mutexmap lookup "SuspiciousMutexName"

# Force check ignoring allowlist
mutexmap lookup "Steam_Input_Mutex" --no-defaults

```

## Allowlist Configuration

MutexMap includes built-in filters for common noise (NVIDIA, Steam, Windows internals). You can extend these with a custom allowlist.

### Using a Custom Allowlist

```powershell
# Copy the sample file
cp allowlist.example.json allowlist.json

# Run scan with custom list
mutexmap scan --allowlist allowlist.json

```

### Allowlist Format

See [`allowlist.example.json`](allowlist.example.json) for a complete example:

```json
{
  "exact_matches": ["MyAppMutex", "Global\\SafeMutex"],
  "prefixes": ["Steam_", "NvApp"],
  "suffixes": ["!Connected"],
  "contains": ["Chrome", "Firefox", "_Perf_Library_"]
}
```

| Field           | Description                       |
| --------------- | --------------------------------- |
| `exact_matches` | Names that must match exactly     |
| `prefixes`      | Names starting with these strings |
| `suffixes`      | Names ending with these strings   |
| `contains`      | Names containing these substrings |

## Custom YARA Rules

Create your own YARA rules file to detect specific threats:

```yara
rule My_Custom_Malware {
    meta:
        description = "Custom detection rule"
        severity = "critical"
    strings:
        $mutex = "Evil_Mutex_Name" nocase
    condition:
        $mutex
}

```

## Output Example

```text
+-----------+------------------------------------------+------------+---------------------------+
| TYPE      | NAME                                     | STATUS     | RULE MATCHED              |
+-----------+------------------------------------------+------------+---------------------------+
| Mutant    | Log.NVIDIA Overlay.exe.log{C40CFCD4...   | SUSPICIOUS | Demo_Infection_Simulation |
| Mutant    | SteamWebHelper_GPUProcPIDStream_mutex... | SUSPICIOUS | Demo_Infection_Simulation |
| Semaphore | STEAM_DIPC_CONSUME                       | SUSPICIOUS | Demo_Infection_Simulation |
+-----------+------------------------------------------+------------+---------------------------+

```

## Built-in Detection Rules

MutexMap includes YARA rules for detecting:

| Category       | Malware Families                                                       |
| -------------- | ---------------------------------------------------------------------- |
| **RATs**       | DarkComet, XtremeRAT, njRAT, AsyncRAT, Remcos, PlugX, Gh0st, PoisonIvy |
| **Ransomware** | WannaCry, Petya/NotPetya                                               |
| **Trojans**    | Emotet, Qakbot, TrickBot                                               |
| **Stealers**   | Agent Tesla, FormBook, RedLine, Raccoon, LokiBot                       |
| **Other**      | Cobalt Strike, Cryptocurrency Miners                                   |

## Requirements

- Windows 10/11 or Windows Server 2016+
- Administrator privileges (recommended for full enumeration)

## Disclaimer

This tool is for educational and DFIR purposes. While it includes rules for known malware, a "Clean" verdict does not guarantee the absence of threats. Always use in conjunction with other security tools.

## License

MIT License - see [LICENSE](LICENSE) for details.
