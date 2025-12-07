# Phase 1 - Quick Setup Guide for Open Source Tools

## What's Included

This setup integrates **simple-to-use** Phase 1 open-source tools from the PDF:

### ✅ Tools We're Using (Python-based, easy to integrate):

1. **YARA Rules** - Community-driven malware signatures
   - Source: https://github.com/Yara-Rules/rules
   - 1000+ detection rules across multiple categories

2. **Simple ML Detector** - Random Forest classifier
   - Source: https://github.com/Kunal-Attri/Malware-Detection-ML-Model
   - Flask API, Streamlit GUI, pefile integration

3. **Deep Malware Detection** - Neural networks (PyTorch)
   - Source: https://github.com/jaketae/deep-malware-detection
   - MalConv, GRU-CNN, 91-94% accuracy

4. **MDAML** - VirusTotal + ML hybrid
   - Source: https://github.com/0xfke/Malware-Detection-and-Analysis-using-Machine-Learning
   - 99% precision, dual detection layers

5. **pefile** - PE file analysis (already integrated)
6. **VirusTotal API** - Cloud reputation checking
7. **audittrail** - Tamper-proof logging

### ❌ Skipped (Too Complex):
- DRAKVUF Sandbox (requires hypervisor)
- Volatility 3 (complex memory analysis)
- LiME (kernel module compilation)
- Sandboxie Plus (C++ Windows project)

---

## Quick Start (5 minutes)

### Step 1: Install Prerequisites

```bash
# Ensure you have Python 3.8+
python --version

# Ensure you have git
git --version
```

### Step 2: Run Setup Script

```bash
cd Phase1-Detection
python scripts/setup_phase1_tools.py
```

This will:
- ✓ Clone YARA Rules repository (1000+ rules)
- ✓ Download 3 ML malware detectors
- ✓ Install Python packages (yara-python, vt-py, etc.)
- ✓ Create directory structure

**Time:** ~3-5 minutes depending on network speed

### Step 3: Configure (Optional)

Edit `config.json` to add your VirusTotal API key:

```json
{
  "phase1_config": {
    "virustotal": {
      "enabled": true,
      "api_key": "YOUR_API_KEY_HERE"  // Get free key from virustotal.com
    }
  }
}
```

### Step 4: Test It!

```bash
# Scan a file with integrated detector
python scripts/integrated_detector.py --file C:\Windows\System32\notepad.exe

# Scan and save JSON report
python scripts/integrated_detector.py --file suspicious.exe --format json --output report.json

# Verbose mode
python scripts/integrated_detector.py --file malware.dll --verbose
```

---

## What Each Tool Does

### 1. YARA Rules Scanner

**What it scans for:**
- Malware families (Zeus, Emotet, Ransomware, etc.)
- Anti-debug/Anti-VM techniques
- Packer detection (UPX, ASPack, etc.)
- Cryptographic constants
- Exploit kits
- Webshells
- Mobile malware

**How it works:**
- Pattern matching against 1000+ community rules
- Categories: malware, antidebug_antivm, crypto, packer, webshell
- Fast signature-based detection

**Example output:**
```
YARA SCAN:
  Matches: 3
  Categories: malware, packer
    - Win32.Trojan.Generic (malware)
    - UPX_Packed (packer)
```

### 2. Advanced PE Analysis

**What it checks:**
- **Section entropy** - High entropy = possible packing
- **Suspicious imports** - VirtualAlloc, WriteProcessMemory, etc.
- **Security features** - ASLR, DEP, SEH, CFG
- **Missing imports** - PE with no imports is suspicious
- **Section names** - Unusual names or characteristics

**Scoring system:**
- 0-29: Low risk
- 30-59: Medium risk
- 60-100: High risk

**Example output:**
```
PE ANALYSIS:
  Suspicious Score: 75/100
  Threat Level: HIGH
  Threats Found: 3
    [HIGH] Dangerous API Imports (12 found)
    [MEDIUM] High entropy sections (.text: 7.8)
    [LOW] Missing Security Features (ASLR, DEP)
```

### 3. VirusTotal Integration

**What it does:**
- Checks file hash against 70+ antivirus engines
- Shows detection rate and vendor consensus
- Requires free API key (4 requests/minute)

**Example output:**
```
VIRUSTOTAL:
  Detection Rate: 45/70
  Malicious: 45
  Suspicious: 5
```

---

## Directory Structure After Setup

```
Phase1-Detection/
├── downloads/                          # Downloaded tools
│   ├── Malware-Detection-ML-Model/    # Simple ML detector
│   ├── deep-malware-detection/        # Deep learning detector
│   └── MDAML/                          # VirusTotal + ML
├── yara-rules/
│   └── yara-rules-repo/               # 1000+ YARA rules
│       ├── malware/
│       ├── antidebug_antivm/
│       ├── crypto/
│       ├── packer/
│       └── webshell/
├── scripts/
│   ├── setup_phase1_tools.py          # Setup script
│   ├── integrated_detector.py         # Main detector
│   └── malware_detector.py            # Original detector
├── config.json                         # Configuration
└── SETUP_GUIDE.md                      # This file
```

---

## Usage Examples

### Example 1: Quick Scan

```bash
python scripts/integrated_detector.py --file suspicious.exe
```

**Output:**
```
================================================================================
INTEGRATED MALWARE DETECTION REPORT
================================================================================
File: suspicious.exe
Size: 245,760 bytes

VERDICT: ⚠️  MALWARE DETECTED
RISK LEVEL: HIGH
================================================================================

THREAT INDICATORS:
  • YARA rules matched
  • High PE suspicion score (85)
  • VirusTotal: 23 detections

YARA SCAN:
  Matches: 5
  Categories: malware, packer
    - Win32.Trojan.Agent
    - UPX_Packed

PE ANALYSIS:
  Suspicious Score: 85/100
  Threat Level: HIGH
  Threats Found: 4
```

### Example 2: Batch Scanning

Create a batch script `scan_directory.bat`:

```batch
@echo off
for %%f in (*.exe) do (
    echo Scanning %%f...
    python scripts\integrated_detector.py --file "%%f" --format json --output "reports\%%~nf.json"
)
```

### Example 3: JSON Output for Automation

```bash
python scripts/integrated_detector.py --file malware.exe --format json --output results.json
```

Parse with Python:
```python
import json

with open('results.json') as f:
    data = json.load(f)

if data['malware_detected']:
    print(f"ALERT: {data['file_name']} is malicious!")
    print(f"Risk: {data['risk_level']}")
    print(f"Threats: {', '.join(data['threat_indicators'])}")
```

---

## Performance

### Speed
- **YARA scan:** ~1-5 seconds (depends on rule count)
- **PE analysis:** <1 second
- **VirusTotal:** 1-3 seconds (API call)
- **Total:** ~5-10 seconds per file

### Accuracy (from PDF research)
- **YARA rules:** High (depends on rule quality)
- **PE analysis:** Heuristic-based, good for unknown threats
- **VirusTotal:** 95%+ (consensus of 70+ engines)
- **Combined:** Best results with all three

---

## Troubleshooting

### Issue 1: "Git not found"
```bash
# Install git:
# Windows: Download from git-scm.com
# Linux: sudo apt-get install git
```

### Issue 2: "YARA rules not found"
```bash
# Run setup script
python scripts/setup_phase1_tools.py

# Or manually clone
cd Phase1-Detection/yara-rules
git clone https://github.com/Yara-Rules/rules yara-rules-repo
```

### Issue 3: "yara-python not installed"
```bash
pip install yara-python
```

### Issue 4: "VirusTotal no API key"
- Get free key from https://www.virustotal.com/
- Add to `config.json` under `virustotal.api_key`

### Issue 5: "PE analysis shows 'not_pe_file'"
- This is normal for non-PE files (images, documents, etc.)
- PE analysis only works on Windows executables (.exe, .dll, .sys)

---

## Next Steps

### 1. Train ML Models (Advanced)

The downloaded ML detectors need training:

```bash
cd downloads/Malware-Detection-ML-Model
pip install -r requirements.txt
# Follow their README for training instructions
```

### 2. Expand YARA Rules

Add custom rules to `yara-rules/custom/`:

```yara
rule MyCustomRule
{
    strings:
        $string1 = "malicious_pattern" ascii
        $string2 = { E8 00 00 00 00 }  // Call instruction

    condition:
        $string1 or $string2
}
```

### 3. Integrate with CI/CD

Add to your build pipeline:

```yaml
# .github/workflows/security-scan.yml
- name: Scan binaries
  run: |
    python Phase1-Detection/scripts/integrated_detector.py \
      --file dist/myapp.exe \
      --format json \
      --output scan-results.json
```

### 4. Set Up Monitoring

Create a file watcher:

```python
import time
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

class MalwareScanner(FileSystemEventHandler):
    def on_created(self, event):
        if event.is_directory:
            return
        # Scan new files automatically
        os.system(f'python integrated_detector.py --file "{event.src_path}"')

observer = Observer()
observer.schedule(MalwareScanner(), path='./downloads', recursive=True)
observer.start()
```

---

## Comparison with Commercial Tools

| Feature | Our Setup | Commercial AV | Enterprise EDR |
|---------|-----------|---------------|----------------|
| Cost | FREE | $30-50/year | $50-100/endpoint/year |
| YARA Rules | ✓ 1000+ | ✓ Proprietary | ✓ Advanced |
| PE Analysis | ✓ Heuristic | ✓ Advanced | ✓ Behavioral |
| Cloud Reputation | ✓ VirusTotal | ✓ Proprietary | ✓ Threat Intel |
| ML Detection | ⚠ Basic | ✓ Advanced | ✓ AI-powered |
| Memory Analysis | ✗ | ⚠ Limited | ✓ Full |
| Sandboxing | ✗ | ⚠ Limited | ✓ Full |
| Support | Community | Email | 24/7 Phone |

**Our setup is great for:**
- ✓ Learning and research
- ✓ Secondary scanning layer
- ✓ Custom detection rules
- ✓ Malware analysis lab
- ✓ Budget-conscious environments

**Use commercial tools for:**
- Production enterprise environments
- Real-time protection
- Advanced behavioral analysis
- Compliance requirements

---

## References

All tools are from the PDF: "Open Source Forensic Tracing and Malware Detection Tools"

- YARA Rules: https://github.com/Yara-Rules/rules
- pefile: https://github.com/erocarrera/pefile
- VirusTotal: https://www.virustotal.com/
- ML Detectors: See OPENSOURCE_PROJECTS_BY_PHASE.md

---

## Support

For issues:
1. Check this guide
2. Review tool-specific README files in `downloads/`
3. Check GitHub issues for each project
4. Review PDF documentation

**Remember:** These are research/educational tools. For production use, combine with commercial solutions.
