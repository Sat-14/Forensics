# ZIWIZ Phase 4 - Forensic Reporting & Case Management

Phase 4 provides comprehensive forensic reporting, case management, evidence packaging, and chain of custody tracking. It integrates results from Phases 1-3 (Detection, Metadata Extraction, Path Reconstruction) into professional, court-admissible reports.

## Overview

Phase 4 implements:
- **Case Management** - Multi-case tracking with evidence inventory
- **Chain of Custody** - Blockchain-based tamper-proof audit trails
- **Hash Calculation** - Multi-algorithm integrity verification
- **Evidence Packaging** - Forensically sound ZIP packaging with AES-256 encryption
- **Report Generation** - Professional HTML/PDF/Markdown reports
- **Unified Reporting** - Integration of all 4 phases into comprehensive reports

## Modules

### 1. Case Manager (`case_manager.py`)

SQLite-based case management system for tracking forensic investigations.

**Features:**
- Multi-case support with unique case IDs
- Evidence inventory with hash tracking
- Task management and assignment
- Case notes and status tracking
- JSON export for integration

**Usage:**
```python
from case_manager import CaseManager

# Create case manager
manager = CaseManager()

# Create new case
case_id = manager.create_case(
    case_number="CASE-2024-001",
    case_name="Ransomware Investigation",
    description="Investigation of ransomware attack",
    examiner="John Doe",
    priority="HIGH"
)

# Add evidence
evidence_id = manager.add_evidence(
    case_id=case_id,
    file_path="C:\\Evidence\\malware.exe",
    evidence_number="E001",
    collected_by="Jane Smith",
    hashes={'sha256': 'abc123...'}
)

# Add task
task_id = manager.add_task(
    case_id=case_id,
    task_name="Analyze malware",
    assigned_to="John Doe",
    priority="HIGH"
)

# Update case status
manager.update_case_status(case_id, "IN_PROGRESS")

# Export case data
manager.export_case_json(case_id, "case_report.json")
```

**Command Line:**
```bash
python case_manager.py
```

### 2. Hash Calculator (`hash_calculator.py`)

Multi-algorithm hash calculator supporting MD5, SHA1, SHA256, SHA512, CRC32.

**Features:**
- Multiple hash algorithms
- Batch processing
- Known-good/known-bad hash databases (NIST NSRL compatible)
- Hash verification
- CSV/JSON export

**Usage:**
```python
from hash_calculator import HashCalculator

# Create hash calculator
calc = HashCalculator()

# Calculate hashes for single file
hashes = calc.calculate_file_hashes(
    "C:\\Evidence\\malware.exe",
    algorithms=['md5', 'sha1', 'sha256']
)
print(f"SHA-256: {hashes['sha256']}")

# Batch process directory
results = calc.batch_process_directory("C:\\Evidence")

# Load known-bad hashes
calc.load_known_hashes("known_malware.txt", category='bad')

# Check against known hashes
status = calc.check_known_hash(hashes['sha256'])
print(f"Hash status: {status}")  # 'good', 'bad', or 'unknown'

# Export results
calc.export_to_csv(results, "hash_results.csv")
```

**Command Line:**
```bash
python hash_calculator.py C:\Evidence\malware.exe
python hash_calculator.py --batch C:\Evidence --output hashes.csv
```

### 3. Chain of Custody (`chain_of_custody.py`)

Blockchain-based chain of custody tracking for tamper-proof evidence audit trails.

**Features:**
- Blockchain implementation with SHA-256 hash chains
- Evidence state management (9 states)
- Check-in/check-out tracking
- Tamper detection
- Immutable audit trail

**Usage:**
```python
from chain_of_custody import ChainOfCustody

# Create chain of custody tracker
coc = ChainOfCustody()

# Initialize evidence
evidence_id = coc.initialize_evidence(
    evidence_number="E001",
    description="Malware executable",
    collected_by="Jane Smith",
    file_hash="abc123..."
)

# Collect evidence
coc.collect_evidence(evidence_id, "Jane Smith", "HQ Evidence Room")

# Check in to evidence locker
coc.checkin_evidence(evidence_id, "Bob Jones", "Evidence Vault A")

# Check out for analysis
coc.checkout_evidence(evidence_id, "John Doe", "Forensic Lab 1")

# Analyze evidence
coc.analyze_evidence(evidence_id, "John Doe", {
    'tool': 'YARA',
    'findings': 'Ransomware detected'
})

# Verify chain integrity
is_valid = coc.verify_chain()
print(f"Chain valid: {is_valid}")

# Export chain
coc.export_chain("chain_of_custody.json")
```

**Evidence States:**
- `INITIAL` - Evidence record created
- `COLLECTED` - Evidence collected from scene
- `CHECKEDIN` - Checked into evidence storage
- `CHECKEDOUT` - Checked out for analysis
- `ANALYZED` - Forensic analysis performed
- `STORED` - Long-term storage
- `DISPOSED` - Evidence disposed
- `DESTROYED` - Evidence destroyed
- `RELEASED` - Evidence released to owner

**Command Line:**
```bash
python chain_of_custody.py
```

### 4. Evidence Packager (`evidence_packager.py`)

Forensically sound evidence packaging with compression and encryption.

**Features:**
- ZIP compression with multiple files
- AES-256 encryption (optional)
- Embedded chain of custody
- Hash calculation for package verification
- MANIFEST.json with complete inventory
- README generation

**Usage:**
```python
from evidence_packager import EvidencePackager

# Create packager
packager = EvidencePackager(
    case_number="CASE-2024-001",
    examiner="John Doe",
    organization="ZIWIZ Forensics"
)

# Add files
packager.add_file(
    "C:\\Evidence\\malware.exe",
    evidence_number="E001",
    category="Malware",
    description="Ransomware executable"
)

packager.add_file(
    "C:\\Evidence\\config.json",
    evidence_number="E002",
    category="Configuration",
    description="Malware config file"
)

# Add directory (batch)
packager.add_directory("C:\\Evidence\\Logs", category="Logs")

# Embed chain of custody
packager.embed_chain_of_custody("chain_of_custody.json")

# Create encrypted package
packager.create_encrypted_package(
    "evidence_package.zip.enc",
    password="SecurePassword123!"
)

# Verify package
is_valid = packager.verify_package("evidence_package.zip.enc")

# Extract package
packager.extract_package(
    "evidence_package.zip.enc",
    "C:\\Extracted",
    password="SecurePassword123!"
)
```

**Command Line:**
```bash
# Create unencrypted package
python evidence_packager.py --case CASE-2024-001 --add malware.exe --output evidence.zip

# Create encrypted package
python evidence_packager.py --case CASE-2024-001 --add malware.exe --output evidence.zip.enc --encrypt --password MyPassword

# Verify package
python evidence_packager.py --verify evidence.zip

# Extract package
python evidence_packager.py --extract evidence.zip --output ./extracted
```

### 5. Report Generator (`report_generator.py`)

Professional forensic report generation in multiple formats (HTML, PDF, Markdown).

**Features:**
- HTML reports using Jinja2 templates
- PDF reports using ReportLab
- Markdown reports
- Multiple report types (Executive, Technical, Court-Admissible)
- Template customization
- IOC tracking and MITRE ATT&CK mapping

**Usage:**
```python
from report_generator import ReportGenerator

# Create report generator
report = ReportGenerator()

# Set case information
report.set_case_info(
    case_number="CASE-2024-001",
    case_name="Ransomware Investigation",
    examiner="John Doe",
    organization="ZIWIZ Forensics"
)

# Set executive summary
report.set_executive_summary(
    summary="Ransomware attack detected on November 1, 2024...",
    key_findings=[
        "Ransomware deployed via phishing email",
        "Data exfiltrated before encryption",
        "C2 communication detected"
    ],
    threat_level="HIGH",
    incident_type="Ransomware"
)

# Add technical findings
report.add_technical_finding(
    category="Malware Analysis",
    title="Ransomware Executable Identified",
    description="SHA-256 hash matches known ransomware variant",
    severity="HIGH"
)

# Add evidence
report.add_evidence_item(
    file_name="malware.exe",
    file_hash="abc123...",
    file_size=45234,
    collected_date="2024-11-01 12:15:00 UTC"
)

# Add IOCs
report.add_ioc(
    ioc_type="File Hash",
    value="abc123...",
    description="Ransomware SHA-256",
    confidence="HIGH"
)

# Add MITRE techniques
report.add_mitre_technique(
    technique_id="T1486",
    technique_name="Data Encrypted for Impact",
    tactic="Impact"
)

# Generate reports
report.generate_html_report("report.html")
report.generate_pdf_report("report.pdf")
report.generate_markdown_report("report.md")
report.export_to_json("report.json")
```

**Report Types:**
- `REPORT_EXECUTIVE` - Executive summary for management
- `REPORT_TECHNICAL` - Technical analysis for analysts
- `REPORT_COURT` - Court-admissible format
- `REPORT_IOC` - IOC-focused report

**Command Line:**
```bash
python report_generator.py
```

### 6. Unified Report Generator (`unified_report.py`)

Integrates all 4 phases (Detection, Metadata, Path Reconstruction, Reporting) into comprehensive reports.

**Features:**
- Phase 1 integration (YARA, PE, VirusTotal)
- Phase 2 integration (EXIF, Zone.Identifier, Browser)
- Phase 3 integration (MFT Timeline, Attack Chains)
- Automatic IOC extraction
- MITRE ATT&CK technique mapping
- Threat level analysis
- Multi-format export (HTML, PDF, Markdown, JSON)

**Usage:**
```python
from unified_report import UnifiedReportGenerator

# Create unified report generator
unified = UnifiedReportGenerator()

# Load phase results
unified.load_phase1_results("phase1_detection.json")
unified.load_phase2_results("phase2_metadata.json")
unified.load_phase3_results("phase3_timeline.json")

# Generate unified report
unified.generate_unified_report(
    case_number="CASE-2024-001",
    case_name="Ransomware Investigation",
    examiner="John Doe",
    organization="ZIWIZ Forensics",
    output_formats=['html', 'pdf', 'md', 'json']
)
```

**Auto-Extraction:**
- **IOCs**: Extracted from YARA matches, PE imports, URLs, browser history
- **Timeline**: Merged from MFT, registry, attack chains
- **MITRE Techniques**: Mapped from malware behavior and attack patterns
- **Threat Level**: Calculated from severity indicators

**Command Line:**
```bash
python unified_report.py
```

## Installation

### Requirements

Install Python dependencies:

```bash
pip install -r requirements.txt
```

**Required packages:**
- `jinja2>=3.1.0` - HTML template rendering
- `reportlab>=4.0.0` - PDF generation
- `cryptography>=41.0.0` - AES encryption
- `pandas>=2.0.0` - Data manipulation
- `stix2>=3.0.0` - Threat intelligence format
- `mitreattack-python>=3.0.0` - MITRE ATT&CK framework

## Directory Structure

```
Phase4-Reporting/
├── scripts/
│   ├── case_manager.py           # Case management system
│   ├── hash_calculator.py         # Hash calculation
│   ├── chain_of_custody.py        # Chain of custody tracking
│   ├── evidence_packager.py       # Evidence packaging
│   ├── report_generator.py        # Report generation
│   └── unified_report.py          # Unified reporting
├── templates/
│   ├── executive_report.html      # Executive summary template
│   ├── technical_report.html      # Technical report template
│   └── court_report.html          # Court-admissible template
├── output/
│   ├── reports/                   # Generated reports
│   ├── packages/                  # Evidence packages
│   └── exports/                   # JSON exports
├── test_samples/
│   └── test_data/                 # Test files
├── requirements.txt               # Python dependencies
├── PHASE4_ANALYSIS.md            # Tool analysis from PDF
└── README.md                      # This file
```

## Workflow Example

### Complete Forensic Investigation

```python
# 1. Create case
from case_manager import CaseManager
manager = CaseManager()
case_id = manager.create_case(
    case_number="CASE-2024-001",
    case_name="Ransomware Investigation",
    examiner="John Doe"
)

# 2. Calculate evidence hashes
from hash_calculator import HashCalculator
calc = HashCalculator()
hashes = calc.calculate_file_hashes("malware.exe")

# 3. Add evidence to case
manager.add_evidence(
    case_id=case_id,
    file_path="malware.exe",
    evidence_number="E001",
    hashes=hashes
)

# 4. Track chain of custody
from chain_of_custody import ChainOfCustody
coc = ChainOfCustody()
evidence_id = coc.initialize_evidence("E001", "Malware executable", "Jane Smith", hashes['sha256'])
coc.collect_evidence(evidence_id, "Jane Smith", "Evidence Room")
coc.analyze_evidence(evidence_id, "John Doe", {'findings': 'Ransomware detected'})

# 5. Package evidence
from evidence_packager import EvidencePackager
packager = EvidencePackager(case_number="CASE-2024-001", examiner="John Doe")
packager.add_file("malware.exe", evidence_number="E001")
packager.embed_chain_of_custody("coc.json")
packager.create_encrypted_package("evidence.zip.enc", password="SecurePass123")

# 6. Generate unified report
from unified_report import UnifiedReportGenerator
unified = UnifiedReportGenerator()
unified.load_phase1_results("phase1_detection.json")
unified.load_phase2_results("phase2_metadata.json")
unified.load_phase3_results("phase3_timeline.json")
unified.generate_unified_report(
    case_number="CASE-2024-001",
    case_name="Ransomware Investigation",
    examiner="John Doe",
    output_formats=['html', 'pdf', 'json']
)
```

## Integration with Phases 1-3

### Phase 1 - Detection
Unified reporting extracts:
- YARA rule matches as IOCs
- PE suspicious imports as indicators
- VirusTotal detections

### Phase 2 - Metadata Extraction
Unified reporting extracts:
- Zone.Identifier URLs as IOCs
- Browser history suspicious URLs
- EXIF metadata for timeline

### Phase 3 - Path Reconstruction
Unified reporting extracts:
- MFT timeline events
- Registry timeline events
- Attack chain sequences
- MITRE ATT&CK technique mappings

## Report Outputs

### HTML Report
- Professional web-based report
- CSS styling for readability
- Interactive tables
- Evidence photos/screenshots

### PDF Report
- Court-admissible format
- Professional layout using ReportLab
- Tables, charts, and images
- Page numbers and headers

### Markdown Report
- GitHub-compatible markdown
- Easy to version control
- Tables and code blocks
- Links to evidence files

### JSON Export
- Machine-readable format
- STIX 2.1 compatible (optional)
- Integration with SIEM/SOAR
- Data analysis and correlation

## Testing

Run module tests:

```bash
# Test case manager
python scripts/case_manager.py

# Test hash calculator
python scripts/hash_calculator.py

# Test chain of custody
python scripts/chain_of_custody.py

# Test evidence packager
python scripts/evidence_packager.py

# Test report generator
python scripts/report_generator.py

# Test unified report
python scripts/unified_report.py
```

## Security Considerations

### Encryption
- AES-256-CBC encryption for evidence packages
- PBKDF2 key derivation (100,000 iterations)
- Secure random IV generation
- PKCS7 padding

### Chain of Custody
- SHA-256 blockchain for tamper detection
- Immutable audit trail
- Cryptographic verification
- Timestamped entries

### Hash Verification
- Multiple hash algorithms (MD5, SHA-1, SHA-256, SHA-512)
- CRC32 for quick verification
- Known-good/known-bad hash databases
- Continuous integrity monitoring

## Court Admissibility

Phase 4 reports are designed to meet court admissibility requirements:

1. **Chain of Custody**: Complete audit trail of evidence handling
2. **Hash Verification**: Cryptographic proof of integrity
3. **Tool Documentation**: All tools and versions documented
4. **Methodology**: Clear description of forensic procedures
5. **Timestamps**: All actions timestamped (UTC)
6. **Examiner Attribution**: All actions attributed to examiner
7. **Tamper Detection**: Blockchain verification of audit trail
8. **Evidence Packaging**: Forensically sound packaging standards

## MITRE ATT&CK Mapping

Unified reporting automatically maps findings to MITRE ATT&CK techniques:

- **T1486** - Data Encrypted for Impact (Ransomware)
- **T1056.001** - Keylogging
- **T1003** - OS Credential Dumping
- **T1566.001** - Spearphishing Attachment
- **T1204.002** - User Execution: Malicious File
- **T1547.001** - Registry Run Keys / Startup Folder

## License

ZIWIZ Forensic Framework - Educational/Research Use

## Author

ZIWIZ Forensics Development Team

## Version

Phase 4 - Version 1.0 (November 2024)
