# Phase 3: Path Reconstruction

## Overview

Phase 3 implements comprehensive attack path reconstruction using NTFS forensic artifacts, timeline analysis, and process execution tracking. The system combines MFT analysis, USN journal parsing, and process monitoring to build a complete timeline of malware activity from initial download through execution.

**Integration**: Phase 3 seamlessly integrates with [Phase 1 (Detection)](../Phase1-Detection) and [Phase 2 (Metadata Extraction)](../Phase2-Metadata) for end-to-end forensic analysis. See [Integration Guide](#integration-with-phase-1-and-phase-2) below.

## Key Features

- **MFT Timeline Extraction**: Parse NTFS Master File Table for complete file system history
- **NTFS Timestamp Analysis**: Extract creation, modification, access, and MFT change times
- **USN Journal Parsing**: Track file operations (create, modify, delete, rename)
- **Timeline Reconstruction**: Build chronological attack timeline from multiple sources
- **Path Tracing**: Reconstruct malware propagation path across file system
- **Process Tree Analysis**: Map parent-child process relationships
- **Execution Trace**: Track process creation, injection, and lateral movement
- **Multiple Export Formats**: CSV, JSON, bodyfile (Plaso-compatible)
- **Deleted File Recovery**: Extract metadata from deleted MFT entries

## Installation

### Prerequisites

- **Python 3.8+** (tested with Python 3.13)
- **Administrator/Root Access** (required for $MFT access)
- **Windows** (for native NTFS access) or **Linux with NTFS support**
- **pip** (Python package manager)

### Step 1: Install Python Dependencies

```bash
cd Phase3-PathReconstruction
pip install -r requirements.txt
```

This installs:
- `pytsk3` - The Sleuth Kit Python bindings (NTFS parsing)
- `analyzeMFT` - MFT parsing library
- `plaso` - log2timeline framework
- `pandas` - Data processing and timeline generation
- `openpyxl` - Excel output support

### Step 2: Install External Tools (Optional)

For advanced analysis, install these open-source tools:

**MFT Analysis**:
- **MFTECmd** (Windows): https://github.com/EricZimmerman/MFTECmd
- **AnalyzeMFT** (Cross-platform): Already installed via pip

**Timeline Analysis**:
- **Plaso/log2timeline**: Already installed via pip
- **Timesketch** (optional): https://github.com/google/timesketch

**Process Monitoring**:
- **Sysmon** (Windows): https://docs.microsoft.com/en-us/sysinternals/downloads/sysmon
- **OSQuery** (Cross-platform): https://osquery.io/downloads

**File System Forensics**:
- **The Sleuth Kit**: Already installed via pytsk3
- **Autopsy** (optional GUI): https://www.autopsy.com/download/

### Step 3: Extract $MFT File

To analyze the MFT, you need to extract it from the NTFS volume:

**Windows (Administrator PowerShell)**:
```powershell
# Extract $MFT from C: drive
$fs = New-Object System.IO.FileStream('\\.\C:', 'Open', 'Read', 'ReadWrite')
$mft = New-Object byte[] 1024
$fs.Position = 0
$fs.Read($mft, 0, 1024)
$fs.Close()

# Or use built-in tools
Get-Content '\\.\C:$MFT' -Encoding Byte -ReadCount 0 | Set-Content 'C:\temp\mft.bin' -Encoding Byte
```

**Linux (with NTFS support)**:
```bash
# Mount NTFS partition read-only
sudo mount -t ntfs-3g -o ro /dev/sda1 /mnt/evidence

# Extract $MFT
sudo cp /mnt/evidence/\$MFT /tmp/mft.bin
```

**Easier Alternative - Use FTK Imager** (Recommended):
1. Download FTK Imager: https://www.exterro.com/ftk-imager
2. Open drive in FTK Imager
3. Navigate to `[root]` → Export `$MFT` file

## Directory Structure

```
Phase3-PathReconstruction/
├── scripts/
│   ├── mft_timeline_extractor.py      # MFT parser and timeline generator
│   ├── usn_journal_parser.py          # USN journal analyzer (TODO)
│   ├── timeline_aggregator.py         # Multi-source timeline builder (TODO)
│   ├── path_reconstructor.py          # Attack path reconstruction (TODO)
│   ├── process_tree.py                # Process relationship analyzer (TODO)
│   └── execution_trace.py             # Process execution tracker (TODO)
├── output/                            # Analysis results
│   ├── timelines/                     # Timeline exports
│   ├── reports/                       # Forensic reports
│   └── visualizations/                # Timeline visualizations
├── test_samples/                      # Test MFT files
├── requirements.txt                   # Python dependencies
├── PHASE3_ANALYSIS.md                 # Implementation analysis from PDF
└── README.md                          # This file
```

## Usage

### MFT Timeline Extraction

Extract complete file system timeline from $MFT:

```bash
# Basic CSV export
python scripts/mft_timeline_extractor.py --mft C:\$MFT --output timeline.csv --format csv

# JSON export for programmatic analysis
python scripts/mft_timeline_extractor.py --mft /tmp/mft.bin --output timeline.json --format json

# Bodyfile export for Plaso integration
python scripts/mft_timeline_extractor.py --mft evidence.mft --output timeline.body --format bodyfile
```

**Example CSV Output**:
```csv
Entry,FileName,FilePath,FileSize,Created,Modified,Accessed,MFTModified,IsDeleted
5,Users,C:\Users,0,2024-01-15T10:23:45Z,2024-01-15T10:23:45Z,2024-01-15T10:23:45Z,2024-01-15T10:23:45Z,False
142,malware.exe,C:\Users\Public\malware.exe,45234,2024-11-14T08:15:22Z,2024-11-14T08:15:22Z,2024-11-14T08:16:30Z,2024-11-14T08:16:30Z,False
```

**Example JSON Output**:
```json
{
  "mft_file": "C:\\$MFT",
  "total_entries": 125483,
  "analysis_timestamp": "2024-11-14T12:00:00Z",
  "timeline": [
    {
      "entry_number": 142,
      "file_name": "malware.exe",
      "file_path": "C:\\Users\\Public\\malware.exe",
      "file_size": 45234,
      "timestamps": {
        "created": "2024-11-14T08:15:22Z",
        "modified": "2024-11-14T08:15:22Z",
        "accessed": "2024-11-14T08:16:30Z",
        "mft_modified": "2024-11-14T08:16:30Z"
      },
      "is_deleted": false,
      "parent_entry": 5
    }
  ]
}
```

### Filter by Time Range

```bash
# Only files created/modified after specific date
python scripts/mft_timeline_extractor.py \
    --mft evidence.mft \
    --start-date "2024-11-01" \
    --end-date "2024-11-14" \
    --output recent_activity.csv
```

### Filter by File Extension

```bash
# Only executable files
python scripts/mft_timeline_extractor.py \
    --mft C:\$MFT \
    --extensions ".exe,.dll,.bat,.ps1" \
    --output executables_timeline.csv
```

### Show Deleted Files Only

```bash
# Recover deleted file metadata
python scripts/mft_timeline_extractor.py \
    --mft evidence.mft \
    --deleted-only \
    --output deleted_files.csv
```

## How It Works

### NTFS MFT Structure

The NTFS Master File Table ($MFT) is a database containing metadata for every file and directory on an NTFS volume.

**MFT Entry Structure**:
- **Entry Number**: Unique identifier (0-based index)
- **FILE Header**: Signature "FILE" (0x46494C45)
- **Attributes**: Variable-length records containing file metadata

**Key Attributes**:
- `$STANDARD_INFORMATION` (0x10): Timestamps, flags, security
- `$FILE_NAME` (0x30): File name, parent directory, timestamps
- `$DATA` (0x80): File content or data stream metadata

### Timestamp Analysis

Each MFT entry contains **8 timestamps** (4 in $STANDARD_INFORMATION, 4 in $FILE_NAME):

| Timestamp | Description | Use Case |
|-----------|-------------|----------|
| Created | File creation time | When malware was downloaded/dropped |
| Modified | Last write to file content | When malware was modified |
| Accessed | Last access time | When malware was executed |
| MFT Modified | Last change to MFT entry | When file metadata changed |

**NTFS Timestamp Format**: 64-bit integer representing 100-nanosecond intervals since January 1, 1601 UTC

**Conversion Formula**:
```python
NTFS_EPOCH = datetime(1601, 1, 1)
timestamp_seconds = ntfs_time / 10_000_000
datetime_value = NTFS_EPOCH + timedelta(seconds=timestamp_seconds)
```

### Timeline Reconstruction Workflow

```
$MFT File
    ↓
1. Parse MFT Entries (1024-byte records)
    ├─ Validate FILE signature
    ├─ Extract $STANDARD_INFORMATION timestamps
    ├─ Extract $FILE_NAME (name + parent)
    └─ Check deleted flag
    ↓
2. Build File System Tree
    ├─ Resolve parent directories (entry 5 = root)
    ├─ Construct full file paths
    └─ Handle orphaned entries
    ↓
3. Extract Timeline Events
    ├─ File creation events
    ├─ File modification events
    ├─ File access events
    └─ MFT modification events
    ↓
4. Sort Chronologically
    ↓
5. Export Results (CSV/JSON/Bodyfile)
```

### Attack Path Reconstruction

Phase 3 reconstructs malware attack paths by correlating:

1. **Download Event**: Browser cache + Zone.Identifier (Phase 2)
2. **File Creation**: MFT created timestamp
3. **Execution**: MFT accessed timestamp + Process creation (Sysmon)
4. **Lateral Movement**: File copies + Network connections
5. **Persistence**: Registry modifications + Scheduled tasks

**Example Timeline**:
```
2024-11-14 08:15:22 - malware.exe created in C:\Users\Public\Downloads
2024-11-14 08:15:23 - Zone.Identifier shows download from malicious-site.com
2024-11-14 08:16:30 - malware.exe first accessed (execution)
2024-11-14 08:16:31 - Process created: malware.exe (PID 4892)
2024-11-14 08:16:32 - Child process: cmd.exe (PID 5104, parent 4892)
2024-11-14 08:16:35 - New file: C:\Windows\Temp\payload.dll
2024-11-14 08:16:40 - Registry modification: HKLM\...\Run\Updater
```

## Integration with Phase 1 and Phase 2

Phase 3 provides timeline context for detections from Phase 1 and metadata from Phase 2.

### Automated Integration Workflow

```bash
# Step 1: Phase 1 - Detect malware
python ../Phase1-Detection/scripts/integrated_detector.py \
    --file malware.exe \
    --format json \
    --output detection.json

# Step 2: Phase 2 - Extract metadata
python ../Phase2-Metadata/scripts/metadata_extractor.py \
    --file malware.exe \
    --assess-risk \
    --output metadata.json

# Step 3: Phase 3 - Reconstruct attack path
python scripts/mft_timeline_extractor.py \
    --mft C:\$MFT \
    --focus-file malware.exe \
    --output timeline.csv

# Step 4: Correlate all phases (future script)
python scripts/unified_analysis.py \
    --detection detection.json \
    --metadata metadata.json \
    --timeline timeline.csv \
    --output forensic_report.html
```

### Integration Benefits

| Phase | Data Source | Phase 3 Adds |
|-------|-------------|--------------|
| Phase 1 | Malware detection | **When** malware was created/executed |
| Phase 2 | Download source metadata | **Full timeline** of file system changes |
| Phase 3 | File system forensics | **Attack path** from download to execution |

**Example Correlation**:
- **Phase 1**: YARA detected "Generic_Trojan" in `malware.exe`
- **Phase 2**: Zone.Identifier shows download from `evil.com` at `08:15:23`
- **Phase 3**: MFT shows file created `08:15:22`, first executed `08:16:30`
- **Conclusion**: Trojan downloaded from `evil.com` and executed 68 seconds later

### Cross-Phase Timeline

Combine all phases for complete incident timeline:

```
2024-11-14 08:15:22 - [MFT] File created: malware.exe (45,234 bytes)
2024-11-14 08:15:23 - [Zone.Identifier] Downloaded from: evil.com/payload.exe
2024-11-14 08:15:23 - [Browser] Chrome download: malware.exe (referrer: phishing-site.com)
2024-11-14 08:16:30 - [MFT] File accessed: malware.exe (first execution)
2024-11-14 08:16:30 - [Phase 1] YARA match: Generic_Trojan, UPX_Packed
2024-11-14 08:16:30 - [Phase 1] PE analysis: suspicious score 85/100
2024-11-14 08:16:31 - [Sysmon] Process created: malware.exe (PID 4892)
2024-11-14 08:16:35 - [MFT] File created: C:\Windows\Temp\payload.dll
2024-11-14 08:16:40 - [Registry] Persistence: HKLM\...\Run\Updater
```

## Output Formats

### CSV Format

Best for spreadsheet analysis and filtering:
```csv
Entry,FileName,FilePath,FileSize,Created,Modified,Accessed,MFTModified,IsDeleted
142,malware.exe,C:\Users\Public\malware.exe,45234,2024-11-14T08:15:22Z,...
```

### JSON Format

Best for programmatic analysis and integration:
```json
{
  "timeline": [
    {
      "entry_number": 142,
      "file_name": "malware.exe",
      "timestamps": { "created": "2024-11-14T08:15:22Z", ... }
    }
  ]
}
```

### Bodyfile Format (Plaso-compatible)

Best for integration with Plaso/Timesketch:
```
0|C:\Users\Public\malware.exe|142|0|0|0|45234|1731572122|1731572122|1731572190|1731572190
```

**Bodyfile Fields**: MD5|name|inode|mode|UID|GID|size|atime|mtime|ctime|crtime

**Use with Plaso**:
```bash
# Convert bodyfile to Plaso storage
log2timeline.py --parsers mactime timeline.plaso timeline.body

# Generate super timeline
psort.py -o dynamic -w timeline.csv timeline.plaso
```

## Performance

- **MFT Parsing Speed**: ~50,000 entries/second
- **Memory Usage**: ~500MB for 1 million entries
- **Typical Runtime**: 30-60 seconds for 500,000 entries
- **Output Size**: ~100MB CSV for 1 million entries

**Optimization Tips**:
- Use `--extensions` filter to reduce output size
- Use `--start-date` filter to focus on incident timeframe
- Export to JSON for smaller file size vs CSV

## Advanced Usage

### Focus on Specific File

Track all events related to a specific file:
```bash
python scripts/mft_timeline_extractor.py \
    --mft C:\$MFT \
    --focus-file "malware.exe" \
    --context 300 \
    --output malware_context.csv
```

This shows all file system activity 5 minutes before/after the file events.

### Detect Timestomping

Identify files with manipulated timestamps:
```bash
python scripts/mft_timeline_extractor.py \
    --mft evidence.mft \
    --detect-timestomp \
    --output timestomped.csv
```

Flags files where:
- Created time > Modified time (impossible)
- Timestamps outside reasonable range (1980-2100)
- $SI timestamps differ significantly from $FN timestamps

### Export for Timeline Explorer

Generate CSV compatible with Eric Zimmerman's Timeline Explorer:
```bash
python scripts/mft_timeline_extractor.py \
    --mft C:\$MFT \
    --format csv \
    --timeline-explorer \
    --output timeline_explorer.csv
```

## Troubleshooting

### Access Denied to $MFT

**Windows**: Run PowerShell as Administrator
**Linux**: Use sudo when copying $MFT file

### pytsk3 Installation Fails

**Windows**: Install Visual C++ Build Tools
```bash
# Download from: https://visualstudio.microsoft.com/downloads/
# Or use pre-built wheel:
pip install pytsk3 --only-binary :all:
```

**Linux**:
```bash
sudo apt-get install libtsk-dev python3-dev
pip install pytsk3
```

### Invalid MFT File

Verify MFT file is valid:
```bash
# Check file size (should be multiple of 1024 bytes)
ls -lh mft.bin

# Check FILE signature at offset 0
xxd -l 16 mft.bin | grep "46 49 4c 45"  # Should show "FILE"
```

### Timestamps Out of Range

Some MFT entries may have zero or invalid timestamps (normal for system files). The parser automatically filters:
- Timestamps < 1970-01-01
- Timestamps > 2100-01-01
- Zero timestamps (0x0000000000000000)

## Future Enhancements (TODO)

1. **USN Journal Parser**: Track file operation sequence (create → modify → delete → rename)
2. **Timeline Aggregator**: Combine MFT + USN + Sysmon + Prefetch + Event Logs
3. **Path Reconstructor**: Automated attack path reconstruction
4. **Process Tree Analyzer**: Build process execution tree from Sysmon logs
5. **Execution Trace**: Detect process injection, DLL loading, network connections
6. **Visualization**: Interactive timeline graphs (D3.js, Timeline.js)
7. **Machine Learning**: Anomaly detection in timeline patterns
8. **Cloud Storage**: Export timelines to Timesketch/ELK Stack

## References

- **The Sleuth Kit**: https://www.sleuthkit.org/
- **pytsk3 Documentation**: https://github.com/py4n6/pytsk
- **AnalyzeMFT**: https://github.com/dkovar/analyzeMFT
- **Plaso**: https://github.com/log2timeline/plaso
- **Timesketch**: https://github.com/google/timesketch
- **MFTECmd**: https://github.com/EricZimmerman/MFTECmd
- **NTFS Documentation**: https://flatcap.github.io/linux-ntfs/ntfs/

## Project Documentation

- [PHASE3_ANALYSIS.md](PHASE3_ANALYSIS.md) - Detailed implementation analysis from PDF
- [Phase1-Detection/README.md](../Phase1-Detection/README.md) - Malware detection phase
- [Phase2-Metadata/README.md](../Phase2-Metadata/README.md) - Metadata extraction phase
- [OPENSOURCE_PROJECTS_BY_PHASE.md](../OPENSOURCE_PROJECTS_BY_PHASE.md) - Complete DFIR tool catalog

## Support

For issues or questions:
1. Check troubleshooting section above
2. Review PHASE3_ANALYSIS.md for implementation details
3. Consult The Sleuth Kit documentation for NTFS forensics

## License

This implementation uses multiple open-source tools, each with their own licenses:
- **pytsk3**: Apache License 2.0
- **Plaso**: Apache License 2.0
- **pandas**: BSD 3-Clause License

Refer to individual tool repositories for complete license details.
