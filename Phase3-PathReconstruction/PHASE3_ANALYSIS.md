# Phase 3: Path Reconstruction - Analysis & Implementation Plan

**Status**: Ready for Implementation
**Date**: 2025-11-14

---

## PDF Analysis Summary

Based on the "Open Source Forensic Tracing and Malware Detection Tools" PDF, Phase 3 focuses on:

### **Core Objective**
Reconstruct the attack path and timeline of malware infections using file system artifacts, process monitoring, and timeline correlation.

---

## Must-Have Tools Identified

### 1. **NTFS MFT Analysis**

#### MFTECmd (Eric Zimmerman)
- **Purpose**: Parse $MFT files for file metadata
- **Features**:
  - Processes $MFT, $J (USN Journal), $LogFile, $Boot, $SDS
  - Multiple output formats (CSV, JSON, XML, Excel, bodyfile)
  - $STANDARD_INFO and $FILE_NAME timestamps
  - VSS processing support
  - SHA-1 deduplication
- **Status**: Actively maintained by SANS Institute
- **GitHub**: https://github.com/EricZimmerman/MFTECmd

#### AnalyzeMFT
- **Purpose**: Transform MFT binary data to human-readable formats
- **Features**:
  - Handles active and deleted entries
  - Multiple export formats
  - Hash computation (MD5, SHA256, SHA512, CRC32)
  - Multiprocessing support
  - Timeline generation
- **Status**: Actively maintained (v3.0.6.7)
- **GitHub**: https://github.com/rowingdude/analyzeMFT

#### NTFSTool
- **Purpose**: Comprehensive NTFS forensics
- **Features**:
  - MFT record details
  - Bitlocker decryption
  - EFS key export/decryption
  - USN journal parsing
  - VSS listing
  - Deleted file search/extraction
- **GitHub**: https://github.com/thewhiteninja/ntfstool

---

### 2. **Timeline Analysis**

#### Plaso (log2timeline)
- **Purpose**: Create forensic super timelines automatically
- **Features**:
  - Aggregates timestamped events from 100+ file formats
  - Parser presets (Android, Linux, macOS, Windows)
  - VSS processing
  - Bitlocker encrypted volume support
  - Multi-worker parallel processing
  - Timesketch integration
- **Status**: Actively maintained (version 20250522)
- **GitHub**: https://github.com/log2timeline/plaso

#### Timesketch (Google)
- **Purpose**: Collaborative timeline analysis
- **Features**:
  - Web-based platform
  - Full-text search across millions of events
  - Rich annotations and tagging
  - Chart and visualization capabilities
  - Plaso tag integration
  - Neo4j graph database support
  - Python API client
- **Status**: Actively maintained by Google
- **GitHub**: https://github.com/google/timesketch
- **Official**: https://timesketch.org

---

### 3. **Process Monitoring & Tracking**

#### Sysmon (System Monitor - Microsoft)
- **Purpose**: Monitor Windows system activity
- **Features**:
  - Process creation logging with full command line
  - File hash recording (SHA1, MD5, SHA256, IMPHASH)
  - Network connection monitoring
  - Driver/DLL loading detection
  - File creation time changes (timestomping detection)
  - Registry modifications
  - DNS query logging
- **Status**: Actively maintained by Microsoft
- **Official**: https://learn.microsoft.com/sysinternals/downloads/sysmon
- **Config**: https://github.com/SwiftOnSecurity/sysmon-config

#### OSQuery (Linux Foundation)
- **Purpose**: OS as relational database (SQL queries)
- **Features**:
  - Real-time system state queries
  - Process monitoring with parent-child relationships
  - Network connection tracking
  - File system monitoring and hashing
  - Cross-platform consistency
  - NTFS MFT analysis extension
- **Status**: Actively maintained by Linux Foundation
- **GitHub**: https://github.com/osquery/osquery
- **NTFS Extension**: https://github.com/trailofbits/osquery-extensions

---

### 4. **File System & Artifact Recovery**

#### The Sleuth Kit (TSK)
- **Purpose**: Low-level file system analysis
- **Features**:
  - File system analysis (NTFS, FAT, EXT, HFS+, etc.)
  - Timeline generation (fls, mactime tools)
  - Deleted file recovery
  - File metadata extraction
  - Body file format for timelines
  - Autopsy GUI integration
- **Status**: Actively maintained
- **GitHub**: https://github.com/sleuthkit/sleuthkit

#### Autopsy
- **Purpose**: Digital forensics platform with GUI
- **Features**:
  - GUI for Sleuth Kit
  - Timeline visualization
  - Keyword searching
  - Registry analysis
  - Multi-user case collaboration
  - Plugin architecture
- **Status**: Actively maintained
- **GitHub**: https://github.com/sleuthkit/autopsy

---

## Phase 3 Architecture Design

```
┌─────────────────────────────────────────────────────────────────┐
│                   INPUT: Phase 1 + Phase 2 Results              │
│           (Detected malware + Metadata + Download sources)      │
└────────────────────────┬────────────────────────────────────────┘
                         │
                         ↓
┌─────────────────────────────────────────────────────────────────┐
│               PHASE 3: PATH RECONSTRUCTION                       │
└─────────────────────────────────────────────────────────────────┘

    ┌──────────────┐      ┌──────────────┐      ┌──────────────┐
    │   MFT        │      │  Timeline    │      │  Process     │
    │  Analysis    │      │  Generation  │      │  Tracking    │
    └──────┬───────┘      └──────┬───────┘      └──────┬───────┘
           │                     │                      │
           ↓                     ↓                      ↓
    ┌──────────────────────────────────────────────────────────┐
    │            FILE SYSTEM TIMELINE EXTRACTOR                 │
    ├───────────────────────────────────────────────────────────┤
    │  • Parse $MFT for file creation/modification/access       │
    │  • Extract USN Journal for file operations                │
    │  • Correlate file timestamps across zones                 │
    └──────┬────────────────────────────────────────────────────┘
           │
           ↓
    ┌──────────────────────────────────────────────────────────┐
    │              TIMELINE AGGREGATOR                          │
    ├───────────────────────────────────────────────────────────┤
    │  • Collect events from multiple sources                   │
    │  • Normalize timestamps (UTC)                             │
    │  • Sort chronologically                                   │
    │  • Deduplicate events                                     │
    └──────┬────────────────────────────────────────────────────┘
           │
           ↓
    ┌──────────────────────────────────────────────────────────┐
    │              PATH RECONSTRUCTOR                           │
    ├───────────────────────────────────────────────────────────┤
    │  • Map file download → file creation → execution          │
    │  • Identify process parent-child relationships            │
    │  • Track file modifications and moves                     │
    │  • Correlate with Phase 1 detection time                  │
    │  • Correlate with Phase 2 download metadata               │
    └──────┬────────────────────────────────────────────────────┘
           │
           ↓
    ┌──────────────────────────────────────────────────────────┐
    │           ATTACK CHAIN VISUALIZER                         │
    ├───────────────────────────────────────────────────────────┤
    │  • Generate attack timeline                               │
    │  • Visualize infection path                               │
    │  • Identify indicators of compromise (IOCs)               │
    │  • Export to CSV, JSON, HTML                              │
    └──────────────────────────────────────────────────────────┘
```

---

## Implementation Plan

### Module 1: MFT Parser (mft_parser.py)
**Purpose**: Extract file metadata from NTFS $MFT

**Features**:
- Parse $MFT file entries
- Extract file names, paths, timestamps
- Handle resident vs non-resident files
- Extract $STANDARD_INFO and $FILE_NAME attributes
- Support deleted file entries
- CSV/JSON output

**Dependencies**: pytsk3, analyzeMFT

---

### Module 2: USN Journal Parser (usn_journal_parser.py)
**Purpose**: Parse $UsnJrnl for file operation history

**Features**:
- Parse USN (Update Sequence Number) journal entries
- Track file create, delete, rename, modify operations
- Extract timestamps and reason codes
- Correlate with MFT entries
- JSON/CSV output

**Dependencies**: pytsk3, struct

---

### Module 3: Timeline Aggregator (timeline_aggregator.py)
**Purpose**: Aggregate timelines from multiple sources

**Features**:
- Collect events from:
  - File system (MFT, USN)
  - Phase 2 metadata (EXIF, PE, Zone.Identifier)
  - Process logs (Sysmon if available)
  - Browser history (Phase 2)
- Normalize timestamps to UTC
- Sort chronologically
- Deduplicate events
- Export to Plaso bodyfile format
- Export to Timesketch format

**Dependencies**: pandas, plaso, python-dateutil

---

### Module 4: Path Reconstructor (path_reconstructor.py)
**Purpose**: Reconstruct attack path from timeline

**Features**:
- Analyze timeline for suspicious patterns
- Map download → creation → execution chain
- Identify:
  - Initial infection vector
  - Lateral movement
  - Persistence mechanisms
  - Data exfiltration
- Generate attack chain graph
- IOC extraction

**Dependencies**: pandas, networkx (for graph), plaso

---

### Module 5: Process Tree Analyzer (process_tree.py)
**Purpose**: Analyze process parent-child relationships

**Features**:
- Parse Sysmon logs (Event ID 1: Process Creation)
- Build process tree
- Identify suspicious process chains
- Detect process injection
- Track command-line arguments
- Export process tree visualization

**Dependencies**: xml.etree (for Event Log parsing), graphviz

---

### Module 6: Execution Trace Analyzer (execution_trace.py)
**Purpose**: Correlate file operations with execution

**Features**:
- Match file creation with first execution
- Identify:
  - AutoRun locations
  - Scheduled tasks
  - Service creation
  - Registry modifications for persistence
- Timeline of execution events
- Correlation with Phase 1 detection

**Dependencies**: pandas, python-dateutil

---

### Module 7: Main Path Reconstruction Engine (path_reconstruction.py)
**Purpose**: Orchestrate all modules for complete analysis

**Features**:
- Run all analysis modules
- Correlate findings
- Generate comprehensive timeline
- Create attack chain visualization
- Export multi-format reports
- Integration with Phase 1 and Phase 2 data

---

## Must-Have Features

### 1. **Timeline Generation**
- Collect timestamps from:
  - $MFT (created, modified, accessed, MFT modified)
  - $UsnJrnl (file operations)
  - Phase 2 metadata (download time, compile time)
  - Browser history (download time)
  - Sysmon logs (process creation, network connections)
- Normalize all timestamps to UTC
- Sort chronologically
- Export to:
  - CSV (Excel-compatible)
  - JSON (machine-readable)
  - Bodyfile (Plaso-compatible)
  - HTML (human-readable report)

### 2. **Path Reconstruction**
- **Download → Creation**:
  - Match Phase 2 Zone.Identifier download time
  - Match file creation time in $MFT
  - Identify download location (e.g., C:\Users\...\Downloads)

- **Creation → Execution**:
  - Match file creation time
  - Find first process execution (Sysmon Event ID 1)
  - Track command-line used

- **Execution → Persistence**:
  - Identify persistence mechanisms:
    - Registry Run keys
    - Scheduled tasks
    - Services
    - Startup folder
  - Track file modifications for persistence

- **Lateral Movement**:
  - Track file copies to other directories
  - Network share access
  - Remote process execution

### 3. **Attack Chain Visualization**
- Graph-based visualization showing:
  - Download source (from Phase 2)
  - File creation
  - First execution
  - Child processes spawned
  - Files created/modified
  - Network connections made
  - Persistence established
- Export as:
  - PNG/SVG image
  - GraphML (for Gephi/Cytoscape)
  - JSON (for D3.js web visualization)

### 4. **IOC Extraction**
- Extract indicators of compromise:
  - File paths
  - File hashes (from Phase 2)
  - Registry keys modified
  - Network connections
  - Process names and command lines
  - Timestamps of key events
- Export to:
  - STIX format (for threat intelligence)
  - OpenIOC format
  - CSV (for SIEM ingestion)

---

## Integration with Previous Phases

### From Phase 1 (Detection)
**Input**:
- Detection timestamp
- Detected file path
- SHA256 hash
- YARA matches
- PE analysis results

**Usage**:
- Set analysis time boundary (before/after detection)
- Focus timeline on detected file
- Correlate execution with detection time

### From Phase 2 (Metadata)
**Input**:
- Zone.Identifier (download time, URLs)
- Browser download history
- File hashes
- PE compile time
- EXIF timestamps (if applicable)

**Usage**:
- Establish initial infection time
- Map download source to file creation
- Correlate compile time with detection

### Output to Phase 4 (Reporting)
**Output**:
- Complete attack timeline (JSON/CSV)
- Attack chain visualization
- IOC list
- File operation history
- Process execution tree
- Suspicious activity indicators

---

## Testing Strategy

### Test Scenario 1: Malware Download
1. Create test file with Zone.Identifier
2. Generate mock $MFT entries
3. Create mock Sysmon process creation event
4. Run path reconstruction
5. Verify timeline shows: download → creation → execution

### Test Scenario 2: Persistence Establishment
1. Mock registry modification event
2. Mock file copy to Startup folder
3. Generate timeline
4. Verify persistence mechanisms identified

### Test Scenario 3: Multi-File Infection
1. Multiple related files (dropper, payload, config)
2. Parent-child process relationships
3. Timeline reconstruction
4. Verify complete attack chain mapped

---

## Key Algorithms

### 1. Timestamp Correlation
```python
def correlate_timestamps(download_time, creation_time, execution_time):
    """
    Correlate timestamps to establish attack timeline

    Returns:
        dict: Timeline with events and confidence scores
    """
    timeline = []

    # Download event (from Phase 2 Zone.Identifier)
    if download_time:
        timeline.append({
            'event': 'file_downloaded',
            'timestamp': download_time,
            'confidence': 'high',
            'source': 'zone_identifier'
        })

    # File creation (from $MFT)
    if creation_time:
        timeline.append({
            'event': 'file_created',
            'timestamp': creation_time,
            'confidence': 'high',
            'source': 'mft'
        })

    # First execution (from Sysmon)
    if execution_time:
        timeline.append({
            'event': 'process_executed',
            'timestamp': execution_time,
            'confidence': 'high',
            'source': 'sysmon'
        })

    # Calculate time deltas
    if download_time and creation_time:
        delta = (creation_time - download_time).total_seconds()
        if delta < 60:  # Less than 1 minute
            confidence = 'very_high'
        elif delta < 3600:  # Less than 1 hour
            confidence = 'high'
        else:
            confidence = 'medium'

    return sorted(timeline, key=lambda x: x['timestamp'])
```

### 2. Process Tree Construction
```python
def build_process_tree(process_events):
    """
    Build hierarchical process tree from Sysmon events

    Returns:
        dict: Nested process tree structure
    """
    processes = {}
    root_processes = []

    for event in process_events:
        pid = event['ProcessId']
        parent_pid = event['ParentProcessId']

        process_node = {
            'pid': pid,
            'name': event['Image'],
            'command_line': event['CommandLine'],
            'timestamp': event['UtcTime'],
            'children': []
        }

        processes[pid] = process_node

        if parent_pid in processes:
            processes[parent_pid]['children'].append(process_node)
        else:
            root_processes.append(process_node)

    return root_processes
```

### 3. Attack Path Mapping
```python
def map_attack_path(timeline, process_tree, iocs):
    """
    Map complete attack path from timeline and process tree

    Returns:
        list: Attack chain steps
    """
    attack_chain = []

    # Step 1: Initial infection
    download_event = find_first_event(timeline, 'file_downloaded')
    if download_event:
        attack_chain.append({
            'step': 1,
            'phase': 'initial_infection',
            'event': 'malware_downloaded',
            'timestamp': download_event['timestamp'],
            'details': download_event
        })

    # Step 2: Execution
    exec_event = find_first_event(timeline, 'process_executed')
    if exec_event:
        attack_chain.append({
            'step': 2,
            'phase': 'execution',
            'event': 'malware_executed',
            'timestamp': exec_event['timestamp'],
            'details': exec_event
        })

    # Step 3: Persistence
    persistence_events = find_persistence_indicators(timeline)
    if persistence_events:
        attack_chain.append({
            'step': 3,
            'phase': 'persistence',
            'event': 'persistence_established',
            'details': persistence_events
        })

    return attack_chain
```

---

## Next Steps

1. ✅ Analyze Phase 3 tools from PDF
2. ✅ Design Phase 3 architecture
3. ⏳ Implement core modules (MFT parser, Timeline aggregator, Path reconstructor)
4. ⏳ Test with sample data
5. ⏳ Integrate with Phase 1 and Phase 2
6. ⏳ Create comprehensive documentation

---

## Summary

Phase 3 focuses on **reconstructing the attack timeline** using file system forensics and process monitoring. The must-have tools are:

1. **MFTECmd / AnalyzeMFT** - NTFS MFT parsing
2. **Plaso / Timesketch** - Timeline creation and analysis
3. **Sysmon / OSQuery** - Process and system monitoring
4. **The Sleuth Kit / Autopsy** - File system forensics

These tools will enable us to:
- Extract file creation/modification/access timestamps
- Build comprehensive timelines
- Reconstruct the attack path from download to execution
- Identify persistence mechanisms
- Correlate with Phase 1 detection and Phase 2 metadata

The implementation will create a clear attack narrative showing **how malware entered the system, when it executed, and what it did**.
