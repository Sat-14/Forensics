# Hybrid Detection Module

Advanced threat detection combining **MirGuard** (graph-based provenance analysis) and **GenDFIR** (LLM-based timeline reconstruction).

## Overview

This module implements state-of-the-art research methodologies for detecting sophisticated attacks through behavioral analysis of system audit logs.

### Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                    HYBRID DETECTION PIPELINE                 │
├─────────────────────────────────────────────────────────────┤
│                                                              │
│  ┌────────────┐         ┌─────────────┐                    │
│  │ Audit Logs │────────►│  MirGuard   │                    │
│  └────────────┘         │   Engine    │                    │
│                         └──────┬──────┘                     │
│                                │                             │
│                         Anomaly Score                        │
│                                │                             │
│                         ┌──────▼──────┐                     │
│                         │  Threshold  │                     │
│                         │   Check     │                     │
│                         └──────┬──────┘                     │
│                                │                             │
│                          If Anomaly                          │
│                                │                             │
│                         ┌──────▼──────┐                     │
│                         │   GenDFIR   │                     │
│                         │   Engine    │                     │
│                         └──────┬──────┘                     │
│                                │                             │
│                         ┌──────▼──────┐                     │
│                         │  Detailed   │                     │
│                         │  Analysis   │                     │
│                         └─────────────┘                     │
└─────────────────────────────────────────────────────────────┘
```

## Components

### 1. MirGuard Engine (Graph-Based Detection)

**Purpose**: Detect stealthy attacks through provenance graph analysis

**Features**:
- **Provenance Graph Construction**: Converts audit logs to graph representation (Nodes: processes, files, sockets; Edges: operations)
- **Logic-Aware Augmentation**: Generates semantically-valid graph perturbations for contrastive learning
- **GAT Encoder**: Graph Attention Network for embedding generation
- **Anomaly Detection**: K-Means clustering to detect deviations from benign behavior

**Key Files**:
- `mirguard/provenance_graph.py` - Graph construction from Sysmon/Auditd logs
- `mirguard/augmentation.py` - Logic-aware graph augmentation
- `mirguard/gat_encoder.py` - GAT neural network implementation
- `mirguard/anomaly_detector.py` - K-Means anomaly detection

### 2. GenDFIR Engine (LLM-Based Analysis)

**Purpose**: Explain WHY behavior is malicious and reconstruct attack timeline

**Features**:
- **Rule-Based Filtering (R-BAI)**: Pre-filter logs to remove noise before LLM analysis
- **Vector Database (RAG)**: Store and retrieve similar historical incidents
- **LLM Timeline Analysis**: Generate human-readable explanations and timelines
- **MITRE Mapping**: Identify ATT&CK techniques from behavior

**Key Files**:
- `gendfir/rule_based_filter.py` - Noise filtering
- `gendfir/vector_database.py` - FAISS-based similarity search
- `gendfir/llm_analyzer.py` - Timeline reconstruction and explanation

## Installation

### Dependencies

```bash
pip install torch torchvision
pip install torch-geometric  # For GAT encoder
pip install networkx numpy scipy scikit-learn
pip install faiss-cpu  # Or faiss-gpu for GPU acceleration
```

**Optional** (for real LLM integration):
```bash
pip install openai anthropic  # For LLM API
```

### Quick Start

```python
from HybridDetection import ZIWIZHybridDetector

# Initialize detector
detector = ZIWIZHybridDetector()

# Sample audit logs (Sysmon/Auditd format)
logs = [
    {
        'EventID': 1,
        'ProcessId': 1234,
        'Image': 'C:\\Windows\\System32\\powershell.exe',
        'CommandLine': 'powershell -enc PAYLOAD',
        'TimeCreated': '2024-11-19T18:00:00Z'
    },
    # ... more logs
]

# Analyze
result = detector.analyze_logs(logs)

# Generate report
print(detector.generate_report(result))
```

## Integration with ZIWIZ

### Method 1: Standalone Analysis

```python
from HybridDetection import analyze_file_behavior

result = analyze_file_behavior(
    file_path="/path/to/suspicious.exe",
    system_logs=audit_logs
)
```

### Method 2: Integration with Enhanced Detector

Add to `enhanced_detector.py`:

```python
from HybridDetection import integrate_with_enhanced_detector

# After existing detection logic
if audit_logs_available:
    results = integrate_with_enhanced_detector(results, audit_logs)
```

This will:
- Add `hybrid_detection` to results
- Update `malware_detected` if anomaly found
- Add points to `scoring_breakdown`
- Provide timeline and explanation

## Log Format Support

The system supports multiple audit log formats:

### Sysmon (Windows)
```json
{
  "EventID": 1,
  "ProcessId": 1234,
  "Image": "C:\\Windows\\System32\\cmd.exe",
  "CommandLine": "cmd.exe /c malicious.bat",
  "TimeCreated": "2024-11-19T18:00:00Z"
}
```

### Linux Auditd
```json
{
  "type": "SYSCALL",
  "pid": 1234,
  "exe": "/bin/bash",
  "syscall": "execve",
  "timestamp": "2024-11-19T18:00:00Z"
}
```

### Generic JSON
```json
{
  "timestamp": "2024-11-19T18:00:00Z",
  "process": {"pid": 1234, "name": "malware.exe"},
  "file": {"path": "/tmp/payload"},
  "operation": "WRITE"
}
```

## Training on Benign Data

To improve accuracy, train on your environment's benign logs:

```python
from HybridDetection import HybridThreatDetector

detector = HybridThreatDetector()

# Collect benign logs from normal operations
benign_log_batches = [
    [log1, log2, log3],  # Day 1
    [log4, log5, log6],  # Day 2
    # ... more days
]

# Train
detector.train_on_benign_data(benign_log_batches)

# Save models
detector.save_models(
    mirguard_encoder_path="models/mirguard_encoder.pt",
    mirguard_detector_path="models/mirguard_detector.pkl",
    vector_db_path="models/vector_db"
)
```

## Configuration

### Filter Configuration

Create `config/filter_config.json`:

```json
{
  "whitelist_ips": ["127.0.0.1", "10.0.0.1"],
  "whitelist_processes": ["svchost.exe", "explorer.exe"],
  "whitelist_files": ["C:\\Windows\\System32"],
  "blacklist_ips": ["192.168.1.100"],
  "suspicious_keywords": ["powershell", "-enc", "invoke-"],
  "high_frequency_threshold": 100
}
```

### Anomaly Threshold

Adjust sensitivity:

```python
detector = HybridThreatDetector(anomaly_threshold=2.5)  # Default: 2.0
```

- **Lower threshold** (e.g., 1.5): More sensitive, more false positives
- **Higher threshold** (e.g., 3.0): Less sensitive, fewer false positives

## Output Format

```json
{
  "status": "completed",
  "malware_detected": true,
  "suspicious_score": 85,
  "confidence": 0.92,
  "risk_level": "HIGH",
  "analysis": {
    "explanation": "...",
    "timeline_events": 12,
    "techniques": [
      {"id": "T1059", "name": "Command and Scripting Interpreter"}
    ],
    "recommendations": ["Isolate system", "Collect memory dump"]
  },
  "graph_statistics": {
    "num_nodes": 15,
    "num_edges": 28
  }
}
```

## Testing

Run example detection:

```bash
cd HybridDetection
python hybrid_detector.py
```

Test individual components:

```bash
# Test provenance graph construction
python mirguard/provenance_graph.py

# Test augmentation
python mirguard/augmentation.py

# Test filter
python gendfir/rule_based_filter.py

# Test vector database
python gendfir/vector_database.py
```

## Performance

- **Graph Construction**: ~100 logs/sec
- **GAT Encoding**: ~50 graphs/sec (CPU), ~500 graphs/sec (GPU)
- **Anomaly Detection**: ~1000 embeddings/sec
- **LLM Analysis**: Depends on API (mock mode: instant)

## Research References

1. **MirGuard**: "Towards a Robust Provenance-based Intrusion Detection System Against Graph Manipulation Attacks"
   - Provenance graph construction
   - Logic-aware augmentation
   - Contrastive learning for robustness

2. **GenDFIR**: "Advancing Cyber Incident Timeline Analysis Through Rule-Based AI and Large Language Models"
   - Rule-based pre-filtering (R-BAI)
   - RAG for incident analysis
   - LLM timeline reconstruction

## Limitations

- **Mock LLM**: Current implementation uses mock LLM. For production, integrate with OpenAI/Anthropic API
- **Training Required**: Best performance requires training on benign data from target environment
- **Log Availability**: Requires system audit logs (Sysmon/Auditd) - not available for static file analysis
- **Memory**: Large graphs (>10,000 nodes) may require significant memory

## Future Enhancements

- [ ] Real LLM integration (OpenAI/Anthropic)
- [ ] GPU acceleration for GAT encoding
- [ ] Distributed processing for large log volumes
- [ ] Real-time streaming analysis
- [ ] Pre-trained models on public datasets
- [ ] Dashboard for visualization

## License

Part of ZIWIZ Forensic Framework

## Authors

Implemented based on research papers:
- MirGuard methodology
- GenDFIR methodology
