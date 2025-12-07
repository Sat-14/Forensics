#!/usr/bin/env python3
"""
Train Hybrid Detection models using real Loghub datasets
Uses actual system logs from Linux servers
"""

import sys
import json
import re
from pathlib import Path
from datetime import datetime, timedelta
from typing import List, Dict

# Add parent directory to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from HybridDetection.mirguard.provenance_graph import LogParser
from HybridDetection.mirguard.anomaly_detector import MirGuardDetector
from HybridDetection.gendfir.vector_database import VectorDatabase


def parse_linux_syslog(log_file: str, max_lines: int = 5000) -> List[Dict]:
    """
    Parse Linux syslog format to structured logs
    Format: Jun  9 06:06:20 combo syslogd 1.4.1: restart.
    """
    print(f"Parsing Linux syslog from {log_file}...")

    logs = []
    current_year = datetime.now().year

    with open(log_file, 'r', errors='ignore') as f:
        for i, line in enumerate(f):
            if i >= max_lines:
                break

            # Parse syslog format
            match = re.match(r'(\w+\s+\d+\s+\d+:\d+:\d+)\s+(\S+)\s+(\S+):\s+(.*)', line.strip())

            if match:
                timestamp_str, hostname, process, message = match.groups()

                # Convert to datetime
                try:
                    timestamp = datetime.strptime(f"{current_year} {timestamp_str}", "%Y %b %d %H:%M:%S")
                except:
                    timestamp = datetime.now()

                # Convert to audit log format
                log_entry = {
                    'timestamp': timestamp.isoformat() + 'Z',
                    'hostname': hostname,
                    'process': process,
                    'message': message,
                    'type': 'syslog'
                }

                # Try to extract more structured data
                if 'kernel' in process:
                    log_entry['EventID'] = 1
                    log_entry['ProcessName'] = 'kernel'
                elif 'sshd' in process:
                    log_entry['EventID'] = 3 if 'connection' in message.lower() else 1
                    log_entry['ProcessName'] = 'sshd'
                elif 'su' in process or 'sudo' in process:
                    log_entry['EventID'] = 4624  # Authentication
                    log_entry['ProcessName'] = process
                else:
                    log_entry['EventID'] = 1
                    log_entry['ProcessName'] = process

                # Extract IP addresses if present
                ip_match = re.search(r'\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b', message)
                if ip_match:
                    log_entry['SourceIp'] = ip_match.group(1)

                logs.append(log_entry)

    print(f"Parsed {len(logs)} syslog entries")
    return logs


def convert_to_audit_format(syslog_entries: List[Dict]) -> List[Dict]:
    """
    Convert parsed syslog to standardized audit log format for provenance graphs
    """
    print("Converting to audit log format...")

    audit_logs = []
    pid_counter = 1000

    for entry in syslog_entries:
        process_name = entry.get('ProcessName', 'unknown')
        message = entry.get('message', '')

        # Create audit log entry
        audit_log = {
            'timestamp': entry['timestamp'],
            'type': 'SYSCALL',
            'pid': pid_counter,
            'exe': f'/usr/sbin/{process_name}' if process_name != 'kernel' else '/boot/vmlinuz',
            'comm': process_name,
            'EventID': entry.get('EventID', 1)
        }

        # Add IP if available
        if 'SourceIp' in entry:
            audit_log['src_ip'] = entry['SourceIp']

        # Detect operations from message
        if any(kw in message.lower() for kw in ['start', 'restart', 'exec']):
            audit_log['syscall'] = 'execve'
        elif any(kw in message.lower() for kw in ['write', 'created']):
            audit_log['syscall'] = 'write'
        elif any(kw in message.lower() for kw in ['read', 'open']):
            audit_log['syscall'] = 'read'
        elif any(kw in message.lower() for kw in ['connect', 'connection']):
            audit_log['syscall'] = 'connect'
        else:
            audit_log['syscall'] = 'unknown'

        audit_logs.append(audit_log)
        pid_counter += 1

    print(f"Converted {len(audit_logs)} audit logs")
    return audit_logs


def train_with_loghub_data():
    """Train models using real Loghub data"""
    print("\n" + "="*80)
    print("TRAINING WITH LOGHUB REAL-WORLD DATA")
    print("="*80)

    training_data_dir = Path(__file__).parent / "training_data"

    # Step 1: Parse Linux syslog
    print("\n[Step 1/6] Loading Loghub Linux System Logs...")
    linux_log_file = training_data_dir / "Linux.log"

    if not linux_log_file.exists():
        print(f"ERROR: {linux_log_file} not found!")
        print("Please download it first:")
        print("  cd HybridDetection/training_data")
        print("  curl -L https://zenodo.org/record/8196385/files/Linux.tar.gz -o Linux.tar.gz")
        print("  tar -xzf Linux.tar.gz")
        return

    # Parse syslog
    syslog_entries = parse_linux_syslog(str(linux_log_file), max_lines=10000)

    # Convert to audit format
    audit_logs = convert_to_audit_format(syslog_entries)

    print(f"  ✓ Loaded {len(audit_logs)} real system logs from Loghub")

    # Step 2: Add previously generated malicious scenarios
    print("\n[Step 2/6] Loading Malicious Scenarios...")
    mal_scenarios_file = training_data_dir / "malicious_scenarios.json"

    if mal_scenarios_file.exists():
        with open(mal_scenarios_file, 'r') as f:
            malicious_scenarios = json.load(f)
        print(f"  ✓ Loaded {len(malicious_scenarios)} malicious scenarios")
    else:
        print("  ⚠ No malicious scenarios found, using empty list")
        malicious_scenarios = []

    # Step 3: Build provenance graphs
    print("\n[Step 3/6] Building Provenance Graphs from Real Data...")
    parser = LogParser()

    # Build graphs from benign logs (batch by time windows)
    batch_size = 100
    benign_graphs = []

    for i in range(0, len(audit_logs), batch_size):
        batch = audit_logs[i:i+batch_size]
        graph = parser.parse_logs(batch)
        if graph.get_statistics()['num_nodes'] > 0:
            benign_graphs.append(graph)

    print(f"  ✓ Built {len(benign_graphs)} benign provenance graphs from real data")

    # Step 4: Train MirGuard
    print("\n[Step 4/6] Training MirGuard on Real System Behavior...")
    detector = MirGuardDetector(
        embedding_dim=256,
        n_clusters=15,  # More clusters for real data
        anomaly_threshold=2.5  # Slightly higher threshold
    )

    detector.train_detector(benign_graphs)
    print("  ✓ MirGuard trained on real system logs")

    # Step 5: Populate vector database
    print("\n[Step 5/6] Building Knowledge Base...")
    vector_db = VectorDatabase(embedding_dim=384)

    # Add real benign logs
    vector_db.add_logs(audit_logs[:2000], metadata=[{'type': 'benign', 'source': 'loghub_linux'}] * min(2000, len(audit_logs)))

    # Add malicious scenarios if available
    for scenario in malicious_scenarios:
        vector_db.add_logs(scenario, metadata=[{'type': 'malicious', 'source': 'simulated'}] * len(scenario))

    print(f"  ✓ Vector database: {vector_db.get_stats()['num_logs']} logs")

    # Step 6: Save models
    print("\n[Step 6/6] Saving Production Models...")
    models_dir = Path(__file__).parent / "models"
    models_dir.mkdir(exist_ok=True)

    detector.save_models(
        encoder_path=str(models_dir / "mirguard_encoder_loghub.pt"),
        detector_path=str(models_dir / "mirguard_detector_loghub.pkl")
    )

    vector_db.save(str(models_dir / "vector_db_loghub"))

    print(f"  ✓ Production models saved to {models_dir}/")

    # Save metadata
    metadata = {
        'training_date': datetime.now().isoformat(),
        'data_source': 'Loghub Linux System Logs',
        'num_benign_logs': len(audit_logs),
        'num_benign_graphs': len(benign_graphs),
        'num_malicious_scenarios': len(malicious_scenarios),
        'total_vector_db_logs': vector_db.get_stats()['num_logs'],
        'model_parameters': {
            'embedding_dim': 256,
            'n_clusters': 15,
            'anomaly_threshold': 2.5
        }
    }

    with open(models_dir / "training_metadata_loghub.json", 'w') as f:
        json.dump(metadata, f, indent=2)

    print("\n" + "="*80)
    print("✓ PRODUCTION MODELS TRAINED WITH REAL DATA")
    print("="*80)
    print(f"\nTraining Data:")
    print(f"  - Source: Loghub Linux System Logs")
    print(f"  - Benign Logs: {len(audit_logs):,}")
    print(f"  - Benign Graphs: {len(benign_graphs)}")
    print(f"  - Malicious Scenarios: {len(malicious_scenarios)}")
    print(f"  - Vector DB Size: {vector_db.get_stats()['num_logs']:,} logs")

    print(f"\nModels Saved:")
    print(f"  - {models_dir / 'mirguard_detector_loghub.pkl'}")
    print(f"  - {models_dir / 'mirguard_encoder_loghub.pt'}")
    print(f"  - {models_dir / 'vector_db_loghub.pkl'}")
    print(f"  - {models_dir / 'training_metadata_loghub.json'}")

    print(f"\n" + "="*80)
    print("Next Steps:")
    print("="*80)
    print("1. Copy trained models to production:")
    print("   cp models/*_loghub* models/")
    print("\n2. Test with real scenarios:")
    print("   python test_hybrid_detection.py")
    print("\n3. Integrate with ZIWIZ:")
    print("   See INTEGRATION_GUIDE.md for instructions")
    print("="*80)

    return detector, vector_db


if __name__ == '__main__':
    print("""
╔══════════════════════════════════════════════════════════════════════════╗
║          HYBRID DETECTION - REAL DATA TRAINING                           ║
║          Using Loghub Real-World System Logs                             ║
╚══════════════════════════════════════════════════════════════════════════╝

This script trains models using:
✓ Real Linux system logs from Loghub (10,000+ entries)
✓ Actual server behavior and system calls
✓ Production-quality training data

Dataset: Linux System Logs
- 25,567 total lines available
- 263.9 days of real server activity
- Source: Loghub public dataset collection
""")

    response = input("Continue with training on real data? (yes/no): ")
    if response.lower() not in ['yes', 'y']:
        print("Training cancelled.")
        sys.exit(0)

    try:
        detector, vector_db = train_with_loghub_data()

        print("\n✅ Training complete! Models are ready for production use.")

    except Exception as e:
        print(f"\n[ERROR] Training failed: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)
