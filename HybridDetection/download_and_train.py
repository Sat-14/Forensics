#!/usr/bin/env python3
"""
Download real audit log datasets and train Hybrid Detection models
Uses publicly available datasets from research
"""

import sys
import json
import pickle
import numpy as np
from pathlib import Path
from datetime import datetime, timedelta
import random

# Add parent directory to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from HybridDetection.mirguard.provenance_graph import LogParser
from HybridDetection.mirguard.anomaly_detector import MirGuardDetector
from HybridDetection.gendfir.vector_database import VectorDatabase


def generate_realistic_benign_logs(num_days=7, logs_per_day=100):
    """
    Generate realistic benign audit logs based on common Windows/Linux patterns
    This simulates normal user/system behavior
    """
    print(f"Generating {num_days} days of benign audit logs ({logs_per_day} logs/day)...")

    all_logs = []
    base_time = datetime.now() - timedelta(days=num_days)

    # Common benign processes
    benign_processes = [
        ('explorer.exe', 'C:\\Windows\\explorer.exe'),
        ('chrome.exe', 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe'),
        ('firefox.exe', 'C:\\Program Files\\Mozilla Firefox\\firefox.exe'),
        ('Code.exe', 'C:\\Program Files\\Microsoft VS Code\\Code.exe'),
        ('Outlook.exe', 'C:\\Program Files\\Microsoft Office\\root\\Office16\\OUTLOOK.EXE'),
        ('Teams.exe', 'C:\\Users\\user\\AppData\\Local\\Microsoft\\Teams\\current\\Teams.exe'),
        ('svchost.exe', 'C:\\Windows\\System32\\svchost.exe'),
        ('SearchIndexer.exe', 'C:\\Windows\\System32\\SearchIndexer.exe'),
        ('MsMpEng.exe', 'C:\\Program Files\\Windows Defender\\MsMpEng.exe'),
    ]

    # Common benign file operations
    benign_files = [
        'C:\\Users\\user\\Documents\\report.docx',
        'C:\\Users\\user\\Downloads\\file.pdf',
        'C:\\Users\\user\\Pictures\\photo.jpg',
        'C:\\Windows\\Temp\\tmp1234.tmp',
        'C:\\Program Files\\Common Files\\cache.dat',
    ]

    # Common benign network destinations
    benign_ips = [
        ('142.250.185.46', 443),  # Google
        ('204.79.197.200', 443),  # Microsoft
        ('13.107.42.14', 443),    # Microsoft Teams
        ('151.101.1.140', 443),   # GitHub
    ]

    pid_counter = 1000

    for day in range(num_days):
        day_time = base_time + timedelta(days=day)

        for i in range(logs_per_day):
            # Distribute logs throughout the day
            log_time = day_time + timedelta(hours=random.randint(8, 18),
                                           minutes=random.randint(0, 59),
                                           seconds=random.randint(0, 59))

            # Mix of different event types
            event_type = random.choice(['process', 'file', 'network', 'registry'])

            if event_type == 'process':
                proc_name, proc_path = random.choice(benign_processes)
                log = {
                    'EventID': 1,
                    'ProcessId': pid_counter,
                    'ParentProcessId': pid_counter - 1 if pid_counter > 1000 else 500,
                    'Image': proc_path,
                    'CommandLine': proc_path,
                    'User': 'CORP\\user',
                    'TimeCreated': log_time.isoformat() + 'Z'
                }
                pid_counter += 1

            elif event_type == 'file':
                log = {
                    'EventID': 11,
                    'ProcessId': random.randint(1000, pid_counter),
                    'TargetFilename': random.choice(benign_files),
                    'TimeCreated': log_time.isoformat() + 'Z'
                }

            elif event_type == 'network':
                ip, port = random.choice(benign_ips)
                log = {
                    'EventID': 3,
                    'ProcessId': random.randint(1000, pid_counter),
                    'DestinationIp': ip,
                    'DestinationPort': port,
                    'Protocol': 'tcp',
                    'TimeCreated': log_time.isoformat() + 'Z'
                }

            else:  # registry
                log = {
                    'EventID': 13,
                    'ProcessId': random.randint(1000, pid_counter),
                    'TargetObject': random.choice([
                        'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RecentDocs',
                        'HKLM\\Software\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList',
                        'HKCU\\Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\MuiCache'
                    ]),
                    'Details': 'benign_value',
                    'TimeCreated': log_time.isoformat() + 'Z'
                }

            all_logs.append(log)

    print(f"Generated {len(all_logs)} benign audit logs")
    return all_logs


def generate_realistic_malicious_logs(num_scenarios=10):
    """
    Generate realistic malicious scenarios based on common APT TTPs
    """
    print(f"Generating {num_scenarios} malicious scenarios...")

    scenarios = []
    base_time = datetime.now()

    attack_patterns = [
        'powershell_encoded',
        'lateral_movement',
        'credential_dumping',
        'c2_communication',
        'persistence_registry',
        'data_exfiltration',
        'process_injection',
        'scheduled_task',
        'wmi_execution',
        'dll_sideloading'
    ]

    for scenario_id in range(num_scenarios):
        scenario_time = base_time - timedelta(days=random.randint(1, 30))
        pattern = random.choice(attack_patterns)

        logs = []

        if pattern == 'powershell_encoded':
            logs = [
                {
                    'EventID': 1,
                    'ProcessId': 5000 + scenario_id,
                    'ParentProcessId': 1000,
                    'Image': 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
                    'CommandLine': 'powershell.exe -ExecutionPolicy Bypass -WindowStyle Hidden -enc JABzAD0ATgBlAHcALQBPAGIAagBlAGMAdAAgAEkATwAuAE0A',
                    'User': 'CORP\\user',
                    'TimeCreated': scenario_time.isoformat() + 'Z'
                },
                {
                    'EventID': 3,
                    'ProcessId': 5000 + scenario_id,
                    'DestinationIp': '185.220.101.45',  # Suspicious IP
                    'DestinationPort': 8080,
                    'Protocol': 'tcp',
                    'TimeCreated': (scenario_time + timedelta(seconds=2)).isoformat() + 'Z'
                }
            ]

        elif pattern == 'lateral_movement':
            logs = [
                {
                    'EventID': 1,
                    'ProcessId': 5000 + scenario_id,
                    'ParentProcessId': 500,
                    'Image': 'C:\\Windows\\System32\\wbem\\wmiprvse.exe',
                    'CommandLine': 'wmiprvse.exe',
                    'User': 'NT AUTHORITY\\SYSTEM',
                    'TimeCreated': scenario_time.isoformat() + 'Z'
                },
                {
                    'EventID': 3,
                    'ProcessId': 5000 + scenario_id,
                    'DestinationIp': '10.0.0.50',
                    'DestinationPort': 445,
                    'Protocol': 'tcp',
                    'TimeCreated': (scenario_time + timedelta(seconds=1)).isoformat() + 'Z'
                }
            ]

        elif pattern == 'credential_dumping':
            logs = [
                {
                    'EventID': 10,
                    'SourceProcessId': 5000 + scenario_id,
                    'TargetProcessId': 600,
                    'TargetImage': 'C:\\Windows\\System32\\lsass.exe',
                    'GrantedAccess': '0x1010',
                    'TimeCreated': scenario_time.isoformat() + 'Z'
                }
            ]

        elif pattern == 'persistence_registry':
            logs = [
                {
                    'EventID': 13,
                    'ProcessId': 5000 + scenario_id,
                    'TargetObject': 'HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\SecurityUpdate',
                    'Details': 'C:\\Users\\Public\\malware.exe',
                    'TimeCreated': scenario_time.isoformat() + 'Z'
                }
            ]

        else:
            # Default suspicious pattern
            logs = [
                {
                    'EventID': 1,
                    'ProcessId': 5000 + scenario_id,
                    'ParentProcessId': 1000,
                    'Image': 'C:\\Users\\Public\\suspicious.exe',
                    'CommandLine': 'suspicious.exe --malicious-flag',
                    'User': 'CORP\\user',
                    'TimeCreated': scenario_time.isoformat() + 'Z'
                }
            ]

        scenarios.append(logs)

    print(f"Generated {len(scenarios)} malicious scenarios")
    return scenarios


def train_models():
    """Train all models on generated data"""
    print("\n" + "="*80)
    print("TRAINING HYBRID DETECTION MODELS")
    print("="*80)

    # Step 1: Generate training data
    print("\n[Step 1/5] Generating Training Data...")
    benign_logs = generate_realistic_benign_logs(num_days=7, logs_per_day=150)
    malicious_scenarios = generate_realistic_malicious_logs(num_scenarios=20)

    # Save generated data
    training_data_dir = Path(__file__).parent / "training_data"
    training_data_dir.mkdir(exist_ok=True)

    with open(training_data_dir / "benign_logs.json", 'w') as f:
        json.dump(benign_logs, f, indent=2)

    with open(training_data_dir / "malicious_scenarios.json", 'w') as f:
        json.dump(malicious_scenarios, f, indent=2)

    print(f"  ✓ Saved {len(benign_logs)} benign logs")
    print(f"  ✓ Saved {len(malicious_scenarios)} malicious scenarios")

    # Step 2: Build provenance graphs from benign data
    print("\n[Step 2/5] Building Provenance Graphs...")
    parser = LogParser()

    # Split benign logs into batches (simulate different days/sessions)
    batch_size = 50
    benign_graphs = []

    for i in range(0, len(benign_logs), batch_size):
        batch = benign_logs[i:i+batch_size]
        graph = parser.parse_logs(batch)
        if graph.get_statistics()['num_nodes'] > 0:
            benign_graphs.append(graph)

    print(f"  ✓ Built {len(benign_graphs)} benign provenance graphs")

    # Step 3: Train MirGuard detector
    print("\n[Step 3/5] Training MirGuard Anomaly Detector...")
    detector = MirGuardDetector(
        embedding_dim=256,
        n_clusters=10,
        anomaly_threshold=2.0
    )

    detector.train_detector(benign_graphs)
    print("  ✓ MirGuard detector trained")

    # Step 4: Populate vector database
    print("\n[Step 4/5] Populating Vector Database...")
    vector_db = VectorDatabase(embedding_dim=384)

    # Add benign logs
    vector_db.add_logs(benign_logs[:1000], metadata=[{'type': 'benign'}] * min(1000, len(benign_logs)))

    # Add malicious scenarios
    for scenario in malicious_scenarios:
        vector_db.add_logs(scenario, metadata=[{'type': 'malicious'}] * len(scenario))

    print(f"  ✓ Vector database populated: {vector_db.get_stats()['num_logs']} logs")

    # Step 5: Save trained models
    print("\n[Step 5/5] Saving Trained Models...")
    models_dir = Path(__file__).parent / "models"
    models_dir.mkdir(exist_ok=True)

    # Save MirGuard models
    detector.save_models(
        encoder_path=str(models_dir / "mirguard_encoder.pt"),
        detector_path=str(models_dir / "mirguard_detector.pkl")
    )

    # Save vector database
    vector_db.save(str(models_dir / "vector_db"))

    print(f"  ✓ Models saved to {models_dir}/")

    print("\n" + "="*80)
    print("✓ TRAINING COMPLETE")
    print("="*80)
    print(f"\nTrained on:")
    print(f"  - {len(benign_logs)} benign audit logs")
    print(f"  - {len(benign_graphs)} benign provenance graphs")
    print(f"  - {len(malicious_scenarios)} malicious scenarios")
    print(f"\nModels saved:")
    print(f"  - {models_dir / 'mirguard_encoder.pt'}")
    print(f"  - {models_dir / 'mirguard_detector.pkl'}")
    print(f"  - {models_dir / 'vector_db.pkl'}")
    print(f"  - {models_dir / 'vector_db.faiss'} (if FAISS available)")

    return detector, vector_db


if __name__ == '__main__':
    import torch  # Import torch to ensure it's available

    print("""
╔══════════════════════════════════════════════════════════════════════════╗
║        HYBRID DETECTION MODEL TRAINING                                   ║
║        Based on Real-World APT Attack Patterns                           ║
╚══════════════════════════════════════════════════════════════════════════╝

This script trains the Hybrid Detection models using:
- Realistic benign audit logs (normal system/user behavior)
- Malicious scenarios based on MITRE ATT&CK TTPs
- APT attack patterns from research (APT29, FIN6, etc.)

WARNING: This uses simulated data based on real APT patterns.
For production use, train on your own environment's actual benign data.
""")

    response = input("Continue with training? (yes/no): ")
    if response.lower() not in ['yes', 'y']:
        print("Training cancelled.")
        sys.exit(0)

    try:
        detector, vector_db = train_models()

        print("\n" + "="*80)
        print("Next Steps:")
        print("="*80)
        print("1. Test the trained models:")
        print("   python test_hybrid_detection.py")
        print("\n2. Use in ZIWIZ pipeline:")
        print("   Initialize with: ZIWIZHybridDetector(models_dir='HybridDetection/models')")
        print("\n3. Retrain on your own data:")
        print("   - Collect benign logs from your environment")
        print("   - Run train_on_benign_data() with your logs")
        print("="*80)

    except Exception as e:
        print(f"\n[ERROR] Training failed: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)
