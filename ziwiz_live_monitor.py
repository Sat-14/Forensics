#!/usr/bin/env python3
"""
ZIWIZ Live Process Monitor
Real-time malware detection for running processes using:
- YARA memory scanning (in-memory malware detection)
- Random Forest ML model (PE feature analysis)
- Deep Learning AttentionRCNN (raw bytes analysis)
"""

import sys
import os
import time
import pickle
import hashlib
import subprocess
from pathlib import Path
from datetime import datetime

try:
    import psutil
except ImportError:
    print("[ERROR] psutil not installed. Install with: pip install psutil")
    sys.exit(1)

try:
    from pymongo import MongoClient
    MONGODB_AVAILABLE = True
except ImportError:
    MONGODB_AVAILABLE = False

# Add paths for imports
sys.path.insert(0, str(Path(__file__).parent / 'Phase1-Detection' / 'models'))


def get_file_hash(filepath):
    """Calculate SHA256 hash of file"""
    try:
        sha256 = hashlib.sha256()
        with open(filepath, 'rb') as f:
            for chunk in iter(lambda: f.read(8192), b''):
                sha256.update(chunk)
        return sha256.hexdigest()
    except Exception:
        return None


def init_mongodb():
    """Initialize MongoDB connection and return collection"""
    if not MONGODB_AVAILABLE:
        return None

    try:
        client = MongoClient('localhost', 27017, serverSelectionTimeoutMS=2000)
        client.server_info()  # Test connection
        db = client['ziwiz_monitor']
        collection = db['scanned_files']
        # Create index on hash for fast lookups
        collection.create_index('sha256', unique=True)
        return collection
    except Exception:
        return None


def is_file_scanned(collection, file_hash):
    """Check if file hash exists in database"""
    if collection is None or not file_hash:
        return False
    return collection.find_one({'sha256': file_hash}) is not None


def mark_file_scanned(collection, filepath, file_hash, is_malicious, detection_info):
    """Add file to database with scan results"""
    if collection is None or not file_hash:
        return

    try:
        collection.update_one(
            {'sha256': file_hash},
            {
                '$set': {
                    'sha256': file_hash,
                    'filepath': str(filepath),
                    'is_malicious': is_malicious,
                    'detection_info': detection_info,
                    'first_seen': datetime.now(),
                    'last_seen': datetime.now()
                }
            },
            upsert=True
        )
    except Exception:
        pass


def trigger_full_scan(filepath):
    """Trigger ziwiz_scan.py for full analysis and PDF report"""
    try:
        print(f"\n[AUTO-SCAN] Triggering full ZIWIZ analysis for: {filepath}")
        ziwiz_path = Path(__file__).parent / 'ziwiz_scan.py'

        # Run ziwiz_scan.py on the malicious file
        env = os.environ.copy()
        env.setdefault("ZIWIZ_REPORT_SUBDIR", env.get("ZIWIZ_REPORT_SUBDIR", "live"))

        result = subprocess.run(
            [sys.executable, str(ziwiz_path), str(filepath)],
            capture_output=True,
            text=True,
            timeout=300,
            env=env
        )

        if result.returncode == 0:
            print(f"[AUTO-SCAN] Full analysis completed successfully")
            # Find generated reports in primary reports directory
            reports_dir = Path(__file__).parent / 'reports'
            report_subdir = env.get("ZIWIZ_REPORT_SUBDIR", "").strip().strip("/\\")
            if report_subdir:
                reports_dir = reports_dir / report_subdir
            if reports_dir.exists():
                newest = sorted(reports_dir.glob('*.json'), key=lambda x: x.stat().st_mtime, reverse=True)
                if newest:
                    latest = newest[0]
                    print(f"[AUTO-SCAN] Report saved: {latest.name}")
        else:
            print(f"[AUTO-SCAN] Analysis failed: {result.stderr[:200]}")
    except Exception as e:
        print(f"[AUTO-SCAN] Error triggering scan: {e}")


def scan_running_tasks(use_yara_memory_scan=True, use_ml_model=True, use_mongodb=True):
    """
    Scan active processes on the live system using psutil.
    Uses 3 detection methods:
    1. YARA memory scanning (detects in-memory malware)
    2. Random Forest (PE feature-based detection)
    3. Deep Learning AttentionRCNN (raw byte analysis)
    + MongoDB deduplication to avoid re-scanning same files
    + Auto-trigger full ZIWIZ scan for malicious detections
    """
    processes = []
    suspicious = []
    yara_memory_matches = []
    ml_predictions = []
    risky_paths = ['\\temp\\', '/tmp/', '\\downloads\\', '/var/tmp/']

    # Initialize MongoDB connection
    db_collection = None
    skipped_count = 0
    if use_mongodb:
        db_collection = init_mongodb()
        if db_collection is not None:
            print(f"[Monitor] MongoDB connected - file deduplication enabled")
        else:
            print(f"[Monitor] MongoDB unavailable - scanning all files")

    # Try to load ML models for PE analysis (Random Forest + Deep Learning)
    ml_model = None
    ml_features = None
    deep_model = None
    torch_available = False

    if use_ml_model:
        # 1. Load Random Forest model
        try:
            import joblib
            import pefile
            ml_features_path = Path(__file__).parent / 'Phase1-Detection' / 'models' / 'random-forest-model' / 'features.pkl'
            ml_model_path = Path(__file__).parent / 'Phase1-Detection' / 'models' / 'random-forest-model' / 'model_new.pkl'
            if not ml_model_path.exists():
                ml_model_path = Path(__file__).parent / 'Phase1-Detection' / 'models' / 'random-forest-model' / 'model.pkl'

            if ml_model_path.exists() and ml_features_path.exists():
                import warnings
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore")
                    ml_model = joblib.load(str(ml_model_path))
                ml_features = pickle.load(open(str(ml_features_path), 'rb'))
                print(f"[Monitor] Loaded Random Forest model ({len(ml_features)} features)")
        except Exception as e:
            print(f"[Monitor] Random Forest unavailable: {e}")

        # 2. Load Deep Learning PyTorch model (best: AttnGRU-CNN 94% accuracy)
        try:
            import torch
            import torch.nn as nn
            torch_available = True

            from deep_models import AttentionRCNN, RCNN

            # Try to load best checkpoint (attn model)
            checkpoint_dir = Path(__file__).parent / 'Phase1-Detection' / 'models' / 'deep-learning-checkpoints'

            # Try attention model first (best accuracy)
            ckpt_path = checkpoint_dir / 'attn_attn16nores_46.pt'
            if ckpt_path.exists():
                try:
                    deep_model = AttentionRCNN(
                        embed_dim=8,
                        out_channels=128,
                        window_size=32,
                        module=nn.GRU,
                        hidden_size=128,
                        num_layers=1,
                        bidirectional=False,
                        attn_size=16,
                        residual=False,
                        dropout=0.5
                    )
                    checkpoint = torch.load(str(ckpt_path), map_location='cpu', weights_only=True)
                    deep_model.load_state_dict(checkpoint)
                    deep_model.eval()
                    print(f"[Monitor] Loaded Deep Learning model: attn_attn16nores_46.pt (94% accuracy)")
                except Exception as e:
                    print(f"[Monitor] Failed to load attention model: {e}")

            # Fallback to base GRU model
            if deep_model is None:
                ckpt_path = checkpoint_dir / 'gru_base_50.pt'
                if ckpt_path.exists():
                    try:
                        deep_model = RCNN(
                            embed_dim=8,
                            out_channels=128,
                            window_size=512,
                            module=nn.GRU,
                            hidden_size=64,
                            num_layers=1,
                            bidirectional=False,
                            residual=False,
                            dropout=0.5
                        )
                        checkpoint = torch.load(str(ckpt_path), map_location='cpu', weights_only=True)
                        deep_model.load_state_dict(checkpoint)
                        deep_model.eval()
                        print(f"[Monitor] Loaded Deep Learning model: gru_base_50.pt (91% accuracy)")
                    except Exception:
                        pass
        except Exception as e:
            print(f"[Monitor] Deep Learning model unavailable: {e}")

    # Try to load YARA rules for memory scanning
    yara_rules = None
    if use_yara_memory_scan:
        try:
            import yara
            yara_rules_path = Path(__file__).parent / 'Phase1-Detection' / 'yara-rules'
            if yara_rules_path.exists():
                rule_files = list(yara_rules_path.glob('*.yar')) + list(yara_rules_path.glob('*.yara'))
                if rule_files:
                    # Compile all YARA rules for memory scanning
                    filepaths = {f"rule_{i}": str(f) for i, f in enumerate(rule_files[:50])}  # Limit to 50 rules
                    yara_rules = yara.compile(filepaths=filepaths)
                    print(f"[Monitor] Loaded {len(filepaths)} YARA rules for memory scanning")
        except Exception as e:
            print(f"[Monitor] YARA memory scanning unavailable: {e}")

    print(f"\n[Monitor] Starting process scan...\n")
    print("=" * 80)
    proc_count = 0
    scanned_pe_count = 0

    for proc in psutil.process_iter(['pid', 'name', 'exe', 'cmdline', 'create_time']):
        info = proc.info
        proc_count += 1

        entry = {
            'pid': info.get('pid'),
            'name': info.get('name'),
            'exe': info.get('exe') or '',
            'cmdline': ' '.join(info.get('cmdline') or []),
            'create_time': datetime.fromtimestamp(info['create_time']).isoformat() + 'Z' if info.get('create_time') else None
        }
        processes.append(entry)

        # Log each process scan
        print(f"[Scan #{proc_count}] PID {info.get('pid'):>6} | {info.get('name', 'Unknown'):<30}", end='')

        # Check risky locations
        exe_lower = (info.get('exe') or '').lower()
        is_risky_location = any(p in exe_lower for p in risky_paths)
        if is_risky_location or entry['name'] in ['powershell.exe', 'cmd.exe']:
            print(f" | [WARNING] Risky location/shell", end='')
            suspicious.append({
                'pid': entry['pid'],
                'name': entry['name'],
                'reason': 'Running from temp/downloads' if is_risky_location else 'Shell process active',
                'exe': entry['exe'],
                'cmdline': entry['cmdline']
            })
        else:
            print(f" | [OK]", end='')

        # YARA memory scanning on process
        yara_checked = False
        if yara_rules and info.get('pid'):
            try:
                matches = yara_rules.match(pid=info['pid'], timeout=5)
                yara_checked = True
                if matches:
                    print(f" | [YARA DETECT: {matches[0].rule}]", end='')
                    for match in matches:
                        yara_memory_matches.append({
                            'pid': info['pid'],
                            'name': entry['name'],
                            'exe': entry['exe'],
                            'rule': match.rule,
                            'tags': match.tags,
                            'strings': [(s.identifier, s.instances) for s in match.strings]
                        })
                        suspicious.append({
                            'pid': info['pid'],
                            'name': entry['name'],
                            'reason': f'YARA memory match: {match.rule}',
                            'exe': entry['exe'],
                            'cmdline': entry['cmdline'],
                            'yara_rule': match.rule
                        })
            except (psutil.AccessDenied, psutil.NoSuchProcess):
                pass  # Skip processes we can't access
            except Exception:
                pass  # Skip errors silently for individual processes

        # ML model predictions on PE executable (Random Forest + Deep Learning)
        ml_scanned = False
        if info.get('exe') and os.path.exists(info['exe']):
            exe_path = info['exe']
            if exe_path.lower().endswith(('.exe', '.dll', '.sys')):
                # Check MongoDB if file already scanned
                file_hash = get_file_hash(exe_path) if db_collection is not None else None
                if file_hash and is_file_scanned(db_collection, file_hash):
                    skipped_count += 1
                    print(f" | [CACHED]", end='')
                    print()
                    continue

                scanned_pe_count += 1
                ml_scanned = True
                rf_malware = False
                dl_malware = False

                # Random Forest prediction
                if ml_model and ml_features:
                    try:
                        from file_checker import extract_info

                        pe_info = extract_info(exe_path)
                        if pe_info:
                            data = [pe_info.get(feat, 0) for feat in ml_features]
                            prediction = ml_model.predict([data])[0]
                            if prediction == 1:
                                rf_malware = True
                                print(f" | [RF: MALWARE]", end='')
                                ml_predictions.append({
                                    'pid': info['pid'],
                                    'name': entry['name'],
                                    'exe': entry['exe'],
                                    'prediction': 'MALWARE',
                                    'model': 'RandomForest',
                                    'confidence': 'Medium'
                                })
                            else:
                                print(f" | [RF: Clean]", end='')
                    except Exception:
                        pass

                # Deep Learning prediction (PyTorch)
                if deep_model and torch_available:
                    try:
                        with open(exe_path, 'rb') as f:
                            file_bytes = f.read(4096)  # Read first 4096 bytes

                        if len(file_bytes) > 0:
                            import torch
                            # Convert bytes to tensor
                            byte_values = list(file_bytes) + [256] * (4096 - len(file_bytes))  # Pad to 4096
                            input_tensor = torch.tensor([byte_values[:4096]], dtype=torch.long)

                            with torch.no_grad():
                                output = deep_model(input_tensor)
                                prob = torch.sigmoid(output).item()

                            if prob > 0.5:  # Malware threshold
                                dl_malware = True
                                print(f" | [DL: MALWARE {prob:.1%}]", end='')
                                ml_predictions.append({
                                    'pid': info['pid'],
                                    'name': entry['name'],
                                    'exe': entry['exe'],
                                    'prediction': 'MALWARE',
                                    'model': 'DeepLearning',
                                    'confidence': f'{prob:.1%}'
                                })
                            else:
                                print(f" | [DL: Clean {prob:.1%}]", end='')
                    except Exception:
                        pass

                # Add to suspicious if either model detects malware
                is_malicious = rf_malware or dl_malware
                if is_malicious:
                    models_detected = []
                    if rf_malware:
                        models_detected.append('RandomForest')
                    if dl_malware:
                        models_detected.append('DeepLearning')

                    suspicious.append({
                        'pid': info['pid'],
                        'name': entry['name'],
                        'reason': f'ML models detected malware: {", ".join(models_detected)}',
                        'exe': entry['exe'],
                        'cmdline': entry['cmdline'],
                        'ml_models': models_detected
                    })

                    # Trigger full ZIWIZ scan for malicious file
                    print(f" | [TRIGGERING FULL SCAN]", end='')
                    trigger_full_scan(exe_path)

                # Mark file as scanned in MongoDB
                if file_hash:
                    detection_info = {
                        'rf_malware': rf_malware,
                        'dl_malware': dl_malware,
                        'models': models_detected if is_malicious else []
                    }
                    mark_file_scanned(db_collection, exe_path, file_hash, is_malicious, detection_info)

        # End of line for this process
        print()

    print("=" * 80)
    print(f"\n[Monitor] Scan Complete!")
    print(f"  Total processes scanned: {proc_count}")
    print(f"  PE files analyzed with ML: {scanned_pe_count}")
    if skipped_count > 0:
        print(f"  Cached files (skipped): {skipped_count}")
    print(f"  Suspicious processes found: {len(suspicious)}")
    print(f"  YARA memory matches: {len(yara_memory_matches)}")
    print(f"  ML predictions (malware): {len(ml_predictions)}")

    return {
        'status': 'completed',
        'processes': processes,
        'suspicious': suspicious,
        'yara_memory_matches': yara_memory_matches,
        'ml_predictions': ml_predictions,
        'total_scanned': proc_count,
        'pe_scanned': scanned_pe_count
    }


def continuous_monitoring(interval_seconds=300, use_mongodb=True):
    """
    Perform recurring live monitoring of processes with detailed logging.
    """
    scan_number = 0
    print(f"\n[*] Starting continuous monitoring (interval: {interval_seconds}s)")
    print(f"[*] Press Ctrl+C to stop.\n")

    try:
        while True:
            scan_number += 1
            print("\n" + "=" * 80)
            print(f"[SCAN #{scan_number}] {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
            print("=" * 80)

            results = scan_running_tasks(use_yara_memory_scan=True, use_ml_model=True, use_mongodb=use_mongodb)

            if results.get('suspicious'):
                print("\n" + "!" * 80)
                print(f"[ALERT] {len(results.get('suspicious', []))} SUSPICIOUS PROCESSES DETECTED")
                print("!" * 80)
                for sus in results['suspicious']:
                    print(f"\n  [THREAT] PID {sus['pid']}: {sus['name']}")
                    print(f"           Reason: {sus['reason']}")
                    if sus.get('exe'):
                        print(f"           Path: {sus['exe'][:70]}")
                    if sus.get('ml_models'):
                        print(f"           Models: {', '.join(sus['ml_models'])}")
                print("!" * 80)

            print(f"\n[Monitor] Next scan in {interval_seconds}s... (Press Ctrl+C to stop)")
            time.sleep(interval_seconds)
    except KeyboardInterrupt:
        print("\n\n[*] Monitoring stopped by user.")
        print(f"[*] Total scans completed: {scan_number}")


if __name__ == '__main__':
    import argparse

    parser = argparse.ArgumentParser(description='ZIWIZ Live Process Monitor')
    parser.add_argument('--interval', type=int, default=300, help='Monitoring interval in seconds (default: 300)')
    parser.add_argument('--scan-once', action='store_true', help='Scan once and exit (no continuous monitoring)')
    parser.add_argument('--no-yara', action='store_true', help='Disable YARA memory scanning')
    parser.add_argument('--no-ml', action='store_true', help='Disable ML model scanning')
    parser.add_argument('--no-mongodb', action='store_true', help='Disable MongoDB deduplication and auto-scanning')

    args = parser.parse_args()

    print("=" * 80)
    print("ZIWIZ LIVE PROCESS MONITOR")
    print("=" * 80)
    print("Detection Methods:")
    print("  1. YARA Memory Scanning (in-memory malware)")
    print("  2. Random Forest ML (PE features)")
    print("  3. Deep Learning AttentionRCNN (raw bytes)")
    print("  4. MongoDB Deduplication (skip already scanned files)")
    print("  5. Auto Full-Scan (trigger ziwiz_scan.py for malicious files)")
    print("=" * 80)

    if args.scan_once:
        # Single scan
        print(f"\n[*] Starting single scan...\n")
        start = time.time()
        results = scan_running_tasks(
            use_yara_memory_scan=not args.no_yara,
            use_ml_model=not args.no_ml,
            use_mongodb=not args.no_mongodb
        )
        elapsed = time.time() - start

        print(f"\n{'='*80}")
        print(f"SCAN SUMMARY (completed in {elapsed:.1f}s)")
        print(f"{'='*80}")
        print(f"  Total processes scanned: {results.get('total_scanned', 0)}")
        print(f"  PE files analyzed with ML: {results.get('pe_scanned', 0)}")
        print(f"  Suspicious processes: {len(results.get('suspicious', []))}")
        print(f"  YARA memory matches: {len(results.get('yara_memory_matches', []))}")
        print(f"  ML malware predictions: {len(results.get('ml_predictions', []))}")
        print(f"{'='*80}")

        if results.get('suspicious'):
            print("\n" + "!" * 80)
            print(f"SUSPICIOUS PROCESSES DETECTED: {len(results.get('suspicious', []))}")
            print("!" * 80)
            for sus in results['suspicious']:
                print(f"\n  [THREAT] PID {sus['pid']}: {sus['name']}")
                print(f"           Reason: {sus['reason']}")
                if sus.get('exe'):
                    print(f"           Path: {sus['exe']}")
                if sus.get('ml_models'):
                    print(f"           Detected by: {', '.join(sus['ml_models'])}")
            print("!" * 80)
        else:
            print("\n[OK] No suspicious processes detected.")

        print(f"\n[*] Scan complete. Use continuous monitoring with:")
        print(f"    python ziwiz_live_monitor.py --interval {args.interval}")
    else:
        # Continuous monitoring
        continuous_monitoring(interval_seconds=args.interval, use_mongodb=not args.no_mongodb)
