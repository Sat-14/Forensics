"""
ZIWIZ Batch Scanner
Scans individual files or entire directories using the existing ziwiz_scan.py

Usage:
    python ziwiz_batch_scan.py <file_or_directory_path>
    python ziwiz_batch_scan.py "C:\\samples"
    python ziwiz_batch_scan.py "malware.exe"
"""

import os
import sys
import json
import shutil
from pathlib import Path
from datetime import datetime
import subprocess


def get_reports_dir():
    """Return the directory where batch scan reports should be stored."""
    env_dir = os.environ.get("ZIWIZ_REPORT_DIR")
    if env_dir:
        target = Path(env_dir)
    else:
        target = Path(__file__).parent / 'reports'
        subdir = os.environ.get("ZIWIZ_REPORT_SUBDIR", "").strip().strip("/\\")
        if subdir:
            target = target / subdir
    target.mkdir(parents=True, exist_ok=True)
    return target


class ZIWIZBatchScanner:
    """Batch file scanner using ziwiz_scan.py"""

    def __init__(self, target_path: str):
        self.target_path = Path(target_path)
        self.results = []
        self.scan_start_time = None
        self.scan_end_time = None

        # File extensions to scan (add more as needed)
        self.scannable_extensions = {
            '.exe', '.dll', '.sys', '.drv',  # Windows executables
            '.apk', '.dex',  # Android
            '.pdf', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx',  # Documents
            '.zip', '.rar', '.7z', '.tar', '.gz',  # Archives
            '.iso', '.img', '.vhd',  # Disk images
            '.bat', '.cmd', '.ps1', '.vbs', '.js',  # Scripts
            '.elf', '.so',  # Linux executables
            '.txt', '.log',  # Text files (for EICAR test)
        }

        # Maximum file size to scan (100 MB default)
        self.max_file_size = 100 * 1024 * 1024

    def is_scannable(self, file_path: Path) -> bool:
        """Check if file should be scanned"""
        # Check if it's a regular file
        if not file_path.is_file():
            return False

        # Check file size
        try:
            if file_path.stat().st_size > self.max_file_size:
                print(f"[SKIP] {file_path.name} - Too large ({file_path.stat().st_size:,} bytes)")
                return False
        except:
            return False

        # Check extension - if no extension, still allow it (could be malware)
        if file_path.suffix.lower() not in self.scannable_extensions:
            # Files without extensions are often malware samples - scan them anyway
            if not file_path.suffix:
                print(f"[INFO] {file_path.name} - No extension, scanning as potential malware sample")
                return True
            return False

        return True

    def get_files_to_scan(self) -> list:
        """Get list of files to scan from target path"""
        files_to_scan = []

        if self.target_path.is_file():
            # Single file
            if self.is_scannable(self.target_path):
                files_to_scan.append(self.target_path)
            else:
                print(f"[WARNING] File extension {self.target_path.suffix} not in scannable list")
                print(f"[INFO] Attempting to scan anyway...")
                files_to_scan.append(self.target_path)

        elif self.target_path.is_dir():
            # Directory - recursively find all files
            print(f"[*] Scanning directory: {self.target_path}")
            print(f"[*] Finding scannable files...")

            for root, dirs, files in os.walk(self.target_path):
                for file in files:
                    file_path = Path(root) / file
                    if self.is_scannable(file_path):
                        files_to_scan.append(file_path)

            print(f"[OK] Found {len(files_to_scan)} scannable files")
        else:
            print(f"[ERROR] Path not found: {self.target_path}")
            return []

        return files_to_scan

    def scan_file(self, file_path: Path) -> dict:
        """Scan a single file using ziwiz_scan.py"""
        print("\n" + "=" * 80)
        print(f"[SCAN] {file_path.name}")
        print("=" * 80)

        try:
            # Run ziwiz_scan.py as subprocess
            result = subprocess.run(
                [sys.executable, 'ziwiz_scan.py', str(file_path)],
                cwd=Path(__file__).parent,
                capture_output=True,
                text=True,
                timeout=300  # 5 minute timeout per file
            )

            # Parse output to determine if malware was detected
            output = result.stdout + result.stderr
            malware_detected = 'MALWARE DETECTED' in output
            is_clean = 'File is CLEAN' in output

            # Try to find the generated JSON report
            reports_dir = get_reports_dir()
            latest_json = None
            renamed_reports = {}

            if reports_dir.exists():
                json_files = sorted(reports_dir.glob('ziwiz_integrated_CASE-*.json'), key=os.path.getmtime, reverse=True)
                if json_files:
                    latest_json = json_files[0]

                    # Rename reports to include filename and timestamp (for both malware and clean)
                    original_name = latest_json.stem  # e.g., ziwiz_integrated_CASE-20251119-082930_20251119_082930

                    # Create sanitized filename (remove special chars, limit length)
                    safe_filename = "".join(c for c in file_path.stem if c.isalnum() or c in ('-', '_'))
                    if not safe_filename:
                        safe_filename = file_path.name.replace('.', '_')
                        safe_filename = "".join(c for c in safe_filename if c.isalnum() or c in ('-', '_'))
                    if not safe_filename:
                        safe_filename = "unnamed_file"

                    # Limit filename length to 100 chars
                    if len(safe_filename) > 100:
                        safe_filename = safe_filename[:100]

                    # Get current timestamp
                    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')

                    # New base name: filename_timestamp_status
                    if malware_detected:
                        new_base_name = f"{safe_filename}_{timestamp}_MALWARE"
                    elif is_clean:
                        new_base_name = f"{safe_filename}_{timestamp}_CLEAN"
                    else:
                        new_base_name = f"{safe_filename}_{timestamp}"

                    # Rename all report files (JSON, HTML, PDF, MD)
                    for ext in ['.json', '.html', '.pdf', '.md']:
                        old_file = latest_json.parent / (original_name + ext)
                        if old_file.exists():
                            new_file = latest_json.parent / (new_base_name + ext)
                            try:
                                shutil.move(str(old_file), str(new_file))
                                renamed_reports[ext] = str(new_file)
                                if ext == '.json':
                                    latest_json = new_file
                                print(f"[OK] Renamed report: {new_file.name}")
                            except Exception as e:
                                print(f"[WARNING] Could not rename {ext} report: {e}")

            scan_result = {
                'file_path': str(file_path),
                'file_name': file_path.name,
                'file_size': file_path.stat().st_size,
                'scan_time': datetime.now().isoformat(),
                'malware_detected': malware_detected,
                'is_clean': is_clean,
                'status': 'MALWARE' if malware_detected else 'CLEAN' if is_clean else 'ERROR',
                'report_file': str(latest_json) if latest_json else None,
                'exit_code': result.returncode
            }

            # Add renamed report paths if malware detected
            if renamed_reports:
                scan_result['reports'] = renamed_reports

            # Extract key info from JSON report if available
            if latest_json and latest_json.exists():
                try:
                    with open(latest_json, 'r') as f:
                        report_data = json.load(f)
                        scan_result['threat_level'] = report_data.get('executive_summary', {}).get('threat_level', 'N/A')
                        scan_result['techniques_observed'] = len(report_data.get('mitre_techniques', []))
                        scan_result['ioc_count'] = len(report_data.get('iocs', []))
                        scan_result['yara_matches'] = len([f for f in report_data.get('technical_findings', []) if 'YARA' in f.get('title', '')])
                except:
                    pass

            return scan_result

        except subprocess.TimeoutExpired:
            print(f"[TIMEOUT] Scan exceeded 5 minutes")
            return {
                'file_path': str(file_path),
                'file_name': file_path.name,
                'file_size': file_path.stat().st_size,
                'scan_time': datetime.now().isoformat(),
                'status': 'TIMEOUT',
                'malware_detected': False,
                'is_clean': False,
                'error': 'Scan timeout (5 minutes)'
            }

        except Exception as e:
            print(f"[ERROR] Scan failed: {e}")
            return {
                'file_path': str(file_path),
                'file_name': file_path.name,
                'file_size': file_path.stat().st_size if file_path.exists() else 0,
                'scan_time': datetime.now().isoformat(),
                'status': 'ERROR',
                'malware_detected': False,
                'is_clean': False,
                'error': str(e)
            }

    def run_batch_scan(self):
        """Run batch scan on all files"""
        self.scan_start_time = datetime.now()

        print("\n" + "=" * 80)
        print("ZIWIZ BATCH SCANNER")
        print("=" * 80)
        print(f"Target: {self.target_path}")
        print(f"Started: {self.scan_start_time.strftime('%Y-%m-%d %H:%M:%S')}")
        print("=" * 80)

        # Get files to scan
        files_to_scan = self.get_files_to_scan()

        if not files_to_scan:
            print("\n[ERROR] No files to scan!")
            return

        print(f"\n[*] Starting batch scan of {len(files_to_scan)} files...")
        print("=" * 80)

        # Scan each file
        for idx, file_path in enumerate(files_to_scan, 1):
            print(f"\n[Progress: {idx}/{len(files_to_scan)}]")
            result = self.scan_file(file_path)
            self.results.append(result)

        self.scan_end_time = datetime.now()
        self.generate_summary_report()

    def generate_summary_report(self):
        """Generate batch scan summary report"""
        print("\n\n" + "=" * 80)
        print("BATCH SCAN SUMMARY")
        print("=" * 80)

        # Calculate statistics
        total_scanned = len(self.results)
        malware_count = sum(1 for r in self.results if r['malware_detected'])
        clean_count = sum(1 for r in self.results if r['is_clean'])
        error_count = sum(1 for r in self.results if r['status'] == 'ERROR')
        timeout_count = sum(1 for r in self.results if r['status'] == 'TIMEOUT')

        duration = (self.scan_end_time - self.scan_start_time).total_seconds()

        print(f"\nScan Duration: {duration:.2f} seconds")
        print(f"Files Scanned: {total_scanned}")
        print(f"Malware Detected: {malware_count}")
        print(f"Clean Files: {clean_count}")
        print(f"Errors: {error_count}")
        print(f"Timeouts: {timeout_count}")

        # Malware detections
        if malware_count > 0:
            print("\n" + "-" * 80)
            print("MALWARE DETECTIONS:")
            print("-" * 80)
            for result in self.results:
                if result['malware_detected']:
                    print(f"\n[!] {result['file_name']}")
                    print(f"    Path: {result['file_path']}")
                    print(f"    Threat Level: {result.get('threat_level', 'N/A')}")
                    print(f"    YARA Matches: {result.get('yara_matches', 0)}")
                    print(f"    IOCs: {result.get('ioc_count', 0)}")

                    # Show all renamed report files if available
                    if result.get('reports'):
                        print(f"    Reports Generated:")
                        for ext, path in result['reports'].items():
                            print(f"      {ext.upper()}: {path}")
                    elif result.get('report_file'):
                        print(f"    Report: {result['report_file']}")

        # Errors
        if error_count > 0 or timeout_count > 0:
            print("\n" + "-" * 80)
            print("ERRORS/TIMEOUTS:")
            print("-" * 80)
            for result in self.results:
                if result['status'] in ['ERROR', 'TIMEOUT']:
                    print(f"\n[X] {result['file_name']}")
                    print(f"    Status: {result['status']}")
                    if result.get('error'):
                        print(f"    Error: {result['error']}")

        # Save JSON summary
        summary_dir = get_reports_dir()
        summary_file = summary_dir / f'batch_scan_summary_{self.scan_start_time.strftime("%Y%m%d_%H%M%S")}.json'
        summary_file.parent.mkdir(parents=True, exist_ok=True)

        summary_data = {
            'scan_info': {
                'target_path': str(self.target_path),
                'start_time': self.scan_start_time.isoformat(),
                'end_time': self.scan_end_time.isoformat(),
                'duration_seconds': duration
            },
            'statistics': {
                'total_scanned': total_scanned,
                'malware_detected': malware_count,
                'clean_files': clean_count,
                'errors': error_count,
                'timeouts': timeout_count
            },
            'results': self.results
        }

        with open(summary_file, 'w') as f:
            json.dump(summary_data, f, indent=2)

        print("\n" + "=" * 80)
        print(f"[OK] Summary report saved: {summary_file}")
        print("=" * 80)


def main():
    if len(sys.argv) < 2:
        print("Usage: python ziwiz_batch_scan.py <file_or_directory_path>")
        print("\nExamples:")
        print('  python ziwiz_batch_scan.py "C:\\\\samples"')
        print('  python ziwiz_batch_scan.py "malware.exe"')
        print('  python ziwiz_batch_scan.py "Phase1-Detection/test_samples_enhanced"')
        sys.exit(1)

    target_path = sys.argv[1]

    scanner = ZIWIZBatchScanner(target_path)
    scanner.run_batch_scan()


if __name__ == "__main__":
    main()
