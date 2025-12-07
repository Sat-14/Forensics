#!/usr/bin/env python3
"""
Complete Phase 1 Pipeline Test
Tests all samples through the integrated detector
"""

import os
import sys
import json
import subprocess
from pathlib import Path
from datetime import datetime


class PipelineTester:
    """Test the complete Phase 1 pipeline"""

    def __init__(self):
        self.base_dir = Path(__file__).parent.parent
        self.test_dir = self.base_dir / "test-samples"
        self.results_dir = self.base_dir / "test-results"
        self.results_dir.mkdir(exist_ok=True)
        self.detector_script = self.base_dir / "scripts" / "integrated_detector.py"

    def run_detector(self, file_path: Path):
        """Run integrated detector on a file"""
        try:
            cmd = [
                sys.executable,
                str(self.detector_script),
                "--file", str(file_path),
                "--format", "json"
            ]

            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=60
            )

            # Parse JSON output
            try:
                output = json.loads(result.stdout)
                return True, output
            except:
                # If JSON parsing fails, return the text
                return True, {'raw_output': result.stdout, 'stderr': result.stderr}

        except Exception as e:
            return False, {'error': str(e)}

    def test_all_samples(self):
        """Test all samples in test directory"""
        print("=" * 80)
        print("PHASE 1 COMPLETE PIPELINE TEST")
        print("=" * 80)
        print(f"Test Directory: {self.test_dir}")
        print(f"Results Directory: {self.results_dir}")
        print()

        # Get all test files
        test_files = sorted(self.test_dir.glob("*"))
        if not test_files:
            print("[ERROR] No test files found!")
            print(f"Run: python scripts/create_test_samples.py first")
            return

        print(f"Found {len(test_files)} test files")
        print()

        results = []

        for i, test_file in enumerate(test_files, 1):
            print("-" * 80)
            print(f"[{i}/{len(test_files)}] Testing: {test_file.name}")
            print("-" * 80)

            # Run detector
            success, output = self.run_detector(test_file)

            if not success:
                print(f"  [ERROR] Detection failed: {output.get('error', 'Unknown')}")
                results.append({
                    'file': test_file.name,
                    'status': 'error',
                    'error': output
                })
                continue

            # Extract key information
            if 'raw_output' in output:
                print(f"  [WARNING] JSON parsing failed, got text output")
                summary = {
                    'file': test_file.name,
                    'status': 'completed',
                    'malware_detected': 'unknown',
                    'raw': True
                }
            else:
                malware_detected = output.get('malware_detected', False)
                risk_level = output.get('risk_level', 'unknown')
                threat_indicators = output.get('threat_indicators', [])

                print(f"  Status: {'[!] MALWARE' if malware_detected else '[OK] CLEAN'}")
                print(f"  Risk Level: {risk_level.upper()}")
                if threat_indicators:
                    print(f"  Threats: {len(threat_indicators)}")
                    for threat in threat_indicators[:3]:
                        print(f"    - {threat}")

                # YARA results
                yara = output.get('scanners', {}).get('yara_advanced', {})
                yara_matches = len(yara.get('matches', []))
                if yara_matches > 0:
                    print(f"  YARA Matches: {yara_matches}")

                # PE results
                pe = output.get('scanners', {}).get('pe_advanced', {})
                if pe.get('is_pe'):
                    pe_score = pe.get('suspicious_score', 0)
                    print(f"  PE Suspicious Score: {pe_score}/100")

                # VirusTotal
                vt = output.get('scanners', {}).get('virustotal', {})
                if vt.get('status') == 'checked':
                    print(f"  VirusTotal: {vt.get('detection_rate', 'N/A')}")

                summary = {
                    'file': test_file.name,
                    'status': 'completed',
                    'malware_detected': malware_detected,
                    'risk_level': risk_level,
                    'threat_count': len(threat_indicators),
                    'yara_matches': yara_matches,
                    'pe_score': pe.get('suspicious_score', 0) if pe.get('is_pe') else None
                }

            results.append(summary)

            # Save detailed results
            result_file = self.results_dir / f"{test_file.name}.json"
            with open(result_file, 'w') as f:
                json.dump(output, f, indent=2)
            print(f"  Saved: {result_file.name}")
            print()

        # Generate summary report
        self.generate_summary_report(results)

    def generate_summary_report(self, results):
        """Generate summary report of all tests"""
        print("=" * 80)
        print("TEST SUMMARY REPORT")
        print("=" * 80)
        print()

        # Count by category
        total = len(results)
        completed = sum(1 for r in results if r['status'] == 'completed')
        errors = sum(1 for r in results if r['status'] == 'error')

        print(f"Total Tests: {total}")
        print(f"  Completed: {completed}")
        print(f"  Errors: {errors}")
        print()

        # Detection summary
        malware_detected = sum(1 for r in results if r.get('malware_detected') == True)
        clean = sum(1 for r in results if r.get('malware_detected') == False)

        print("Detection Results:")
        print(f"  Malware Detected: {malware_detected}")
        print(f"  Clean: {clean}")
        print()

        # Detailed results table
        print("Detailed Results:")
        print("-" * 80)
        print(f"{'File':<30} {'Detection':<12} {'Risk':<10} {'YARA':<8} {'PE Score':<10}")
        print("-" * 80)

        for r in results:
            if r['status'] != 'completed':
                print(f"{r['file']:<30} {'ERROR':<12} {'-':<10} {'-':<8} {'-':<10}")
                continue

            file_name = r['file'][:28] if len(r['file']) > 28 else r['file']
            detection = '[!] MALWARE' if r.get('malware_detected') else '[OK] CLEAN'
            risk = r.get('risk_level', 'N/A').upper()[:8]
            yara = str(r.get('yara_matches', 0))
            pe_score = str(r.get('pe_score', 'N/A'))[:8] if r.get('pe_score') is not None else 'N/A'

            print(f"{file_name:<30} {detection:<12} {risk:<10} {yara:<8} {pe_score:<10}")

        print("-" * 80)
        print()

        # Expected vs Actual
        print("Expected vs Actual Detection:")
        print("-" * 80)

        expected_malware = ['eicar_test.com', 'fake_suspicious.exe', 'fake_dangerous_imports.exe']
        expected_suspicious = ['suspicious_script.py', 'yara_test.txt']
        expected_clean = ['benign_text.txt', 'benign_script.py', 'fake_benign.exe']

        for r in results:
            if r['status'] != 'completed':
                continue

            file_name = r['file']
            actual = 'MALWARE' if r.get('malware_detected') else 'CLEAN'

            if file_name in expected_malware:
                expected = 'MALWARE'
            elif file_name in expected_suspicious:
                expected = 'SUSPICIOUS'
            else:
                expected = 'CLEAN'

            match = '[OK]' if (expected == actual or (expected == 'SUSPICIOUS' and actual == 'MALWARE')) else '[MISMATCH]'

            print(f"{match} {file_name:<30} Expected: {expected:<12} Got: {actual}")

        print("-" * 80)
        print()

        # Save summary
        summary_file = self.results_dir / "summary.json"
        with open(summary_file, 'w') as f:
            json.dump({
                'timestamp': datetime.now().isoformat(),
                'total_tests': total,
                'completed': completed,
                'errors': errors,
                'malware_detected': malware_detected,
                'clean': clean,
                'results': results
            }, f, indent=2)

        print(f"Summary saved to: {summary_file}")
        print()

        # Performance metrics
        print("Detection Performance:")
        risk_high = sum(1 for r in results if r.get('risk_level') == 'high')
        risk_medium = sum(1 for r in results if r.get('risk_level') == 'medium')
        risk_low = sum(1 for r in results if r.get('risk_level') == 'low')

        print(f"  High Risk: {risk_high}")
        print(f"  Medium Risk: {risk_medium}")
        print(f"  Low Risk: {risk_low}")
        print()

        # Scanner effectiveness
        yara_detections = sum(1 for r in results if r.get('yara_matches', 0) > 0)
        pe_high_score = sum(1 for r in results if r.get('pe_score', 0) and r['pe_score'] >= 60)

        print("Scanner Effectiveness:")
        print(f"  YARA Detections: {yara_detections}/{total}")
        print(f"  PE High Scores (>=60): {pe_high_score}/{total}")
        print()

        print("=" * 80)
        print("PHASE 1 PIPELINE TEST COMPLETE")
        print("=" * 80)


def main():
    tester = PipelineTester()
    tester.test_all_samples()


if __name__ == "__main__":
    main()
