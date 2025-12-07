#!/usr/bin/env python3
"""
Test script for enhanced detector
Validates false positive fixes and multi-format support
"""

import os
import sys
import json
import subprocess
from pathlib import Path
from datetime import datetime

def run_scan(file_path):
    """Run enhanced detector on a file"""
    try:
        result = subprocess.run(
            [sys.executable, 'enhanced_detector.py', '--file', file_path, '--format', 'json'],
            capture_output=True,
            text=True,
            timeout=30
        )

        # Parse JSON output
        output_lines = result.stdout.strip().split('\n')
        json_output = None
        for line in output_lines:
            if line.strip().startswith('{'):
                json_output = '\n'.join(output_lines[output_lines.index(line):])
                break

        if json_output:
            return json.loads(json_output)
        else:
            return {'error': 'No JSON output', 'stdout': result.stdout, 'stderr': result.stderr}

    except subprocess.TimeoutExpired:
        return {'error': 'Scan timeout'}
    except json.JSONDecodeError as e:
        return {'error': f'JSON parse error: {e}', 'stdout': result.stdout}
    except Exception as e:
        return {'error': str(e)}

def test_all_samples():
    """Test all samples and generate report"""
    test_dir = Path("../test_samples_enhanced")

    if not test_dir.exists():
        print("[ERROR] Test samples not found. Run create_test_files.py first.")
        return

    print("=" * 80)
    print("ENHANCED DETECTOR VALIDATION TEST")
    print("=" * 80)
    print(f"Test directory: {test_dir.absolute()}")
    print(f"Time: {datetime.now().isoformat()}")
    print()

    # Expected results
    expected_benign = [
        'benign_textfile.txt',
        'benign_script.py',
        'benign_archive.zip',
        'benign_pe.exe',
        'benign_app.apk',
        'benign_document.pdf'
    ]

    expected_malicious = [
        'eicar_test.txt',
        'suspicious_packed.exe',
        'suspicious_app.apk',
        'suspicious_archive.zip'
    ]

    results = {
        'benign': {'total': 0, 'correct': 0, 'false_positives': []},
        'malicious': {'total': 0, 'correct': 0, 'false_negatives': []},
        'details': []
    }

    # Test benign files
    print("TESTING BENIGN FILES (should be CLEAN):")
    print("-" * 80)

    for filename in expected_benign:
        filepath = test_dir / filename
        if not filepath.exists():
            print(f"  [WARN]  SKIP: {filename} (not found)")
            continue

        results['benign']['total'] += 1
        scan_result = run_scan(str(filepath))

        if 'error' in scan_result:
            status = f"[ERROR] ERROR: {scan_result['error']}"
            is_correct = False
        else:
            detected = scan_result.get('malware_detected', False)
            risk = scan_result.get('risk_level', 'unknown')
            confidence = scan_result.get('confidence_score', 0)

            if not detected or risk == 'low':
                status = f"[OK] PASS (Clean, Risk: {risk}, Confidence: {confidence}%)"
                is_correct = True
                results['benign']['correct'] += 1
            else:
                status = f"[X] FAIL (False Positive - detected as {risk}, Confidence: {confidence}%)"
                is_correct = False
                results['benign']['false_positives'].append({
                    'file': filename,
                    'risk': risk,
                    'confidence': confidence,
                    'indicators': scan_result.get('threat_indicators', [])
                })

        print(f"  {filename:30} {status}")

        results['details'].append({
            'file': filename,
            'expected': 'benign',
            'result': scan_result,
            'correct': is_correct
        })

    print()

    # Test malicious files
    print("TESTING SUSPICIOUS/MALICIOUS FILES (should be DETECTED):")
    print("-" * 80)

    for filename in expected_malicious:
        filepath = test_dir / filename
        if not filepath.exists():
            print(f"  [WARN]  SKIP: {filename} (not found)")
            continue

        results['malicious']['total'] += 1
        scan_result = run_scan(str(filepath))

        if 'error' in scan_result:
            status = f"[ERROR] ERROR: {scan_result['error']}"
            is_correct = False
        else:
            detected = scan_result.get('malware_detected', False)
            risk = scan_result.get('risk_level', 'unknown')
            confidence = scan_result.get('confidence_score', 0)

            if detected or risk in ['medium', 'high']:
                status = f"[OK] PASS (Detected, Risk: {risk}, Confidence: {confidence}%)"
                is_correct = True
                results['malicious']['correct'] += 1
            else:
                status = f"[X] FAIL (False Negative - missed detection)"
                is_correct = False
                results['malicious']['false_negatives'].append({
                    'file': filename,
                    'risk': risk,
                    'confidence': confidence
                })

        print(f"  {filename:30} {status}")

        results['details'].append({
            'file': filename,
            'expected': 'malicious',
            'result': scan_result,
            'correct': is_correct
        })

    print()
    print("=" * 80)
    print("TEST SUMMARY")
    print("=" * 80)

    # Benign files summary
    benign_total = results['benign']['total']
    benign_correct = results['benign']['correct']
    benign_accuracy = (benign_correct / benign_total * 100) if benign_total > 0 else 0

    print(f"Benign Files:      {benign_correct}/{benign_total} correct ({benign_accuracy:.1f}% accuracy)")
    if results['benign']['false_positives']:
        print(f"  False Positives: {len(results['benign']['false_positives'])}")
        for fp in results['benign']['false_positives']:
            print(f"    - {fp['file']} (Risk: {fp['risk']}, Confidence: {fp['confidence']}%)")
            if fp['indicators']:
                for indicator in fp['indicators']:
                    print(f"      - {indicator}")

    print()

    # Malicious files summary
    mal_total = results['malicious']['total']
    mal_correct = results['malicious']['correct']
    mal_accuracy = (mal_correct / mal_total * 100) if mal_total > 0 else 0

    print(f"Malicious Files:   {mal_correct}/{mal_total} correct ({mal_accuracy:.1f}% accuracy)")
    if results['malicious']['false_negatives']:
        print(f"  False Negatives: {len(results['malicious']['false_negatives'])}")
        for fn in results['malicious']['false_negatives']:
            print(f"    - {fn['file']} (Risk: {fn['risk']})")

    print()

    # Overall accuracy
    total_files = benign_total + mal_total
    total_correct = benign_correct + mal_correct
    overall_accuracy = (total_correct / total_files * 100) if total_files > 0 else 0

    print(f"Overall Accuracy:  {total_correct}/{total_files} ({overall_accuracy:.1f}%)")
    print()

    # Save detailed results
    report_file = Path("../test_results_enhanced.json")
    with open(report_file, 'w') as f:
        json.dump(results, f, indent=2)
    print(f"Detailed results saved to: {report_file.absolute()}")

    print("=" * 80)

    # Return success if accuracy is good
    if overall_accuracy >= 80:
        print("[OK] TEST PASSED (≥80% accuracy)")
        return 0
    else:
        print("[X] TEST FAILED (<80% accuracy)")
        return 1

def main():
    """Main entry point"""
    os.chdir(Path(__file__).parent)
    exit_code = test_all_samples()
    sys.exit(exit_code)

if __name__ == '__main__':
    main()
