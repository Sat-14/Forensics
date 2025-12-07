#!/usr/bin/env python3
"""
Phase 1 & Phase 2 Integration Script
=====================================
Integrates malware detection (Phase 1) with metadata extraction (Phase 2).

Workflow:
1. Run Phase 1 detection on files
2. For detected malware, extract metadata (Phase 2)
3. Correlate detection results with metadata
4. Generate unified forensic report

Usage:
  python phase1_phase2_integration.py --file suspicious.exe
  python phase1_phase2_integration.py --directory C:\\Downloads --recursive
  python phase1_phase2_integration.py --phase1-results detections.json
"""

import os
import sys
import json
import argparse
import subprocess
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Optional

# Add Phase 1 to path
phase1_dir = Path(__file__).parent.parent.parent / "Phase1-Detection"
sys.path.insert(0, str(phase1_dir / "scripts"))


class Phase1Phase2Integration:
    """Integrate Phase 1 detection with Phase 2 metadata extraction"""

    def __init__(self):
        self.phase1_dir = Path(__file__).parent.parent.parent / "Phase1-Detection"
        self.phase2_dir = Path(__file__).parent.parent
        self.phase1_detector = self.phase1_dir / "scripts" / "integrated_detector.py"
        self.phase2_extractor = self.phase2_dir / "scripts" / "metadata_extractor.py"

    def run_phase1_detection(self, file_path: str) -> Dict:
        """Run Phase 1 malware detection"""
        print(f"\n[Phase 1] Running malware detection on: {file_path}")
        print("=" * 80)

        if not self.phase1_detector.exists():
            return {
                'error': 'Phase 1 detector not found',
                'path': str(self.phase1_detector)
            }

        try:
            # Run Phase 1 integrated detector
            cmd = [
                sys.executable,
                str(self.phase1_detector),
                '--file', file_path,
                '--format', 'json'
            ]

            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=60
            )

            if result.returncode == 0:
                # Parse JSON output
                try:
                    detection_data = json.loads(result.stdout)
                    print(f"[+] Phase 1 detection complete")
                    return detection_data
                except json.JSONDecodeError:
                    # Fallback if output is not JSON
                    return {
                        'scanner': 'phase1_integrated',
                        'output': result.stdout,
                        'detection': 'unknown'
                    }
            else:
                print(f"[!] Phase 1 detection failed: {result.stderr}")
                return {
                    'error': 'Phase 1 execution failed',
                    'stderr': result.stderr
                }

        except Exception as e:
            print(f"[!] Phase 1 detection error: {e}")
            return {'error': str(e)}

    def run_phase2_extraction(self, file_path: str, assess_risk: bool = True) -> Dict:
        """Run Phase 2 metadata extraction"""
        print(f"\n[Phase 2] Extracting metadata from: {file_path}")
        print("=" * 80)

        if not self.phase2_extractor.exists():
            return {
                'error': 'Phase 2 extractor not found',
                'path': str(self.phase2_extractor)
            }

        try:
            # Run Phase 2 metadata extractor
            cmd = [
                sys.executable,
                str(self.phase2_extractor),
                '--file', file_path,
                '--format', 'json'
            ]

            if assess_risk:
                cmd.append('--assess-risk')

            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=60
            )

            if result.returncode == 0:
                # Parse JSON output
                try:
                    metadata = json.loads(result.stdout)
                    print(f"[+] Phase 2 extraction complete")
                    return metadata
                except json.JSONDecodeError:
                    return {
                        'error': 'Failed to parse Phase 2 output',
                        'output': result.stdout
                    }
            else:
                print(f"[!] Phase 2 extraction failed: {result.stderr}")
                return {
                    'error': 'Phase 2 execution failed',
                    'stderr': result.stderr
                }

        except Exception as e:
            print(f"[!] Phase 2 extraction error: {e}")
            return {'error': str(e)}

    def correlate_results(self, file_path: str, phase1_results: Dict,
                         phase2_results: Dict) -> Dict:
        """Correlate Phase 1 detection with Phase 2 metadata"""
        print(f"\n[Correlation] Analyzing combined results")
        print("=" * 80)

        correlation = {
            'file_path': file_path,
            'file_name': os.path.basename(file_path),
            'analysis_timestamp': datetime.utcnow().isoformat() + 'Z',
            'phase1_detection': {},
            'phase2_metadata': {},
            'correlation_analysis': {},
            'threat_level': 'unknown',
            'threat_score': 0,
            'recommended_actions': []
        }

        # Extract Phase 1 detection info
        if 'error' not in phase1_results:
            correlation['phase1_detection'] = {
                'malware_detected': phase1_results.get('malware_detected', False),
                'yara_matches': len(phase1_results.get('yara_results', {}).get('matches', [])),
                'pe_suspicious': phase1_results.get('pe_analysis', {}).get('suspicious', False),
                'virustotal_positives': phase1_results.get('virustotal', {}).get('positives', 0)
            }

        # Extract Phase 2 metadata info
        if 'error' not in phase2_results and 'results' in phase2_results:
            if phase2_results['results']:
                result = phase2_results['results'][0]
                correlation['phase2_metadata'] = {
                    'sha256': result.get('hashes', {}).get('sha256'),
                    'file_size': result.get('file_metadata', {}).get('file_size', 0),
                    'zone_id': result.get('zone_identifier', {}).get('zone_id'),
                    'download_url': result.get('zone_identifier', {}).get('host_url'),
                    'risk_level': result.get('risk_assessment', {}).get('risk_level'),
                    'risk_score': result.get('risk_assessment', {}).get('risk_score', 0),
                    'metadata_sources': result.get('metadata_sources', [])
                }

        # Correlation analysis
        correlation_points = []
        threat_score = 0

        # Malware detected + downloaded from Internet
        if (correlation['phase1_detection'].get('malware_detected') and
            correlation['phase2_metadata'].get('zone_id') == 3):
            correlation_points.append('Malware detected AND downloaded from Internet (Zone 3)')
            threat_score += 40

        # YARA matches + suspicious download URL
        yara_count = correlation['phase1_detection'].get('yara_matches', 0)
        download_url = correlation['phase2_metadata'].get('download_url', '')
        if yara_count > 0 and download_url:
            suspicious_patterns = ['malware', 'crack', 'keygen', 'hack', 'payload', 'exploit']
            if any(pattern in download_url.lower() for pattern in suspicious_patterns):
                correlation_points.append(f'YARA detected ({yara_count} rules) AND suspicious download URL')
                threat_score += 30

        # PE suspicious + packed + not signed
        pe_suspicious = correlation['phase1_detection'].get('pe_suspicious', False)
        if pe_suspicious:
            correlation_points.append('PE file flagged as suspicious by Phase 1')
            threat_score += 20

        # High risk from Phase 2
        phase2_risk = correlation['phase2_metadata'].get('risk_level', 'low')
        if phase2_risk in ['high', 'critical']:
            correlation_points.append(f'Phase 2 risk assessment: {phase2_risk.upper()}')
            threat_score += 15

        # VirusTotal positives
        vt_positives = correlation['phase1_detection'].get('virustotal_positives', 0)
        if vt_positives > 0:
            correlation_points.append(f'VirusTotal: {vt_positives} engines detected malware')
            threat_score += min(vt_positives * 2, 30)

        correlation['correlation_analysis']['findings'] = correlation_points
        correlation['threat_score'] = min(threat_score, 100)

        # Determine threat level
        if threat_score >= 80:
            correlation['threat_level'] = 'critical'
        elif threat_score >= 60:
            correlation['threat_level'] = 'high'
        elif threat_score >= 40:
            correlation['threat_level'] = 'medium'
        elif threat_score >= 20:
            correlation['threat_level'] = 'low'
        else:
            correlation['threat_level'] = 'minimal'

        # Recommended actions
        if correlation['threat_level'] in ['critical', 'high']:
            correlation['recommended_actions'] = [
                'QUARANTINE file immediately',
                'Block download source URL in firewall',
                'Scan system for additional infections',
                'Report to security team',
                'Preserve forensic evidence'
            ]
        elif correlation['threat_level'] == 'medium':
            correlation['recommended_actions'] = [
                'Isolate file for further analysis',
                'Monitor for suspicious behavior',
                'Verify with additional AV engines'
            ]
        else:
            correlation['recommended_actions'] = [
                'Continue monitoring',
                'Validate with security policy'
            ]

        return correlation

    def generate_report(self, correlation: Dict, output_file: Optional[str] = None) -> str:
        """Generate unified forensic report"""
        report = []
        report.append("=" * 80)
        report.append("PHASE 1 + PHASE 2 INTEGRATED FORENSIC REPORT")
        report.append("=" * 80)
        report.append(f"File: {correlation['file_name']}")
        report.append(f"Path: {correlation['file_path']}")
        report.append(f"Analysis Time: {correlation['analysis_timestamp']}")
        report.append("")

        # Phase 1 Detection Summary
        report.append("-" * 80)
        report.append("PHASE 1: MALWARE DETECTION")
        report.append("-" * 80)
        phase1 = correlation['phase1_detection']
        report.append(f"Malware Detected: {'YES' if phase1.get('malware_detected') else 'NO'}")
        report.append(f"YARA Rule Matches: {phase1.get('yara_matches', 0)}")
        report.append(f"PE Analysis: {'SUSPICIOUS' if phase1.get('pe_suspicious') else 'CLEAN'}")
        report.append(f"VirusTotal Positives: {phase1.get('virustotal_positives', 0)}")
        report.append("")

        # Phase 2 Metadata Summary
        report.append("-" * 80)
        report.append("PHASE 2: METADATA EXTRACTION")
        report.append("-" * 80)
        phase2 = correlation['phase2_metadata']
        report.append(f"SHA256: {phase2.get('sha256', 'N/A')}")
        report.append(f"File Size: {phase2.get('file_size', 0):,} bytes")

        zone_id = phase2.get('zone_id')
        if zone_id is not None:
            zone_names = {0: 'Local Machine', 1: 'Intranet', 2: 'Trusted', 3: 'Internet', 4: 'Restricted'}
            report.append(f"Zone.Identifier: Zone {zone_id} ({zone_names.get(zone_id, 'Unknown')})")
            if phase2.get('download_url'):
                report.append(f"Download URL: {phase2['download_url']}")

        report.append(f"Risk Level: {(phase2.get('risk_level', 'unknown')).upper()}")
        report.append(f"Risk Score: {phase2.get('risk_score', 0)}/100")
        report.append(f"Metadata Sources: {', '.join(phase2.get('metadata_sources', []))}")
        report.append("")

        # Correlation Analysis
        report.append("-" * 80)
        report.append("CORRELATION ANALYSIS")
        report.append("-" * 80)
        report.append(f"Threat Level: {correlation['threat_level'].upper()}")
        report.append(f"Threat Score: {correlation['threat_score']}/100")
        report.append("")

        findings = correlation['correlation_analysis'].get('findings', [])
        if findings:
            report.append("Key Findings:")
            for idx, finding in enumerate(findings, 1):
                report.append(f"  {idx}. {finding}")
        else:
            report.append("No significant correlation found between Phase 1 and Phase 2.")
        report.append("")

        # Recommended Actions
        report.append("-" * 80)
        report.append("RECOMMENDED ACTIONS")
        report.append("-" * 80)
        for idx, action in enumerate(correlation['recommended_actions'], 1):
            report.append(f"  {idx}. {action}")
        report.append("")
        report.append("=" * 80)

        report_text = "\n".join(report)

        # Save to file if specified
        if output_file:
            with open(output_file, 'w') as f:
                f.write(report_text)
            print(f"\n[+] Report saved to: {output_file}")

        return report_text

    def analyze_file(self, file_path: str, output_format: str = 'text',
                    output_file: Optional[str] = None) -> Dict:
        """Complete analysis: Phase 1 + Phase 2 + Correlation"""
        print("\n" + "=" * 80)
        print("INTEGRATED FORENSIC ANALYSIS")
        print("=" * 80)
        print(f"Target: {file_path}")
        print(f"Timestamp: {datetime.utcnow().isoformat()}Z")

        # Run Phase 1
        phase1_results = self.run_phase1_detection(file_path)

        # Run Phase 2
        phase2_results = self.run_phase2_extraction(file_path, assess_risk=True)

        # Correlate results
        correlation = self.correlate_results(file_path, phase1_results, phase2_results)

        # Generate report
        if output_format == 'text':
            report_text = self.generate_report(correlation, output_file)
            if not output_file:
                print("\n" + report_text)
        elif output_format == 'json':
            correlation_json = json.dumps({
                'correlation': correlation,
                'phase1_raw': phase1_results,
                'phase2_raw': phase2_results
            }, indent=2)

            if output_file:
                with open(output_file, 'w') as f:
                    f.write(correlation_json)
                print(f"\n[+] JSON report saved to: {output_file}")
            else:
                print(correlation_json)

        return correlation


def main():
    parser = argparse.ArgumentParser(
        description='Integrated Phase 1 + Phase 2 Forensic Analysis',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__
    )

    parser.add_argument('--file', '-f', required=True,
                       help='File to analyze')
    parser.add_argument('--output', '-o',
                       help='Output report file')
    parser.add_argument('--format', choices=['text', 'json'], default='text',
                       help='Output format (default: text)')

    args = parser.parse_args()

    if not os.path.exists(args.file):
        print(f"Error: File not found: {args.file}")
        sys.exit(1)

    # Run integrated analysis
    integration = Phase1Phase2Integration()
    integration.analyze_file(
        args.file,
        output_format=args.format,
        output_file=args.output
    )


if __name__ == '__main__':
    main()
