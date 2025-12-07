#!/usr/bin/env python3
"""
Unified Analysis Script - Integrates All 3 Phases
Combines Phase 1 (Detection), Phase 2 (Metadata), and Phase 3 (Path Reconstruction)

Complete Workflow:
1. Phase 1: Malware Detection (YARA, PE, VirusTotal)
2. Phase 2: Metadata Extraction (EXIF, Zone.Identifier, Browser, Hashes)
3. Phase 3: Path Reconstruction (MFT, USN, Timeline, Process Tree)

Generates comprehensive forensic report with:
- Malware detection results
- File metadata and provenance
- Complete attack timeline
- Attack path reconstruction
- Process execution trees
- Indicators of Compromise (IOCs)

Author: ZIWIZ Forensic Pipeline
License: MIT
"""

import argparse
import json
import sys
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional

class UnifiedForensicAnalyzer:
    """Unified analyzer integrating all 3 phases"""

    def __init__(self):
        """Initialize unified analyzer"""
        self.results = {
            'phase1_detection': {},
            'phase2_metadata': {},
            'phase3_timeline': {},
            'phase3_attack_chains': {},
            'phase3_process_tree': {},
            'phase3_execution_trace': {},
        }
        self.correlation = {}
        self.iocs = {
            'file_hashes': set(),
            'urls': set(),
            'ip_addresses': set(),
            'domains': set(),
            'file_paths': set(),
            'registry_keys': set(),
            'process_names': set(),
        }

    def run_phase1_detection(self, file_path: str) -> Dict:
        """
        Run Phase 1 malware detection

        Args:
            file_path: Path to file to analyze

        Returns:
            Detection results
        """
        print("\n" + "="*60)
        print("PHASE 1: MALWARE DETECTION")
        print("="*60)

        phase1_script = Path(__file__).parent.parent.parent / 'Phase1-Detection' / 'scripts' / 'integrated_detector.py'

        if not phase1_script.exists():
            print(f"[!] Phase 1 script not found: {phase1_script}")
            return {}

        print(f"[*] Running Phase 1 detection: {file_path}")

        # Import and run Phase 1
        import subprocess
        result = subprocess.run(
            [sys.executable, str(phase1_script), '--file', file_path, '--format', 'json'],
            capture_output=True,
            text=True
        )

        if result.returncode == 0 and result.stdout:
            try:
                detection = json.loads(result.stdout)
                self.results['phase1_detection'] = detection

                # Extract IOCs
                if detection.get('hashes'):
                    for hash_type, hash_val in detection['hashes'].items():
                        self.iocs['file_hashes'].add(f"{hash_type.upper()}:{hash_val}")

                print(f"[+] Phase 1 completed: Malware={'DETECTED' if detection.get('malware_detected') else 'NOT DETECTED'}")
                return detection

            except json.JSONDecodeError as e:
                print(f"[!] Error parsing Phase 1 output: {e}")
                return {}
        else:
            print(f"[!] Phase 1 detection failed: {result.stderr}")
            return {}

    def run_phase2_metadata(self, file_path: str) -> Dict:
        """
        Run Phase 2 metadata extraction

        Args:
            file_path: Path to file to analyze

        Returns:
            Metadata results
        """
        print("\n" + "="*60)
        print("PHASE 2: METADATA EXTRACTION")
        print("="*60)

        phase2_script = Path(__file__).parent.parent.parent / 'Phase2-Metadata' / 'scripts' / 'metadata_extractor.py'

        if not phase2_script.exists():
            print(f"[!] Phase 2 script not found: {phase2_script}")
            return {}

        print(f"[*] Running Phase 2 metadata extraction: {file_path}")

        import subprocess
        result = subprocess.run(
            [sys.executable, str(phase2_script), '--file', file_path, '--assess-risk', '--format', 'json'],
            capture_output=True,
            text=True
        )

        if result.returncode == 0 and result.stdout:
            try:
                metadata = json.loads(result.stdout)
                self.results['phase2_metadata'] = metadata

                # Extract IOCs
                if metadata.get('hashes'):
                    for hash_type, hash_val in metadata['hashes'].items():
                        self.iocs['file_hashes'].add(f"{hash_type.upper()}:{hash_val}")

                zone_info = metadata.get('zone_identifier', {})
                if zone_info.get('host_url'):
                    self.iocs['urls'].add(zone_info['host_url'])
                if zone_info.get('referrer_url'):
                    self.iocs['urls'].add(zone_info['referrer_url'])

                print(f"[+] Phase 2 completed: Risk={metadata.get('risk_assessment', {}).get('risk_level', 'Unknown')}")
                return metadata

            except json.JSONDecodeError as e:
                print(f"[!] Error parsing Phase 2 output: {e}")
                return {}
        else:
            print(f"[!] Phase 2 metadata extraction failed: {result.stderr}")
            return {}

    def run_phase3_timeline(self, mft_file: str = None, usn_file: str = None) -> Dict:
        """
        Run Phase 3 timeline aggregation

        Args:
            mft_file: Path to MFT timeline JSON
            usn_file: Path to USN journal JSON

        Returns:
            Timeline results
        """
        print("\n" + "="*60)
        print("PHASE 3: TIMELINE AGGREGATION")
        print("="*60)

        if not mft_file:
            print("[!] MFT file not provided, skipping Phase 3 timeline")
            return {}

        aggregator_script = Path(__file__).parent / 'timeline_aggregator.py'

        if not aggregator_script.exists():
            print(f"[!] Timeline aggregator script not found: {aggregator_script}")
            return {}

        print(f"[*] Aggregating timeline from MFT and other sources...")

        # Build command
        cmd = [sys.executable, str(aggregator_script), '--mft', mft_file]

        if usn_file:
            cmd.extend(['--usn', usn_file])

        # Add Phase 1 and Phase 2 results if available
        import tempfile
        temp_files = []

        if self.results['phase1_detection']:
            phase1_temp = tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False)
            json.dump(self.results['phase1_detection'], phase1_temp)
            phase1_temp.close()
            cmd.extend(['--phase1', phase1_temp.name])
            temp_files.append(phase1_temp.name)

        if self.results['phase2_metadata']:
            phase2_temp = tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False)
            json.dump(self.results['phase2_metadata'], phase2_temp)
            phase2_temp.close()
            cmd.extend(['--phase2', phase2_temp.name])
            temp_files.append(phase2_temp.name)

        timeline_output = tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False)
        timeline_output.close()
        cmd.extend(['--output', timeline_output.name, '--format', 'json'])

        import subprocess
        result = subprocess.run(cmd, capture_output=True, text=True)

        # Clean up temp files
        for temp_file in temp_files:
            Path(temp_file).unlink(missing_ok=True)

        if result.returncode == 0:
            try:
                with open(timeline_output.name, 'r') as f:
                    timeline = json.load(f)

                self.results['phase3_timeline'] = timeline
                Path(timeline_output.name).unlink(missing_ok=True)

                print(f"[+] Phase 3 timeline completed: {len(timeline.get('timeline', []))} events")
                return timeline

            except json.JSONDecodeError as e:
                print(f"[!] Error parsing timeline output: {e}")
                Path(timeline_output.name).unlink(missing_ok=True)
                return {}
        else:
            print(f"[!] Timeline aggregation failed: {result.stderr}")
            Path(timeline_output.name).unlink(missing_ok=True)
            return {}

    def run_phase3_path_reconstruction(self, timeline_file: str = None) -> Dict:
        """
        Run Phase 3 attack path reconstruction

        Args:
            timeline_file: Path to aggregated timeline JSON

        Returns:
            Attack chain results
        """
        print("\n" + "="*60)
        print("PHASE 3: ATTACK PATH RECONSTRUCTION")
        print("="*60)

        if not timeline_file and not self.results.get('phase3_timeline'):
            print("[!] Timeline data not available, skipping path reconstruction")
            return {}

        reconstructor_script = Path(__file__).parent / 'path_reconstructor.py'

        if not reconstructor_script.exists():
            print(f"[!] Path reconstructor script not found: {reconstructor_script}")
            return {}

        print(f"[*] Reconstructing attack paths...")

        # Use provided timeline file or save current timeline
        import tempfile
        temp_timeline = None

        if timeline_file:
            timeline_input = timeline_file
        elif self.results.get('phase3_timeline'):
            temp_timeline = tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False)
            json.dump(self.results['phase3_timeline'], temp_timeline)
            temp_timeline.close()
            timeline_input = temp_timeline.name
        else:
            return {}

        chains_output = tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False)
        chains_output.close()

        import subprocess
        result = subprocess.run(
            [sys.executable, str(reconstructor_script),
             '--timeline', timeline_input,
             '--output', chains_output.name],
            capture_output=True,
            text=True
        )

        if temp_timeline:
            Path(temp_timeline.name).unlink(missing_ok=True)

        if result.returncode == 0:
            try:
                with open(chains_output.name, 'r') as f:
                    chains = json.load(f)

                self.results['phase3_attack_chains'] = chains
                Path(chains_output.name).unlink(missing_ok=True)

                # Extract IOCs from attack chains
                for chain in chains.get('attack_chains', []):
                    indicators = chain.get('indicators', {})
                    for url in indicators.get('urls', []):
                        self.iocs['urls'].add(url)
                    for file_path in indicators.get('file_paths', []):
                        self.iocs['file_paths'].add(file_path)

                print(f"[+] Path reconstruction completed: {len(chains.get('attack_chains', []))} chains identified")
                return chains

            except json.JSONDecodeError as e:
                print(f"[!] Error parsing attack chains: {e}")
                Path(chains_output.name).unlink(missing_ok=True)
                return {}
        else:
            print(f"[!] Path reconstruction failed: {result.stderr}")
            Path(chains_output.name).unlink(missing_ok=True)
            return {}

    def correlate_results(self) -> Dict:
        """
        Correlate results from all phases

        Returns:
            Correlation analysis
        """
        print("\n" + "="*60)
        print("CORRELATING RESULTS")
        print("="*60)

        correlation = {
            'timestamp': datetime.utcnow().isoformat() + 'Z',
            'threat_score': 0,
            'threat_level': 'MINIMAL',
            'findings': [],
            'recommendations': [],
        }

        score = 0

        # Phase 1 detection results
        phase1 = self.results.get('phase1_detection', {})
        if phase1.get('malware_detected'):
            score += 40
            correlation['findings'].append({
                'phase': 'Phase 1',
                'finding': 'Malware detected',
                'severity': 'CRITICAL',
                'details': {
                    'yara_matches': len(phase1.get('scanners', {}).get('yara_advanced', {}).get('matches', [])),
                    'pe_score': phase1.get('scanners', {}).get('pe_advanced', {}).get('suspicious_score', 0),
                    'vt_detections': phase1.get('scanners', {}).get('virustotal', {}).get('malicious', 0),
                }
            })
            correlation['recommendations'].append("Quarantine and delete malicious file immediately")

        # Phase 2 metadata results
        phase2 = self.results.get('phase2_metadata', {})
        zone_info = phase2.get('zone_identifier', {})
        if zone_info.get('zone_id') in [3, 4]:
            score += 15
            correlation['findings'].append({
                'phase': 'Phase 2',
                'finding': 'File downloaded from Internet',
                'severity': 'HIGH' if zone_info.get('zone_id') == 4 else 'MEDIUM',
                'details': {
                    'zone_id': zone_info.get('zone_id'),
                    'download_url': zone_info.get('host_url'),
                    'referrer': zone_info.get('referrer_url'),
                }
            })
            correlation['recommendations'].append("Investigate download source and referrer URL")

        risk_assessment = phase2.get('risk_assessment', {})
        if risk_assessment.get('risk_level') in ['high', 'critical']:
            score += 20
            correlation['findings'].append({
                'phase': 'Phase 2',
                'finding': 'High risk metadata detected',
                'severity': 'HIGH',
                'details': risk_assessment
            })

        # Phase 3 attack chains
        attack_chains = self.results.get('phase3_attack_chains', {})
        chains = attack_chains.get('attack_chains', [])

        critical_chains = sum(1 for c in chains if c.get('risk_level') == 'CRITICAL')
        if critical_chains > 0:
            score += 25
            correlation['findings'].append({
                'phase': 'Phase 3',
                'finding': f'{critical_chains} critical attack chain(s) identified',
                'severity': 'CRITICAL',
                'details': {
                    'total_chains': len(chains),
                    'critical_chains': critical_chains,
                }
            })
            correlation['recommendations'].append("Review attack chains for persistence mechanisms and lateral movement")

        # Calculate final threat level
        score = min(score, 100)
        correlation['threat_score'] = score

        if score >= 80:
            correlation['threat_level'] = 'CRITICAL'
            correlation['recommendations'].insert(0, "IMMEDIATE ACTION REQUIRED - System may be compromised")
        elif score >= 60:
            correlation['threat_level'] = 'HIGH'
            correlation['recommendations'].insert(0, "Urgent investigation required")
        elif score >= 40:
            correlation['threat_level'] = 'MEDIUM'
        elif score >= 20:
            correlation['threat_level'] = 'LOW'

        self.correlation = correlation

        print(f"[+] Correlation completed: Threat Level = {correlation['threat_level']} ({score}/100)")

        return correlation

    def generate_comprehensive_report(self, output_file: str):
        """
        Generate comprehensive forensic report (JSON)

        Args:
            output_file: Output file path
        """
        print(f"\n[*] Generating comprehensive forensic report: {output_file}")

        report = {
            'report_metadata': {
                'generated_at': datetime.utcnow().isoformat() + 'Z',
                'ziwiz_version': '1.0.0',
                'phases_executed': [],
            },
            'executive_summary': {
                'threat_score': self.correlation.get('threat_score', 0),
                'threat_level': self.correlation.get('threat_level', 'UNKNOWN'),
                'malware_detected': self.results.get('phase1_detection', {}).get('malware_detected', False),
                'attack_chains_identified': len(self.results.get('phase3_attack_chains', {}).get('attack_chains', [])),
                'total_iocs': sum(len(v) for v in self.iocs.values()),
            },
            'phase1_detection': self.results.get('phase1_detection', {}),
            'phase2_metadata': self.results.get('phase2_metadata', {}),
            'phase3_timeline': {
                'total_events': len(self.results.get('phase3_timeline', {}).get('timeline', [])),
                'summary': self.results.get('phase3_timeline', {}).get('summary', {}),
            },
            'phase3_attack_chains': self.results.get('phase3_attack_chains', {}),
            'phase3_process_tree': self.results.get('phase3_process_tree', {}),
            'phase3_execution_trace': self.results.get('phase3_execution_trace', {}),
            'correlation_analysis': self.correlation,
            'indicators_of_compromise': {k: list(v) for k, v in self.iocs.items()},
        }

        # Track which phases were executed
        if self.results.get('phase1_detection'):
            report['report_metadata']['phases_executed'].append('Phase 1 - Detection')
        if self.results.get('phase2_metadata'):
            report['report_metadata']['phases_executed'].append('Phase 2 - Metadata')
        if self.results.get('phase3_timeline'):
            report['report_metadata']['phases_executed'].append('Phase 3 - Timeline')
        if self.results.get('phase3_attack_chains'):
            report['report_metadata']['phases_executed'].append('Phase 3 - Path Reconstruction')

        with open(output_file, 'w', encoding='utf-8') as f:
            json.dump(report, f, indent=2)

        print(f"[+] Comprehensive report generated: {output_file}")

        self.print_executive_summary()

    def print_executive_summary(self):
        """Print executive summary to console"""
        print("\n" + "="*60)
        print("EXECUTIVE SUMMARY")
        print("="*60)

        print(f"Threat Level: {self.correlation.get('threat_level', 'UNKNOWN')}")
        print(f"Threat Score: {self.correlation.get('threat_score', 0)}/100")

        if self.results.get('phase1_detection', {}).get('malware_detected'):
            print("Malware: DETECTED")
        else:
            print("Malware: NOT DETECTED")

        print(f"\nFindings: {len(self.correlation.get('findings', []))}")
        for finding in self.correlation.get('findings', [])[:5]:
            print(f"  [{finding['severity']}] {finding['finding']}")

        print(f"\nRecommendations:")
        for rec in self.correlation.get('recommendations', [])[:5]:
            print(f"  - {rec}")

        total_iocs = sum(len(v) for v in self.iocs.values())
        print(f"\nTotal IOCs Extracted: {total_iocs}")

        print("="*60 + "\n")


def main():
    parser = argparse.ArgumentParser(
        description="Unified forensic analysis integrating all 3 phases",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Full analysis with all phases
  python unified_analysis.py \\
      --file malware.exe \\
      --mft C:\\$MFT \\
      --usn C:\\$UsnJrnl \\
      --output comprehensive_report.json

  # Phase 1 and 2 only (file-based analysis)
  python unified_analysis.py --file suspicious.exe --output report.json

  # Add Phase 3 timeline data
  python unified_analysis.py \\
      --file malware.exe \\
      --mft mft_timeline.json \\
      --output full_report.json
        """
    )

    parser.add_argument('--file', required=True, help='File to analyze (required for Phase 1 and 2)')
    parser.add_argument('--mft', help='MFT timeline JSON file (Phase 3)')
    parser.add_argument('--usn', help='USN Journal JSON file (Phase 3)')
    parser.add_argument('--output', required=True, help='Output JSON report file')

    args = parser.parse_args()

    print("="*60)
    print("ZIWIZ UNIFIED FORENSIC ANALYSIS")
    print("="*60)
    print(f"Target File: {args.file}")
    print(f"MFT Timeline: {args.mft or 'Not provided'}")
    print(f"USN Journal: {args.usn or 'Not provided'}")
    print("="*60)

    # Create analyzer
    analyzer = UnifiedForensicAnalyzer()

    # Run Phase 1: Malware Detection
    analyzer.run_phase1_detection(args.file)

    # Run Phase 2: Metadata Extraction
    analyzer.run_phase2_metadata(args.file)

    # Run Phase 3: Timeline (if MFT provided)
    if args.mft:
        analyzer.run_phase3_timeline(args.mft, args.usn)

        # Run Phase 3: Attack Path Reconstruction
        analyzer.run_phase3_path_reconstruction()

    # Correlate all results
    analyzer.correlate_results()

    # Generate comprehensive report
    analyzer.generate_comprehensive_report(args.output)

    print("\n[+] Unified forensic analysis completed")
    print(f"[+] Report saved to: {args.output}")


if __name__ == '__main__':
    main()
