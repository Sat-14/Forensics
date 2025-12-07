#!/usr/bin/env python3
"""
Integrated Malware Detector - Phase 1
Combines multiple open-source detection tools:
- YARA Rules
- pefile analysis
- VirusTotal API
- ML-based detection (when available)
"""

import os
import sys
import json
import hashlib
import argparse
import logging
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Optional

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


class IntegratedDetector:
    """Integrated malware detection using multiple open-source tools"""

    def __init__(self, config_path: str = "../config.json"):
        """Initialize integrated detector"""
        self.config = self.load_config(config_path)
        self.base_dir = Path(__file__).parent.parent
        self.downloads_dir = self.base_dir / "downloads"
        self.yara_dir = self.base_dir / "yara-rules" / "yara-rules-repo"

    def load_config(self, config_path: str) -> dict:
        """Load configuration"""
        try:
            with open(config_path, 'r') as f:
                return json.load(f)['phase1_config']
        except Exception as e:
            logger.warning(f"Failed to load config: {e}")
            return {}

    def calculate_hashes(self, file_path: str) -> Dict[str, str]:
        """Calculate multiple hashes"""
        hashes = {}
        algorithms = ['md5', 'sha1', 'sha256']

        try:
            # Convert to absolute path
            abs_path = str(Path(file_path).resolve())

            with open(abs_path, 'rb') as f:
                data = f.read()

            for algo in algorithms:
                hash_obj = hashlib.new(algo)
                hash_obj.update(data)
                hashes[algo] = hash_obj.hexdigest()

            logger.info(f"Calculated hashes for {Path(file_path).name}")
            return hashes

        except Exception as e:
            logger.error(f"Hash calculation failed: {e}")
            return {}

    def scan_with_yara_advanced(self, file_path: str) -> Dict[str, any]:
        """Scan with YARA rules from downloaded repository"""
        result = {
            'scanner': 'yara_advanced',
            'status': 'not_available',
            'matches': [],
            'malware_detected': False,
            'categories_matched': []
        }

        if not self.yara_dir.exists():
            logger.warning(f"YARA rules not found at: {self.yara_dir}")
            result['status'] = 'rules_not_downloaded'
            result['message'] = 'Run setup_phase1_tools.py first'
            return result

        try:
            import yara

            # Convert to absolute path for YARA scanning
            abs_file_path = str(Path(file_path).resolve())

            # Scan with rules from different categories
            categories = ['malware', 'antidebug_antivm', 'crypto', 'packer', 'webshell']
            all_matches = []

            for category in categories:
                category_dir = self.yara_dir / category
                if not category_dir.exists():
                    continue

                # Load .yar files from category
                all_rule_files = list(category_dir.glob("*.yar"))

                # Prioritize certain rules (EICAR, common)
                priority_rules = [f for f in all_rule_files if any(x in f.name for x in ['Eicar', 'EICAR', 'common', 'generic'])]
                other_rules = [f for f in all_rule_files if f not in priority_rules]

                # Load priority rules first, then up to 15 others
                rule_files = priority_rules + other_rules[:15]

                for rule_file in rule_files:
                    try:
                        rules = yara.compile(str(rule_file))
                        matches = rules.match(abs_file_path)

                        if matches:
                            for match in matches:
                                all_matches.append({
                                    'rule': match.rule,
                                    'category': category,
                                    'file': rule_file.name,
                                    'tags': list(match.tags) if match.tags else []
                                })
                    except Exception as e:
                        logger.debug(f"Error with rule {rule_file.name}: {e}")

            result['matches'] = all_matches
            result['malware_detected'] = len(all_matches) > 0
            result['status'] = 'completed'
            result['categories_matched'] = list(set([m['category'] for m in all_matches]))
            result['total_rules_checked'] = sum(len(list((self.yara_dir / cat).glob("*.yar"))) for cat in categories if (self.yara_dir / cat).exists())

            logger.info(f"YARA scan completed: {len(all_matches)} matches found")

        except ImportError:
            logger.warning("YARA Python module not installed")
            result['status'] = 'not_installed'
            result['message'] = 'Install with: pip install yara-python'
        except Exception as e:
            logger.error(f"YARA scan failed: {e}")
            result['status'] = 'error'
            result['error'] = str(e)

        return result

    def analyze_pe_advanced(self, file_path: str) -> Dict[str, any]:
        """Advanced PE analysis"""
        result = {
            'scanner': 'pefile_advanced',
            'status': 'not_available',
            'is_pe': False,
            'suspicious_score': 0,
            'threats': []
        }

        try:
            import pefile

            # Convert to absolute path
            abs_file_path = str(Path(file_path).resolve())

            # Check if PE file
            with open(abs_file_path, 'rb') as f:
                header = f.read(2)

            if header != b'MZ':
                result['status'] = 'not_pe_file'
                return result

            pe = pefile.PE(abs_file_path)
            result['is_pe'] = True
            result['status'] = 'analyzed'

            threats = []
            score = 0

            # Check 1: Suspicious section names
            suspicious_sections = []
            for section in pe.sections:
                name = section.Name.decode('utf-8', errors='ignore').rstrip('\x00')
                entropy = section.get_entropy() if hasattr(section, 'get_entropy') else 0

                # High entropy = possible packing
                if entropy > 7.0:
                    suspicious_sections.append({
                        'name': name,
                        'entropy': entropy,
                        'reason': 'High entropy (possible packing)'
                    })
                    score += 20

            if suspicious_sections:
                threats.append({
                    'type': 'Suspicious Sections',
                    'severity': 'medium',
                    'details': suspicious_sections
                })

            # Check 2: Suspicious imports
            dangerous_apis = [
                'VirtualAlloc', 'VirtualProtect', 'WriteProcessMemory',
                'CreateRemoteThread', 'LoadLibrary', 'GetProcAddress',
                'WinExec', 'ShellExecute', 'URLDownloadToFile',
                'InternetOpen', 'InternetOpenUrl', 'HttpSendRequest'
            ]

            suspicious_imports = []
            if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
                for entry in pe.DIRECTORY_ENTRY_IMPORT:
                    dll = entry.dll.decode('utf-8', errors='ignore')
                    for imp in entry.imports:
                        if imp.name:
                            func = imp.name.decode('utf-8', errors='ignore')
                            if func in dangerous_apis:
                                suspicious_imports.append(f"{dll}!{func}")
                                score += 5

            if suspicious_imports:
                threats.append({
                    'type': 'Dangerous API Imports',
                    'severity': 'high' if len(suspicious_imports) > 5 else 'medium',
                    'count': len(suspicious_imports),
                    'apis': suspicious_imports[:10]  # Show first 10
                })

            # Check 3: No imports (very suspicious)
            import_count = 0
            if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
                import_count = sum(len(entry.imports) for entry in pe.DIRECTORY_ENTRY_IMPORT)

            if import_count == 0:
                threats.append({
                    'type': 'No Imports Found',
                    'severity': 'high',
                    'details': 'PE file with no imports is highly suspicious'
                })
                score += 50

            # Check 4: Security features
            security_features = {
                'ASLR': bool(pe.OPTIONAL_HEADER.DllCharacteristics & 0x0040),
                'DEP': bool(pe.OPTIONAL_HEADER.DllCharacteristics & 0x0100),
                'SEH': not bool(pe.OPTIONAL_HEADER.DllCharacteristics & 0x0400)
            }

            # Missing security features is suspicious
            missing_features = [k for k, v in security_features.items() if not v]
            if missing_features:
                threats.append({
                    'type': 'Missing Security Features',
                    'severity': 'low',
                    'missing': missing_features
                })
                score += len(missing_features) * 5

            result['suspicious_score'] = min(score, 100)
            result['threats'] = threats
            result['security_features'] = security_features
            result['threat_level'] = 'high' if score >= 60 else 'medium' if score >= 30 else 'low'

            pe.close()

            logger.info(f"PE analysis completed: Score={score}, Threats={len(threats)}")

        except ImportError:
            result['status'] = 'pefile_not_installed'
        except Exception as e:
            logger.error(f"PE analysis failed: {e}")
            result['status'] = 'error'
            result['error'] = str(e)

        return result

    def check_virustotal(self, hashes: Dict[str, str]) -> Dict[str, any]:
        """Check file reputation via VirusTotal"""
        result = {
            'scanner': 'virustotal',
            'status': 'not_available',
            'malicious': 0,
            'total': 0
        }

        api_key = self.config.get('virustotal', {}).get('api_key')
        if not api_key or api_key == 'YOUR_API_KEY_HERE':
            result['status'] = 'no_api_key'
            result['message'] = 'Configure VirusTotal API key in config.json'
            return result

        try:
            import vt

            client = vt.Client(api_key)

            # Check with SHA256
            file_id = hashes.get('sha256')
            if not file_id:
                result['status'] = 'no_hash'
                return result

            file_report = client.get_object(f"/files/{file_id}")

            result['status'] = 'checked'
            result['malicious'] = file_report.last_analysis_stats['malicious']
            result['suspicious'] = file_report.last_analysis_stats['suspicious']
            result['total'] = sum(file_report.last_analysis_stats.values())
            result['detection_rate'] = f"{result['malicious']}/{result['total']}"

            client.close()

            logger.info(f"VirusTotal: {result['malicious']}/{result['total']} detections")

        except ImportError:
            result['status'] = 'vt_not_installed'
            result['message'] = 'Install with: pip install vt-py'
        except Exception as e:
            logger.error(f"VirusTotal check failed: {e}")
            result['status'] = 'error'
            result['error'] = str(e)

        return result

    def scan_file(self, file_path: str) -> Dict[str, any]:
        """Comprehensive scan using all available tools"""
        logger.info(f"=" * 80)
        logger.info(f"Starting integrated scan: {file_path}")
        logger.info(f"=" * 80)

        # Convert to absolute Path object to avoid escaping issues
        file_path_obj = Path(file_path).resolve()

        if not file_path_obj.exists():
            return {'error': f'File not found: {file_path}'}

        # Calculate hashes
        hashes = self.calculate_hashes(str(file_path_obj))

        # Run all scanners
        results = {
            'file_path': str(file_path_obj),
            'file_name': file_path_obj.name,
            'file_size': file_path_obj.stat().st_size,
            'scan_timestamp': datetime.now().isoformat(),
            'hashes': hashes,
            'scanners': {}
        }

        # YARA Advanced
        logger.info("Running YARA scan...")
        results['scanners']['yara_advanced'] = self.scan_with_yara_advanced(str(file_path_obj))

        # PE Analysis Advanced
        logger.info("Running PE analysis...")
        results['scanners']['pe_advanced'] = self.analyze_pe_advanced(str(file_path_obj))

        # VirusTotal
        logger.info("Checking VirusTotal...")
        results['scanners']['virustotal'] = self.check_virustotal(hashes)

        # Overall threat assessment
        threat_indicators = []

        # YARA detections
        if results['scanners']['yara_advanced'].get('malware_detected'):
            threat_indicators.append('YARA rules matched')

        # PE suspicious score
        pe_score = results['scanners']['pe_advanced'].get('suspicious_score', 0)
        if pe_score >= 60:
            threat_indicators.append(f'High PE suspicion score ({pe_score})')

        # VirusTotal detections
        vt_malicious = results['scanners']['virustotal'].get('malicious', 0)
        if vt_malicious > 0:
            threat_indicators.append(f'VirusTotal: {vt_malicious} detections')

        results['malware_detected'] = len(threat_indicators) > 0
        results['threat_indicators'] = threat_indicators
        results['risk_level'] = 'high' if len(threat_indicators) >= 2 else 'medium' if len(threat_indicators) == 1 else 'low'

        logger.info(f"=" * 80)
        logger.info(f"Scan complete: {'MALWARE DETECTED' if results['malware_detected'] else 'CLEAN'}")
        logger.info(f"Risk Level: {results['risk_level'].upper()}")
        logger.info(f"=" * 80)

        return results

    def generate_report(self, results: dict, format: str = 'text') -> str:
        """Generate scan report"""
        if format == 'json':
            return json.dumps(results, indent=2)

        # Text report
        report = []
        report.append("=" * 80)
        report.append("INTEGRATED MALWARE DETECTION REPORT")
        report.append("=" * 80)
        report.append(f"File: {results['file_name']}")
        report.append(f"Path: {results['file_path']}")
        report.append(f"Size: {results['file_size']:,} bytes")
        report.append(f"Scan Time: {results['scan_timestamp']}")
        report.append("")

        report.append("HASHES:")
        for algo, hash_val in results['hashes'].items():
            report.append(f"  {algo.upper():8} {hash_val}")
        report.append("")

        report.append("=" * 80)
        report.append(f"VERDICT: {'[!] MALWARE DETECTED' if results['malware_detected'] else '[OK] CLEAN'}")
        report.append(f"RISK LEVEL: {results['risk_level'].upper()}")
        report.append("=" * 80)
        report.append("")

        if results['threat_indicators']:
            report.append("THREAT INDICATORS:")
            for indicator in results['threat_indicators']:
                report.append(f"  • {indicator}")
            report.append("")

        # YARA Results
        yara = results['scanners']['yara_advanced']
        report.append("YARA SCAN:")
        report.append(f"  Status: {yara['status']}")
        if yara.get('matches'):
            report.append(f"  Matches: {len(yara['matches'])}")
            report.append(f"  Categories: {', '.join(yara['categories_matched'])}")
            for match in yara['matches'][:5]:  # Show first 5
                report.append(f"    - {match['rule']} ({match['category']})")
        else:
            report.append("  No matches found")
        report.append("")

        # PE Analysis
        pe = results['scanners']['pe_advanced']
        report.append("PE ANALYSIS:")
        report.append(f"  Status: {pe['status']}")
        if pe.get('is_pe'):
            report.append(f"  Suspicious Score: {pe['suspicious_score']}/100")
            report.append(f"  Threat Level: {pe.get('threat_level', 'N/A').upper()}")
            if pe.get('threats'):
                report.append(f"  Threats Found: {len(pe['threats'])}")
                for threat in pe['threats']:
                    report.append(f"    [{threat['severity'].upper()}] {threat['type']}")
        report.append("")

        # VirusTotal
        vt = results['scanners']['virustotal']
        report.append("VIRUSTOTAL:")
        report.append(f"  Status: {vt['status']}")
        if vt.get('detection_rate'):
            report.append(f"  Detection Rate: {vt['detection_rate']}")
            report.append(f"  Malicious: {vt['malicious']}")
            report.append(f"  Suspicious: {vt['suspicious']}")
        report.append("")

        return "\n".join(report)


def main():
    """Main entry point"""
    parser = argparse.ArgumentParser(
        description='Integrated Malware Detector - Phase 1',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python integrated_detector.py --file suspicious.exe
  python integrated_detector.py --file malware.dll --format json --output report.json
  python integrated_detector.py --file app.exe --verbose

Note: Run setup_phase1_tools.py first to download YARA rules and ML tools
        """
    )
    parser.add_argument('--file', required=True, help='File to scan')
    parser.add_argument('--config', default='../config.json', help='Config file')
    parser.add_argument('--format', choices=['text', 'json'], default='text', help='Output format')
    parser.add_argument('--output', help='Output file for report')
    parser.add_argument('--verbose', action='store_true', help='Verbose output')

    args = parser.parse_args()

    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)

    # Initialize detector
    detector = IntegratedDetector(args.config)

    # Scan file
    results = detector.scan_file(args.file)

    # Generate report
    report = detector.generate_report(results, args.format)
    print(report)

    # Save to file if requested
    if args.output:
        with open(args.output, 'w') as f:
            f.write(report)
        logger.info(f"Report saved to: {args.output}")

    # Exit with appropriate code
    sys.exit(1 if results.get('malware_detected', False) else 0)


if __name__ == '__main__':
    main()
