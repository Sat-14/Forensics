#!/usr/bin/env python3
"""
Phase 2: PE File Analyzer
Comprehensive PE file analysis using pefile library
Extracts headers, imports, exports, resources, and calculates hashes
"""

import os
import sys
import json
import hashlib
import argparse
import logging
from datetime import datetime
from typing import Dict, List, Optional

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


class PEAnalyzer:
    """PE File Analysis Class"""

    def __init__(self, config_path: str = "../config.json"):
        """Initialize PE analyzer"""
        self.config = self.load_config(config_path)
        self.results = {}

    def load_config(self, config_path: str) -> dict:
        """Load configuration"""
        try:
            with open(config_path, 'r') as f:
                return json.load(f)['phase2_config']
        except Exception as e:
            logger.error(f"Failed to load config: {e}")
            return {}

    def calculate_hashes(self, file_path: str) -> Dict[str, str]:
        """Calculate file hashes"""
        hashes = {}

        try:
            with open(file_path, 'rb') as f:
                data = f.read()

            algorithms = self.config.get('hash_calculation', {}).get('algorithms', ['md5', 'sha256'])

            for algo in algorithms:
                hash_obj = hashlib.new(algo)
                hash_obj.update(data)
                hashes[algo] = hash_obj.hexdigest()

            return hashes

        except Exception as e:
            logger.error(f"Hash calculation failed: {e}")
            return {}

    def analyze_pe_file(self, file_path: str) -> Dict[str, any]:
        """Comprehensive PE file analysis"""
        results = {
            'file_path': file_path,
            'analysis_timestamp': datetime.now().isoformat(),
            'file_size': os.path.getsize(file_path),
            'status': 'pending'
        }

        try:
            import pefile

            # Load PE file
            pe = pefile.PE(file_path)
            results['status'] = 'success'

            # Basic PE information
            results['basic_info'] = {
                'is_exe': pe.is_exe(),
                'is_dll': pe.is_dll(),
                'is_driver': pe.is_driver(),
                'machine_type': hex(pe.FILE_HEADER.Machine),
                'timestamp': datetime.fromtimestamp(pe.FILE_HEADER.TimeDateStamp).isoformat(),
                'number_of_sections': pe.FILE_HEADER.NumberOfSections
            }

            # DOS Header
            results['dos_header'] = {
                'e_magic': hex(pe.DOS_HEADER.e_magic),
                'e_lfanew': hex(pe.DOS_HEADER.e_lfanew)
            }

            # NT Headers
            results['nt_headers'] = {
                'signature': hex(pe.NT_HEADERS.Signature),
                'machine': hex(pe.FILE_HEADER.Machine),
                'characteristics': hex(pe.FILE_HEADER.Characteristics)
            }

            # Optional Header
            results['optional_header'] = {
                'magic': hex(pe.OPTIONAL_HEADER.Magic),
                'entry_point': hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint),
                'image_base': hex(pe.OPTIONAL_HEADER.ImageBase),
                'section_alignment': hex(pe.OPTIONAL_HEADER.SectionAlignment),
                'file_alignment': hex(pe.OPTIONAL_HEADER.FileAlignment),
                'os_version': f"{pe.OPTIONAL_HEADER.MajorOperatingSystemVersion}.{pe.OPTIONAL_HEADER.MinorOperatingSystemVersion}",
                'subsystem': hex(pe.OPTIONAL_HEADER.Subsystem),
                'dll_characteristics': hex(pe.OPTIONAL_HEADER.DllCharacteristics)
            }

            # Sections
            sections = []
            for section in pe.sections:
                sections.append({
                    'name': section.Name.decode('utf-8', errors='ignore').rstrip('\x00'),
                    'virtual_address': hex(section.VirtualAddress),
                    'virtual_size': hex(section.Misc_VirtualSize),
                    'raw_size': hex(section.SizeOfRawData),
                    'characteristics': hex(section.Characteristics),
                    'entropy': section.get_entropy() if hasattr(section, 'get_entropy') else None
                })
            results['sections'] = sections

            # Imports
            imports = []
            if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
                for entry in pe.DIRECTORY_ENTRY_IMPORT:
                    dll_imports = {
                        'dll': entry.dll.decode('utf-8', errors='ignore'),
                        'functions': []
                    }
                    for imp in entry.imports:
                        if imp.name:
                            dll_imports['functions'].append(
                                imp.name.decode('utf-8', errors='ignore')
                            )
                    imports.append(dll_imports)
            results['imports'] = imports
            results['import_count'] = sum(len(dll['functions']) for dll in imports)

            # Exports
            exports = []
            if hasattr(pe, 'DIRECTORY_ENTRY_EXPORT'):
                for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
                    if exp.name:
                        exports.append({
                            'name': exp.name.decode('utf-8', errors='ignore'),
                            'ordinal': exp.ordinal,
                            'address': hex(exp.address)
                        })
            results['exports'] = exports
            results['export_count'] = len(exports)

            # Calculate imphash
            try:
                results['imphash'] = pe.get_imphash()
            except Exception as e:
                logger.debug(f"Could not calculate imphash: {e}")
                results['imphash'] = None

            # Security features
            results['security_features'] = {
                'aslr': bool(pe.OPTIONAL_HEADER.DllCharacteristics & 0x0040),
                'dep': bool(pe.OPTIONAL_HEADER.DllCharacteristics & 0x0100),
                'seh': not bool(pe.OPTIONAL_HEADER.DllCharacteristics & 0x0400),
                'cfg': bool(pe.OPTIONAL_HEADER.DllCharacteristics & 0x4000)
            }

            # Suspicious indicators
            results['suspicious_indicators'] = self.check_suspicious_indicators(pe, results)

            pe.close()

        except ImportError:
            logger.error("pefile module not found. Install with: pip install pefile")
            results['status'] = 'error'
            results['error'] = 'pefile module not installed'
        except pefile.PEFormatError as e:
            logger.error(f"Invalid PE file: {e}")
            results['status'] = 'error'
            results['error'] = f'Invalid PE format: {str(e)}'
        except Exception as e:
            logger.error(f"PE analysis failed: {e}")
            results['status'] = 'error'
            results['error'] = str(e)

        return results

    def check_suspicious_indicators(self, pe, results: dict) -> Dict[str, any]:
        """Check for suspicious indicators"""
        indicators = {
            'packed': False,
            'high_entropy_sections': [],
            'suspicious_imports': [],
            'suspicious_sections': [],
            'no_imports': False
        }

        # Check for high entropy (possible packing)
        for section in results.get('sections', []):
            if section.get('entropy', 0) and section['entropy'] > 7.0:
                indicators['high_entropy_sections'].append(section['name'])
                indicators['packed'] = True

        # Check for suspicious imports
        suspicious_apis = [
            'VirtualAlloc', 'VirtualProtect', 'WriteProcessMemory',
            'CreateRemoteThread', 'LoadLibrary', 'GetProcAddress',
            'WinExec', 'ShellExecute', 'URLDownloadToFile'
        ]

        for dll in results.get('imports', []):
            for func in dll.get('functions', []):
                if func in suspicious_apis:
                    indicators['suspicious_imports'].append(f"{dll['dll']}!{func}")

        # Check for suspicious section names
        suspicious_section_names = ['.text', '.data', '.code', '.packed', 'UPX']
        for section in results.get('sections', []):
            name = section.get('name', '').lower()
            if any(susp in name for susp in suspicious_section_names):
                if name not in ['.text', '.data']:  # .text and .data are normal
                    indicators['suspicious_sections'].append(section['name'])

        # Check if no imports (suspicious)
        if results.get('import_count', 0) == 0:
            indicators['no_imports'] = True

        return indicators

    def analyze_with_peframe(self, file_path: str) -> Dict[str, any]:
        """Analyze using peframe (if available)"""
        result = {
            'tool': 'peframe',
            'status': 'not_available'
        }

        if not self.config.get('pe_analysis', {}).get('tools', {}).get('peframe', {}).get('enabled', False):
            result['status'] = 'disabled'
            return result

        # peframe would be integrated here
        logger.info("peframe analysis would be performed here")
        result['status'] = 'not_implemented'

        return result

    def generate_report(self, analysis_results: dict, output_format: str = 'json') -> str:
        """Generate analysis report"""
        if output_format == 'json':
            return json.dumps(analysis_results, indent=2)
        elif output_format == 'text':
            report = []
            report.append("=" * 80)
            report.append("PE FILE ANALYSIS REPORT")
            report.append("=" * 80)
            report.append(f"File: {analysis_results.get('file_path', 'Unknown')}")
            report.append(f"Size: {analysis_results.get('file_size', 0)} bytes")
            report.append(f"Analysis Time: {analysis_results.get('analysis_timestamp', 'Unknown')}")
            report.append("")

            if analysis_results.get('status') == 'success':
                basic = analysis_results.get('basic_info', {})
                report.append("BASIC INFO:")
                report.append(f"  Type: {'EXE' if basic.get('is_exe') else 'DLL' if basic.get('is_dll') else 'Unknown'}")
                report.append(f"  Machine: {basic.get('machine_type', 'Unknown')}")
                report.append(f"  Timestamp: {basic.get('timestamp', 'Unknown')}")
                report.append(f"  Sections: {basic.get('number_of_sections', 0)}")
                report.append("")

                report.append("SECURITY FEATURES:")
                sec = analysis_results.get('security_features', {})
                report.append(f"  ASLR: {'Enabled' if sec.get('aslr') else 'Disabled'}")
                report.append(f"  DEP: {'Enabled' if sec.get('dep') else 'Disabled'}")
                report.append(f"  SEH: {'Enabled' if sec.get('seh') else 'Disabled'}")
                report.append(f"  CFG: {'Enabled' if sec.get('cfg') else 'Disabled'}")
                report.append("")

                report.append("SUSPICIOUS INDICATORS:")
                susp = analysis_results.get('suspicious_indicators', {})
                report.append(f"  Possibly Packed: {susp.get('packed', False)}")
                report.append(f"  High Entropy Sections: {len(susp.get('high_entropy_sections', []))}")
                report.append(f"  Suspicious Imports: {len(susp.get('suspicious_imports', []))}")

            return "\n".join(report)

        return ""


def main():
    """Main entry point"""
    parser = argparse.ArgumentParser(description='PE File Analyzer')
    parser.add_argument('--file', required=True, help='PE file to analyze')
    parser.add_argument('--config', default='../config.json', help='Config file')
    parser.add_argument('--output', help='Output file for results')
    parser.add_argument('--format', choices=['json', 'text'], default='json', help='Output format')
    parser.add_argument('--verbose', action='store_true', help='Verbose output')

    args = parser.parse_args()

    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)

    # Initialize analyzer
    analyzer = PEAnalyzer(args.config)

    # Calculate hashes
    hashes = analyzer.calculate_hashes(args.file)
    logger.info(f"File hashes: {hashes}")

    # Analyze PE file
    results = analyzer.analyze_pe_file(args.file)
    results['hashes'] = hashes

    # Additional analysis
    results['peframe'] = analyzer.analyze_with_peframe(args.file)

    # Generate report
    report = analyzer.generate_report(results, args.format)
    print(report)

    # Save to file if requested
    if args.output:
        with open(args.output, 'w') as f:
            f.write(report)
        logger.info(f"Report saved to: {args.output}")


if __name__ == '__main__':
    main()
