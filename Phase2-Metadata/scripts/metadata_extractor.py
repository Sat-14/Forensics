#!/usr/bin/env python3
"""
Metadata Extractor - Phase 2 Main Aggregator
=============================================
Orchestrates all metadata extraction modules to provide comprehensive forensic analysis.

Integrates:
  - EXIF metadata extraction (images)
  - PE file analysis (executables)
  - Zone.Identifier parsing (download sources)
  - Browser forensics (Chrome/Chromium artifacts)
  - Log correlation and timeline generation

Usage:
  python metadata_extractor.py --file suspicious.exe
  python metadata_extractor.py --directory C:\\Evidence --recursive --assess-risk
  python metadata_extractor.py --batch file_list.txt --output metadata_report.json
"""

import os
import sys
import json
import argparse
import hashlib
from pathlib import Path
from typing import Dict, List, Optional
from datetime import datetime
import importlib.util


class MetadataExtractor:
    """Main orchestrator for all metadata extraction modules"""

    def __init__(self):
        self.scripts_dir = Path(__file__).parent
        self.modules = {}
        self.load_modules()

    def load_modules(self):
        """Dynamically load all extraction modules"""
        module_files = {
            'exif': 'exif_extractor.py',
            'pe': 'pe_analyzer.py',
            'zone': 'zone_identifier.py',
            'browser': 'browser_forensics.py'
        }

        for module_name, file_name in module_files.items():
            module_path = self.scripts_dir / file_name
            if module_path.exists():
                try:
                    spec = importlib.util.spec_from_file_location(module_name, module_path)
                    module = importlib.util.module_from_spec(spec)
                    spec.loader.exec_module(module)
                    self.modules[module_name] = module
                    print(f"Loaded module: {module_name}", file=sys.stderr)
                except Exception as e:
                    print(f"Warning: Failed to load {module_name}: {e}", file=sys.stderr)
            else:
                print(f"Warning: Module not found: {file_name}", file=sys.stderr)

    def compute_hashes(self, file_path: str) -> Dict[str, str]:
        """Compute MD5, SHA1, SHA256 hashes for file"""
        hashes = {'md5': '', 'sha1': '', 'sha256': ''}

        try:
            md5 = hashlib.md5()
            sha1 = hashlib.sha1()
            sha256 = hashlib.sha256()

            with open(file_path, 'rb') as f:
                while chunk := f.read(8192):
                    md5.update(chunk)
                    sha1.update(chunk)
                    sha256.update(chunk)

            hashes['md5'] = md5.hexdigest()
            hashes['sha1'] = sha1.hexdigest()
            hashes['sha256'] = sha256.hexdigest()

        except Exception as e:
            hashes['error'] = str(e)

        return hashes

    def get_file_metadata(self, file_path: str) -> Dict:
        """Extract basic file system metadata"""
        metadata = {
            'file_path': file_path,
            'file_name': os.path.basename(file_path),
            'file_size': 0,
            'file_extension': '',
            'created_time': None,
            'modified_time': None,
            'accessed_time': None
        }

        try:
            stat = os.stat(file_path)
            metadata['file_size'] = stat.st_size
            metadata['file_extension'] = Path(file_path).suffix.lower()
            metadata['created_time'] = datetime.fromtimestamp(stat.st_ctime).isoformat() + 'Z'
            metadata['modified_time'] = datetime.fromtimestamp(stat.st_mtime).isoformat() + 'Z'
            metadata['accessed_time'] = datetime.fromtimestamp(stat.st_atime).isoformat() + 'Z'
        except Exception as e:
            metadata['error'] = str(e)

        return metadata

    def extract_exif_metadata(self, file_path: str) -> Optional[Dict]:
        """Extract EXIF metadata using exif_extractor module"""
        if 'exif' not in self.modules:
            return None

        try:
            # Check if file is an image
            ext = Path(file_path).suffix.lower()
            if ext not in ['.jpg', '.jpeg', '.png', '.tiff', '.bmp', '.gif']:
                return None

            # Use ExifExtractor class if available
            if hasattr(self.modules['exif'], 'ExifExtractor'):
                extractor = self.modules['exif'].ExifExtractor()
                return extractor.extract_metadata(file_path)

        except Exception as e:
            return {'error': f'EXIF extraction failed: {str(e)}'}

        return None

    def extract_pe_metadata(self, file_path: str) -> Optional[Dict]:
        """Extract PE metadata using pe_analyzer module"""
        if 'pe' not in self.modules:
            return None

        try:
            # Check if file is PE
            ext = Path(file_path).suffix.lower()
            if ext not in ['.exe', '.dll', '.sys', '.ocx', '.scr']:
                return None

            # Use PEAnalyzer class if available
            if hasattr(self.modules['pe'], 'PEAnalyzer'):
                analyzer = self.modules['pe'].PEAnalyzer()
                return analyzer.analyze_pe_file(file_path)

        except Exception as e:
            return {'error': f'PE analysis failed: {str(e)}'}

        return None

    def extract_zone_identifier(self, file_path: str) -> Optional[Dict]:
        """Extract Zone.Identifier metadata using zone_identifier module"""
        if 'zone' not in self.modules:
            return None

        try:
            # Use ZoneIdentifierParser class
            if hasattr(self.modules['zone'], 'ZoneIdentifierParser'):
                parser = self.modules['zone'].ZoneIdentifierParser()
                zone_data = parser.parse_zone_identifier(file_path)

                # Only return if Zone.Identifier exists
                if zone_data.get('has_zone_id'):
                    return zone_data

        except Exception as e:
            return {'error': f'Zone.Identifier extraction failed: {str(e)}'}

        return None

    def analyze_file(self, file_path: str, assess_risk: bool = False) -> Dict:
        """
        Perform comprehensive metadata analysis on a single file

        Args:
            file_path: Path to file to analyze
            assess_risk: Include risk assessment

        Returns:
            Dict containing all extracted metadata
        """
        result = {
            'analysis_timestamp': datetime.utcnow().isoformat() + 'Z',
            'file_path': file_path,
            'metadata_sources': []
        }

        if not os.path.exists(file_path):
            result['error'] = 'File not found'
            return result

        # Basic file metadata
        result['file_metadata'] = self.get_file_metadata(file_path)
        result['metadata_sources'].append('file_system')

        # File hashes
        print(f"Computing hashes for {os.path.basename(file_path)}...", file=sys.stderr)
        result['hashes'] = self.compute_hashes(file_path)
        result['metadata_sources'].append('hashes')

        # EXIF metadata (for images)
        print(f"Extracting EXIF metadata...", file=sys.stderr)
        exif_data = self.extract_exif_metadata(file_path)
        if exif_data:
            result['exif_metadata'] = exif_data
            result['metadata_sources'].append('exif')

        # PE metadata (for executables)
        print(f"Analyzing PE structure...", file=sys.stderr)
        pe_data = self.extract_pe_metadata(file_path)
        if pe_data:
            result['pe_metadata'] = pe_data
            result['metadata_sources'].append('pe')

        # Zone.Identifier (Windows download metadata)
        print(f"Checking Zone.Identifier...", file=sys.stderr)
        zone_data = self.extract_zone_identifier(file_path)
        if zone_data:
            result['zone_identifier'] = zone_data
            result['metadata_sources'].append('zone_identifier')

        # Risk assessment
        if assess_risk:
            result['risk_assessment'] = self.assess_overall_risk(result)

        return result

    def analyze_directory(self, directory: str, recursive: bool = False,
                         extensions: Optional[List[str]] = None,
                         assess_risk: bool = False) -> List[Dict]:
        """
        Analyze all files in a directory

        Args:
            directory: Directory path to scan
            recursive: Scan subdirectories
            extensions: Filter by file extensions
            assess_risk: Include risk assessment

        Returns:
            List of analysis results
        """
        results = []
        path = Path(directory)

        if not path.exists():
            return [{'error': f'Directory not found: {directory}'}]

        pattern = '**/*' if recursive else '*'

        for file_path in path.glob(pattern):
            if file_path.is_file():
                # Filter by extension if specified
                if extensions and file_path.suffix.lower() not in extensions:
                    continue

                print(f"\n{'='*80}", file=sys.stderr)
                print(f"Analyzing: {file_path}", file=sys.stderr)
                print(f"{'='*80}", file=sys.stderr)

                result = self.analyze_file(str(file_path), assess_risk=assess_risk)
                results.append(result)

        return results

    def analyze_batch(self, file_list_path: str, assess_risk: bool = False) -> List[Dict]:
        """
        Analyze batch of files from a text file (one path per line)

        Args:
            file_list_path: Path to text file containing file paths
            assess_risk: Include risk assessment

        Returns:
            List of analysis results
        """
        results = []

        try:
            with open(file_list_path, 'r') as f:
                for line in f:
                    file_path = line.strip()
                    if file_path and not file_path.startswith('#'):
                        print(f"\nAnalyzing: {file_path}", file=sys.stderr)
                        result = self.analyze_file(file_path, assess_risk=assess_risk)
                        results.append(result)

        except Exception as e:
            return [{'error': f'Failed to process batch file: {str(e)}'}]

        return results

    def assess_overall_risk(self, analysis: Dict) -> Dict:
        """
        Assess overall security risk based on all metadata sources

        Returns:
            Dict with risk_level, risk_score, indicators
        """
        risk_score = 0
        indicators = []

        # File metadata risk factors
        file_meta = analysis.get('file_metadata', {})
        file_ext = file_meta.get('file_extension', '').lower()

        high_risk_extensions = ['.exe', '.dll', '.scr', '.bat', '.cmd', '.vbs', '.ps1', '.jar']
        if file_ext in high_risk_extensions:
            risk_score += 10
            indicators.append(f'High-risk file extension: {file_ext}')

        # Zone.Identifier risk
        zone_data = analysis.get('zone_identifier', {})
        if zone_data:
            zone_id = zone_data.get('zone_id')
            if zone_id == 3:  # Internet
                risk_score += 30
                indicators.append('Downloaded from Internet (Zone 3)')
            elif zone_id == 4:  # Restricted
                risk_score += 50
                indicators.append('Downloaded from Restricted Sites (Zone 4)')

            # Check download URL
            host_url = zone_data.get('host_url', '').lower()
            suspicious_patterns = ['malware', 'crack', 'keygen', 'hack', 'payload']
            for pattern in suspicious_patterns:
                if pattern in host_url:
                    risk_score += 20
                    indicators.append(f'Suspicious download URL pattern: {pattern}')
                    break

        # PE metadata risk
        pe_data = analysis.get('pe_metadata', {})
        if pe_data:
            # Check for packers
            if pe_data.get('is_packed'):
                risk_score += 25
                indicators.append('PE file is packed (possible obfuscation)')

            # Check for suspicious imports
            suspicious_imports = pe_data.get('suspicious_imports', [])
            if suspicious_imports:
                risk_score += 15
                indicators.append(f'Suspicious API imports detected: {len(suspicious_imports)}')

            # Check digital signature
            if not pe_data.get('is_signed'):
                risk_score += 10
                indicators.append('PE file is not digitally signed')

        # EXIF metadata risk (for images)
        exif_data = analysis.get('exif_metadata', {})
        if exif_data:
            # Check for embedded GPS coordinates (privacy concern)
            if exif_data.get('has_gps'):
                risk_score += 5
                indicators.append('Image contains GPS coordinates')

        # Determine risk level
        if risk_score >= 70:
            risk_level = 'critical'
        elif risk_score >= 50:
            risk_level = 'high'
        elif risk_score >= 30:
            risk_level = 'medium'
        else:
            risk_level = 'low'

        return {
            'risk_level': risk_level,
            'risk_score': min(risk_score, 100),
            'indicators': indicators
        }

    def generate_timeline(self, results: List[Dict]) -> List[Dict]:
        """
        Generate chronological timeline from all metadata sources

        Returns:
            List of timeline events sorted by timestamp
        """
        timeline = []

        for result in results:
            file_path = result.get('file_path', 'Unknown')
            file_name = os.path.basename(file_path)

            # File system timestamps
            file_meta = result.get('file_metadata', {})
            if file_meta.get('created_time'):
                timeline.append({
                    'timestamp': file_meta['created_time'],
                    'event_type': 'file_created',
                    'file_name': file_name,
                    'file_path': file_path,
                    'source': 'file_system'
                })

            if file_meta.get('modified_time'):
                timeline.append({
                    'timestamp': file_meta['modified_time'],
                    'event_type': 'file_modified',
                    'file_name': file_name,
                    'file_path': file_path,
                    'source': 'file_system'
                })

            # EXIF timestamps
            exif_data = result.get('exif_metadata', {})
            if exif_data and exif_data.get('datetime_original'):
                timeline.append({
                    'timestamp': exif_data['datetime_original'],
                    'event_type': 'photo_taken',
                    'file_name': file_name,
                    'file_path': file_path,
                    'source': 'exif',
                    'camera': exif_data.get('camera_model')
                })

            # PE compilation timestamp
            pe_data = result.get('pe_metadata', {})
            if pe_data and pe_data.get('compile_time'):
                timeline.append({
                    'timestamp': pe_data['compile_time'],
                    'event_type': 'pe_compiled',
                    'file_name': file_name,
                    'file_path': file_path,
                    'source': 'pe'
                })

        # Sort by timestamp
        timeline.sort(key=lambda x: x.get('timestamp', ''))

        return timeline


def main():
    parser = argparse.ArgumentParser(
        description='Extract and aggregate metadata from files for forensic analysis',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__
    )

    parser.add_argument('--file', '-f', help='Single file to analyze')
    parser.add_argument('--directory', '-d', help='Directory to scan')
    parser.add_argument('--batch', '-b', help='Text file containing list of files to analyze')
    parser.add_argument('--recursive', '-r', action='store_true',
                       help='Scan directory recursively')
    parser.add_argument('--extensions', '-e', nargs='+',
                       help='Filter by extensions (e.g., .exe .dll .jpg)')
    parser.add_argument('--output', '-o', help='Output file (JSON)')
    parser.add_argument('--format', choices=['json', 'text'], default='text',
                       help='Output format')
    parser.add_argument('--assess-risk', action='store_true',
                       help='Include risk assessment')
    parser.add_argument('--timeline', action='store_true',
                       help='Generate timeline of events')

    args = parser.parse_args()

    if not args.file and not args.directory and not args.batch:
        parser.print_help()
        sys.exit(1)

    extractor = MetadataExtractor()
    results = []

    # Analyze single file
    if args.file:
        result = extractor.analyze_file(args.file, assess_risk=args.assess_risk)
        results = [result]

    # Scan directory
    elif args.directory:
        results = extractor.analyze_directory(
            args.directory,
            recursive=args.recursive,
            extensions=args.extensions,
            assess_risk=args.assess_risk
        )

    # Batch analysis
    elif args.batch:
        results = extractor.analyze_batch(args.batch, assess_risk=args.assess_risk)

    # Generate timeline if requested
    timeline = []
    if args.timeline:
        timeline = extractor.generate_timeline(results)

    # Output results
    if args.format == 'json':
        output_data = {
            'scan_timestamp': datetime.utcnow().isoformat() + 'Z',
            'total_files_analyzed': len(results),
            'results': results
        }

        if args.timeline:
            output_data['timeline'] = timeline

        output_json = json.dumps(output_data, indent=2)

        if args.output:
            with open(args.output, 'w') as f:
                f.write(output_json)
            print(f'\nResults saved to: {args.output}', file=sys.stderr)
        else:
            print(output_json)

    else:  # text format
        print('\n' + '=' * 80)
        print('METADATA EXTRACTION RESULTS - PHASE 2')
        print('=' * 80)
        print(f'Files analyzed: {len(results)}')
        print()

        for idx, result in enumerate(results, 1):
            print(f'[{idx}] {result.get("file_path", "Unknown")}')
            print('-' * 80)

            # File metadata
            file_meta = result.get('file_metadata', {})
            print(f'  File size: {file_meta.get("file_size", 0):,} bytes')
            print(f'  Extension: {file_meta.get("file_extension", "N/A")}')
            print(f'  Created: {file_meta.get("created_time", "N/A")}')
            print(f'  Modified: {file_meta.get("modified_time", "N/A")}')

            # Hashes
            hashes = result.get('hashes', {})
            if hashes.get('sha256'):
                print(f'  SHA256: {hashes["sha256"]}')

            # Metadata sources
            sources = result.get('metadata_sources', [])
            print(f'  Metadata sources: {", ".join(sources)}')

            # Zone.Identifier
            zone_data = result.get('zone_identifier', {})
            if zone_data:
                print(f'  Zone ID: {zone_data.get("zone_id")} ({zone_data.get("zone_name")})')
                if zone_data.get('host_url'):
                    print(f'  Download URL: {zone_data["host_url"]}')

            # PE metadata
            pe_data = result.get('pe_metadata', {})
            if pe_data:
                print(f'  PE Type: {pe_data.get("pe_type", "N/A")}')
                print(f'  Compile Time: {pe_data.get("compile_time", "N/A")}')
                if pe_data.get('is_packed'):
                    print(f'  WARNING: File is packed')

            # EXIF metadata
            exif_data = result.get('exif_metadata', {})
            if exif_data:
                print(f'  Camera: {exif_data.get("camera_model", "N/A")}')
                if exif_data.get('has_gps'):
                    print(f'  GPS: {exif_data.get("gps_latitude")}, {exif_data.get("gps_longitude")}')

            # Risk assessment
            if args.assess_risk and 'risk_assessment' in result:
                risk = result['risk_assessment']
                print(f'\n  Risk Assessment:')
                print(f'    Level: {risk["risk_level"].upper()} ({risk["risk_score"]}/100)')
                if risk['indicators']:
                    print(f'    Indicators:')
                    for indicator in risk['indicators']:
                        print(f'      - {indicator}')

            print()

        # Timeline
        if args.timeline and timeline:
            print('\n' + '=' * 80)
            print('TIMELINE OF EVENTS')
            print('=' * 80)
            for event in timeline:
                print(f'{event["timestamp"]} | {event["event_type"]:20s} | {event["file_name"]} ({event["source"]})')

        # Save to file
        if args.output:
            output_data = {
                'scan_timestamp': datetime.utcnow().isoformat() + 'Z',
                'total_files_analyzed': len(results),
                'results': results
            }
            if args.timeline:
                output_data['timeline'] = timeline

            with open(args.output, 'w') as f:
                json.dump(output_data, f, indent=2)
            print(f'\nJSON results saved to: {args.output}')


if __name__ == '__main__':
    main()
