#!/usr/bin/env python3
"""
Zone Identifier & Alternate Data Streams Parser
================================================
Extracts Windows Zone.Identifier metadata to determine file download source.

Zones:
  0 = Local Machine
  1 = Local Intranet
  2 = Trusted Sites
  3 = Internet (most malware)
  4 = Restricted Sites

Usage:
  python zone_identifier.py --file suspicious.exe
  python zone_identifier.py --directory C:\\Downloads --recursive
"""

import os
import sys
import json
import argparse
import subprocess
import platform
from pathlib import Path
from typing import Dict, List, Optional
from datetime import datetime


class ZoneIdentifierParser:
    """Parse Windows Zone.Identifier and Alternate Data Streams"""

    ZONE_NAMES = {
        0: "Local Machine",
        1: "Local Intranet",
        2: "Trusted Sites",
        3: "Internet",
        4: "Restricted Sites"
    }

    def __init__(self):
        self.platform = platform.system()

    def parse_zone_identifier(self, file_path: str) -> Dict:
        """
        Extract Zone.Identifier data from file

        Returns:
            dict: {
                'has_zone_id': bool,
                'zone_id': int,
                'zone_name': str,
                'referrer_url': str,
                'host_url': str,
                'raw_content': str
            }
        """
        result = {
            'file_path': file_path,
            'has_zone_id': False,
            'zone_id': None,
            'zone_name': None,
            'referrer_url': None,
            'host_url': None,
            'raw_content': None,
            'timestamp': datetime.utcnow().isoformat() + 'Z'
        }

        if self.platform != 'Windows':
            result['error'] = 'Zone.Identifier only available on Windows'
            return result

        try:
            # Use PowerShell to read Zone.Identifier stream
            ps_command = f'Get-Content -Path "{file_path}" -Stream Zone.Identifier -ErrorAction SilentlyContinue'

            process = subprocess.run(
                ['powershell', '-Command', ps_command],
                capture_output=True,
                text=True,
                timeout=10
            )

            if process.returncode == 0 and process.stdout.strip():
                result['has_zone_id'] = True
                result['raw_content'] = process.stdout.strip()

                # Parse Zone.Identifier content
                for line in process.stdout.split('\n'):
                    line = line.strip()

                    if line.startswith('ZoneId='):
                        zone_id = int(line.split('=')[1])
                        result['zone_id'] = zone_id
                        result['zone_name'] = self.ZONE_NAMES.get(zone_id, 'Unknown')

                    elif line.startswith('ReferrerUrl='):
                        result['referrer_url'] = line.split('=', 1)[1]

                    elif line.startswith('HostUrl='):
                        result['host_url'] = line.split('=', 1)[1]

        except subprocess.TimeoutExpired:
            result['error'] = 'PowerShell command timeout'
        except Exception as e:
            result['error'] = f'Failed to read Zone.Identifier: {str(e)}'

        return result

    def list_all_streams(self, file_path: str) -> List[Dict]:
        """
        List all Alternate Data Streams for a file

        Returns:
            list: [{stream_name: str, stream_size: int}]
        """
        streams = []

        if self.platform != 'Windows':
            return streams

        try:
            # Use PowerShell to list all streams
            ps_command = f'Get-Item -Path "{file_path}" -Stream * | Select-Object Stream, Length | ConvertTo-Json'

            process = subprocess.run(
                ['powershell', '-Command', ps_command],
                capture_output=True,
                text=True,
                timeout=10
            )

            if process.returncode == 0 and process.stdout.strip():
                data = json.loads(process.stdout)

                # Handle single stream (dict) or multiple streams (list)
                if isinstance(data, dict):
                    data = [data]

                for stream in data:
                    if stream.get('Stream') != ':$DATA':  # Skip default stream
                        streams.append({
                            'stream_name': stream.get('Stream', ''),
                            'stream_size': stream.get('Length', 0)
                        })

        except Exception as e:
            print(f"Warning: Failed to list streams: {e}", file=sys.stderr)

        return streams

    def scan_directory(self, directory: str, recursive: bool = False,
                      extensions: Optional[List[str]] = None) -> List[Dict]:
        """
        Scan directory for files with Zone.Identifier

        Args:
            directory: Directory path to scan
            recursive: Scan subdirectories
            extensions: Filter by file extensions (e.g., ['.exe', '.dll'])

        Returns:
            list: Results for each file with Zone.Identifier
        """
        results = []

        path = Path(directory)
        if not path.exists():
            return [{'error': f'Directory not found: {directory}'}]

        # Get file pattern
        pattern = '**/*' if recursive else '*'

        for file_path in path.glob(pattern):
            if file_path.is_file():
                # Filter by extension if specified
                if extensions and file_path.suffix.lower() not in extensions:
                    continue

                zone_data = self.parse_zone_identifier(str(file_path))

                # Only include files with Zone.Identifier
                if zone_data.get('has_zone_id'):
                    # Add file metadata
                    zone_data['file_name'] = file_path.name
                    zone_data['file_size'] = file_path.stat().st_size
                    zone_data['file_extension'] = file_path.suffix

                    # List all ADS
                    zone_data['alternate_streams'] = self.list_all_streams(str(file_path))

                    results.append(zone_data)

        return results

    def assess_risk(self, zone_data: Dict) -> Dict:
        """
        Assess security risk based on Zone.Identifier data

        Returns:
            dict: {
                'risk_level': str (high/medium/low),
                'risk_score': int (0-100),
                'indicators': [str]
            }
        """
        risk_score = 0
        indicators = []

        # Zone ID risk
        zone_id = zone_data.get('zone_id')
        if zone_id == 3:  # Internet
            risk_score += 40
            indicators.append('Downloaded from Internet (Zone 3)')
        elif zone_id == 4:  # Restricted
            risk_score += 60
            indicators.append('Downloaded from Restricted Sites (Zone 4)')

        # Suspicious URLs
        host_url = zone_data.get('host_url', '').lower()
        referrer_url = zone_data.get('referrer_url', '').lower()

        suspicious_patterns = [
            '.exe', '.dll', '.scr', '.bat', '.cmd', '.vbs',
            'download', 'payload', 'malware', 'hack'
        ]

        for pattern in suspicious_patterns:
            if pattern in host_url or pattern in referrer_url:
                risk_score += 10
                indicators.append(f'Suspicious URL pattern: {pattern}')

        # Determine risk level
        if risk_score >= 60:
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


def main():
    parser = argparse.ArgumentParser(
        description='Extract Zone.Identifier and Alternate Data Streams metadata',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__
    )

    parser.add_argument('--file', '-f', help='Single file to analyze')
    parser.add_argument('--directory', '-d', help='Directory to scan')
    parser.add_argument('--recursive', '-r', action='store_true',
                       help='Scan directory recursively')
    parser.add_argument('--extensions', '-e', nargs='+',
                       help='Filter by extensions (e.g., .exe .dll)')
    parser.add_argument('--output', '-o', help='Output file (JSON)')
    parser.add_argument('--format', choices=['json', 'text'], default='text',
                       help='Output format')
    parser.add_argument('--assess-risk', action='store_true',
                       help='Include risk assessment')

    args = parser.parse_args()

    if not args.file and not args.directory:
        parser.print_help()
        sys.exit(1)

    # Check Windows platform
    if platform.system() != 'Windows':
        print('Error: Zone.Identifier analysis only available on Windows', file=sys.stderr)
        sys.exit(1)

    analyzer = ZoneIdentifierParser()
    results = []

    # Analyze single file
    if args.file:
        result = analyzer.parse_zone_identifier(args.file)
        result['alternate_streams'] = analyzer.list_all_streams(args.file)

        if args.assess_risk:
            result['risk_assessment'] = analyzer.assess_risk(result)

        results = [result]

    # Scan directory
    elif args.directory:
        results = analyzer.scan_directory(
            args.directory,
            recursive=args.recursive,
            extensions=args.extensions
        )

        if args.assess_risk:
            for result in results:
                result['risk_assessment'] = analyzer.assess_risk(result)

    # Output results
    if args.format == 'json':
        output_data = {
            'scan_timestamp': datetime.utcnow().isoformat() + 'Z',
            'total_files_analyzed': len(results),
            'files_with_zone_id': sum(1 for r in results if r.get('has_zone_id')),
            'results': results
        }

        output_json = json.dumps(output_data, indent=2)

        if args.output:
            with open(args.output, 'w') as f:
                f.write(output_json)
            print(f'Results saved to: {args.output}')
        else:
            print(output_json)

    else:  # text format
        print('=' * 80)
        print('ZONE.IDENTIFIER ANALYSIS RESULTS')
        print('=' * 80)
        print(f'Files analyzed: {len(results)}')
        print(f'Files with Zone.Identifier: {sum(1 for r in results if r.get("has_zone_id"))}')
        print()

        for idx, result in enumerate(results, 1):
            print(f'[{idx}] {result.get("file_path", "Unknown")}')
            print('-' * 80)

            if result.get('has_zone_id'):
                print(f'  Zone ID: {result.get("zone_id")} ({result.get("zone_name")})')

                if result.get('host_url'):
                    print(f'  Host URL: {result["host_url"]}')

                if result.get('referrer_url'):
                    print(f'  Referrer URL: {result["referrer_url"]}')

                # Show alternate streams
                streams = result.get('alternate_streams', [])
                if streams:
                    print(f'  Alternate Data Streams: {len(streams)}')
                    for stream in streams:
                        print(f'    - {stream["stream_name"]}: {stream["stream_size"]} bytes')

                # Show risk assessment
                if args.assess_risk and 'risk_assessment' in result:
                    risk = result['risk_assessment']
                    print(f'  Risk Level: {risk["risk_level"].upper()} ({risk["risk_score"]}/100)')
                    if risk['indicators']:
                        print('  Risk Indicators:')
                        for indicator in risk['indicators']:
                            print(f'    - {indicator}')
            else:
                print('  No Zone.Identifier found')

            print()

        # Save to file
        if args.output:
            output_data = {
                'scan_timestamp': datetime.utcnow().isoformat() + 'Z',
                'total_files_analyzed': len(results),
                'results': results
            }
            with open(args.output, 'w') as f:
                json.dump(output_data, f, indent=2)
            print(f'\nJSON results saved to: {args.output}')


if __name__ == '__main__':
    main()
