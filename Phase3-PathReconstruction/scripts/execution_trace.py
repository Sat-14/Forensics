#!/usr/bin/env python3
"""
Execution Trace Analyzer - Phase 3: Path Reconstruction
Analyzes execution artifacts to trace malware behavior

Analyzes:
- Prefetch files (Windows execution tracking)
- AmCache (Application execution history)
- ShimCache (Application Compatibility Cache)
- UserAssist (GUI program execution)
- RecentDocs (Recently accessed documents)
- JumpLists (Application jump lists)

Author: ZIWIZ Forensic Pipeline
License: MIT
"""

import argparse
import json
import struct
from datetime import datetime, timedelta
from pathlib import Path
from typing import List, Dict, Optional
import re

class ExecutionTraceAnalyzer:
    """Analyze Windows execution artifacts"""

    # Windows FILETIME epoch
    FILETIME_EPOCH = datetime(1601, 1, 1)

    def __init__(self):
        """Initialize execution trace analyzer"""
        self.artifacts = {
            'prefetch': [],
            'amcache': [],
            'shimcache': [],
            'userassist': [],
            'recentdocs': [],
        }
        self.execution_timeline = []

    def parse_prefetch(self, prefetch_dir: str):
        """
        Parse Windows Prefetch files (.pf)

        Prefetch files track program execution:
        - Executable name
        - Last execution time
        - Run count
        - Files/DLLs loaded

        Args:
            prefetch_dir: Path to C:\\Windows\\Prefetch
        """
        print(f"[*] Parsing Prefetch files: {prefetch_dir}")

        prefetch_path = Path(prefetch_dir)

        if not prefetch_path.exists():
            print(f"[!] Prefetch directory not found: {prefetch_dir}")
            return

        pf_files = list(prefetch_path.glob('*.pf'))
        print(f"[*] Found {len(pf_files)} prefetch files")

        for pf_file in pf_files:
            try:
                pf_data = self.parse_prefetch_file(pf_file)
                if pf_data:
                    self.artifacts['prefetch'].append(pf_data)

                    # Add to timeline
                    if pf_data.get('last_execution_time'):
                        self.execution_timeline.append({
                            'timestamp': pf_data['last_execution_time'],
                            'source': 'prefetch',
                            'event_type': 'PROGRAM_EXECUTED',
                            'description': f"Executed: {pf_data['executable_name']}",
                            'details': pf_data,
                        })

            except Exception as e:
                print(f"[!] Error parsing {pf_file.name}: {e}")

        print(f"[+] Parsed {len(self.artifacts['prefetch'])} prefetch files")

    def parse_prefetch_file(self, pf_file: Path) -> Optional[Dict]:
        """
        Parse individual .pf file (simplified parsing)

        Full parsing requires libscca or prefetch-parser library
        This is a basic implementation for demonstration

        Args:
            pf_file: Path to .pf file

        Returns:
            Parsed prefetch data or None
        """
        # Extract executable name from filename (e.g., MALWARE.EXE-ABC12345.pf)
        filename = pf_file.name
        match = re.match(r'(.+?)-([A-F0-9]{8})\.pf', filename, re.IGNORECASE)

        if not match:
            return None

        executable_name = match.group(1)
        prefetch_hash = match.group(2)

        # Get file modification time as proxy for last execution
        last_exec = datetime.fromtimestamp(pf_file.stat().st_mtime)

        # Basic metadata
        pf_data = {
            'prefetch_file': filename,
            'executable_name': executable_name,
            'prefetch_hash': prefetch_hash,
            'last_execution_time': last_exec.isoformat() + 'Z',
            'file_path': str(pf_file),
        }

        # Try to read basic header (Windows 10 format)
        try:
            with open(pf_file, 'rb') as f:
                # Read version (offset 0x00)
                version = struct.unpack('<I', f.read(4))[0]

                # Skip signature
                f.seek(0x04)
                signature = f.read(4)

                pf_data['version'] = version
                pf_data['signature'] = signature.hex()

                # For full parsing, use python-prefetch or libscca
                # This basic version provides essential metadata

        except Exception as e:
            print(f"[!] Could not read prefetch header: {e}")

        return pf_data

    def parse_shimcache(self, shimcache_file: str):
        """
        Parse ShimCache data (Application Compatibility Cache)

        ShimCache tracks executed programs even if they never ran
        Located in: SYSTEM\\CurrentControlSet\\Control\\Session Manager\\AppCompatCache

        Args:
            shimcache_file: Path to exported ShimCache data (JSON format)
        """
        print(f"[*] Parsing ShimCache: {shimcache_file}")

        if not Path(shimcache_file).exists():
            print(f"[!] ShimCache file not found: {shimcache_file}")
            return

        # Assume pre-parsed JSON from tools like ShimCacheParser.py or AppCompatCacheParser
        try:
            with open(shimcache_file, 'r') as f:
                data = json.load(f)

            entries = data.get('entries', [])

            for entry in entries:
                self.artifacts['shimcache'].append(entry)

                # Add to timeline if timestamp exists
                if entry.get('last_modified'):
                    self.execution_timeline.append({
                        'timestamp': entry['last_modified'],
                        'source': 'shimcache',
                        'event_type': 'FILE_MODIFIED',
                        'description': f"ShimCache entry: {entry.get('path', 'Unknown')}",
                        'details': entry,
                    })

            print(f"[+] Parsed {len(entries)} ShimCache entries")

        except Exception as e:
            print(f"[!] Error parsing ShimCache: {e}")

    def parse_amcache(self, amcache_file: str):
        """
        Parse AmCache data (Application execution and installation)

        AmCache.hve contains:
        - Program execution history
        - Installation metadata
        - File compilation times
        - SHA1 hashes

        Args:
            amcache_file: Path to exported AmCache data (JSON)
        """
        print(f"[*] Parsing AmCache: {amcache_file}")

        if not Path(amcache_file).exists():
            print(f"[!] AmCache file not found: {amcache_file}")
            return

        # Assume pre-parsed JSON from AmcacheParser or similar tool
        try:
            with open(amcache_file, 'r') as f:
                data = json.load(f)

            entries = data.get('entries', [])

            for entry in entries:
                self.artifacts['amcache'].append(entry)

                # Add to timeline
                if entry.get('first_execution'):
                    self.execution_timeline.append({
                        'timestamp': entry['first_execution'],
                        'source': 'amcache',
                        'event_type': 'PROGRAM_EXECUTED',
                        'description': f"AmCache: {entry.get('program_name', 'Unknown')}",
                        'details': entry,
                    })

            print(f"[+] Parsed {len(entries)} AmCache entries")

        except Exception as e:
            print(f"[!] Error parsing AmCache: {e}")

    def parse_userassist(self, userassist_file: str):
        """
        Parse UserAssist data (GUI program execution tracking)

        UserAssist tracks GUI programs executed via Windows Explorer
        Located in: NTUSER.DAT\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist

        Args:
            userassist_file: Path to exported UserAssist data (JSON)
        """
        print(f"[*] Parsing UserAssist: {userassist_file}")

        if not Path(userassist_file).exists():
            print(f"[!] UserAssist file not found: {userassist_file}")
            return

        try:
            with open(userassist_file, 'r') as f:
                data = json.load(f)

            entries = data.get('entries', [])

            for entry in entries:
                self.artifacts['userassist'].append(entry)

                if entry.get('last_execution'):
                    self.execution_timeline.append({
                        'timestamp': entry['last_execution'],
                        'source': 'userassist',
                        'event_type': 'GUI_PROGRAM_EXECUTED',
                        'description': f"UserAssist: {entry.get('program', 'Unknown')}",
                        'details': entry,
                    })

            print(f"[+] Parsed {len(entries)} UserAssist entries")

        except Exception as e:
            print(f"[!] Error parsing UserAssist: {e}")

    def identify_suspicious_executions(self) -> List[Dict]:
        """
        Identify suspicious program executions

        Returns:
            List of suspicious execution artifacts
        """
        print("[*] Identifying suspicious executions...")

        suspicious = []

        # Check prefetch
        for pf in self.artifacts['prefetch']:
            exe_name = pf['executable_name'].lower()

            # Suspicious executable names
            if any(name in exe_name for name in ['temp', 'download', 'public', 'appdata']):
                suspicious.append({
                    'source': 'prefetch',
                    'reason': 'Execution from temporary/download location',
                    'artifact': pf,
                    'severity': 'MEDIUM',
                })

            # Known malware patterns
            if any(pattern in exe_name for pattern in ['crack', 'keygen', 'patch', 'loader']):
                suspicious.append({
                    'source': 'prefetch',
                    'reason': 'Suspicious executable name pattern',
                    'artifact': pf,
                    'severity': 'HIGH',
                })

        # Check shimcache
        for entry in self.artifacts['shimcache']:
            path = entry.get('path', '').lower()

            # Check for execution from suspicious paths
            if any(folder in path for folder in ['\\temp\\', '\\downloads\\', '\\public\\']):
                if path.endswith(('.exe', '.dll', '.bat', '.ps1')):
                    suspicious.append({
                        'source': 'shimcache',
                        'reason': 'Program in suspicious location',
                        'artifact': entry,
                        'severity': 'MEDIUM',
                    })

        print(f"[+] Identified {len(suspicious)} suspicious executions")

        return suspicious

    def generate_execution_timeline(self) -> List[Dict]:
        """
        Generate chronological execution timeline

        Returns:
            Sorted timeline of all execution events
        """
        print("[*] Generating execution timeline...")

        # Sort by timestamp
        self.execution_timeline.sort(key=lambda x: x['timestamp'])

        print(f"[+] Generated timeline with {len(self.execution_timeline)} events")

        return self.execution_timeline

    def export_json(self, output_file: str):
        """Export execution trace analysis to JSON"""
        print(f"[*] Exporting execution trace to JSON: {output_file}")

        suspicious = self.identify_suspicious_executions()
        timeline = self.generate_execution_timeline()

        output = {
            'analysis_timestamp': datetime.utcnow().isoformat() + 'Z',
            'artifacts': self.artifacts,
            'execution_timeline': timeline,
            'suspicious_executions': suspicious,
            'statistics': {
                'total_executions': len(timeline),
                'prefetch_entries': len(self.artifacts['prefetch']),
                'shimcache_entries': len(self.artifacts['shimcache']),
                'amcache_entries': len(self.artifacts['amcache']),
                'userassist_entries': len(self.artifacts['userassist']),
                'suspicious_count': len(suspicious),
            }
        }

        with open(output_file, 'w', encoding='utf-8') as f:
            json.dump(output, f, indent=2)

        print(f"[+] JSON export completed: {output_file}")

    def generate_text_report(self, output_file: str):
        """Generate human-readable text report"""
        print(f"[*] Generating text report: {output_file}")

        suspicious = self.identify_suspicious_executions()
        timeline = self.generate_execution_timeline()

        with open(output_file, 'w', encoding='utf-8') as f:
            f.write("="*80 + "\n")
            f.write("EXECUTION TRACE ANALYSIS REPORT\n")
            f.write("="*80 + "\n\n")

            f.write(f"Analysis Time: {datetime.utcnow().isoformat()}Z\n")
            f.write(f"Total Execution Events: {len(timeline)}\n")
            f.write(f"Suspicious Executions: {len(suspicious)}\n\n")

            # Statistics
            f.write("ARTIFACT STATISTICS:\n")
            f.write("-"*80 + "\n")
            f.write(f"Prefetch Entries:   {len(self.artifacts['prefetch'])}\n")
            f.write(f"ShimCache Entries:  {len(self.artifacts['shimcache'])}\n")
            f.write(f"AmCache Entries:    {len(self.artifacts['amcache'])}\n")
            f.write(f"UserAssist Entries: {len(self.artifacts['userassist'])}\n\n")

            # Suspicious executions
            if suspicious:
                f.write("="*80 + "\n")
                f.write("SUSPICIOUS EXECUTIONS\n")
                f.write("="*80 + "\n\n")

                high = [s for s in suspicious if s['severity'] == 'HIGH']
                medium = [s for s in suspicious if s['severity'] == 'MEDIUM']

                if high:
                    f.write(f"HIGH SEVERITY ({len(high)} events):\n")
                    f.write("-"*80 + "\n")
                    for item in high:
                        f.write(f"Source: {item['source']}\n")
                        f.write(f"Reason: {item['reason']}\n")

                        artifact = item['artifact']
                        if 'executable_name' in artifact:
                            f.write(f"Executable: {artifact['executable_name']}\n")
                        if 'path' in artifact:
                            f.write(f"Path: {artifact['path']}\n")

                        f.write("\n")

                if medium:
                    f.write(f"\nMEDIUM SEVERITY ({len(medium)} events):\n")
                    f.write("-"*80 + "\n")
                    for item in medium[:20]:  # Limit to 20
                        f.write(f"{item['reason']} - {item['source']}\n")

            # Execution timeline
            f.write("\n" + "="*80 + "\n")
            f.write("EXECUTION TIMELINE (Recent 50 events)\n")
            f.write("="*80 + "\n\n")

            for event in timeline[-50:]:  # Last 50 events
                f.write(f"{event['timestamp']} - {event['description']}\n")
                f.write(f"  Source: {event['source']}\n\n")

        print(f"[+] Text report generated: {output_file}")

    def print_summary(self):
        """Print summary to console"""
        print("\n" + "="*60)
        print("EXECUTION TRACE ANALYSIS SUMMARY")
        print("="*60)
        print(f"Total Execution Events: {len(self.execution_timeline)}")
        print(f"\nArtifacts Parsed:")
        print(f"  Prefetch:   {len(self.artifacts['prefetch'])}")
        print(f"  ShimCache:  {len(self.artifacts['shimcache'])}")
        print(f"  AmCache:    {len(self.artifacts['amcache'])}")
        print(f"  UserAssist: {len(self.artifacts['userassist'])}")

        suspicious = self.identify_suspicious_executions()
        if suspicious:
            print(f"\nSuspicious Executions: {len(suspicious)}")
            high = sum(1 for s in suspicious if s['severity'] == 'HIGH')
            medium = sum(1 for s in suspicious if s['severity'] == 'MEDIUM')
            print(f"  HIGH severity: {high}")
            print(f"  MEDIUM severity: {medium}")

        print("="*60 + "\n")


def main():
    parser = argparse.ArgumentParser(
        description="Analyze Windows execution artifacts for forensic investigation",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Parse Prefetch files
  python execution_trace.py --prefetch C:\\Windows\\Prefetch --output execution_trace.json

  # Parse multiple artifact sources
  python execution_trace.py \\
      --prefetch C:\\Windows\\Prefetch \\
      --shimcache shimcache.json \\
      --amcache amcache.json \\
      --output full_execution_trace.json \\
      --text-report report.txt

Notes:
  - Prefetch: Parse directly from C:\\Windows\\Prefetch
  - ShimCache/AmCache/UserAssist: Export to JSON using specialized tools first
    - ShimCache: Use ShimCacheParser.py or AppCompatCacheParser
    - AmCache: Use AmcacheParser or RegRipper
    - UserAssist: Use UserAssistParser or RegRipper
        """
    )

    parser.add_argument('--prefetch', help='Path to Prefetch directory')
    parser.add_argument('--shimcache', help='Path to ShimCache JSON export')
    parser.add_argument('--amcache', help='Path to AmCache JSON export')
    parser.add_argument('--userassist', help='Path to UserAssist JSON export')
    parser.add_argument('--output', required=True, help='Output JSON file')
    parser.add_argument('--text-report', help='Generate text report to file')

    args = parser.parse_args()

    # Create analyzer
    analyzer = ExecutionTraceAnalyzer()

    # Parse artifacts
    if args.prefetch:
        analyzer.parse_prefetch(args.prefetch)

    if args.shimcache:
        analyzer.parse_shimcache(args.shimcache)

    if args.amcache:
        analyzer.parse_amcache(args.amcache)

    if args.userassist:
        analyzer.parse_userassist(args.userassist)

    # Print summary
    analyzer.print_summary()

    # Export results
    analyzer.export_json(args.output)

    if args.text_report:
        analyzer.generate_text_report(args.text_report)

    print("\n[+] Execution trace analysis completed")


if __name__ == '__main__':
    main()
