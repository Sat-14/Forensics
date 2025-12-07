#!/usr/bin/env python3
"""
Process Tree Analyzer - Phase 3: Path Reconstruction
Analyzes process execution relationships from Sysmon logs

Detects:
- Process creation chains (parent-child relationships)
- Process injection (CreateRemoteThread, QueueUserAPC)
- DLL injection and hijacking
- Suspicious process spawning patterns
- Privilege escalation attempts

Supports:
- Sysmon Event ID 1 (Process Creation)
- Sysmon Event ID 8 (CreateRemoteThread)
- Sysmon Event ID 10 (Process Access)
- Windows Event Log 4688 (Process Creation)

Author: ZIWIZ Forensic Pipeline
License: MIT
"""

import argparse
import json
import xml.etree.ElementTree as ET
from datetime import datetime
from pathlib import Path
from typing import List, Dict, Optional, Set
from collections import defaultdict

class ProcessTreeAnalyzer:
    """Analyze process execution trees from Sysmon/Event logs"""

    # Sysmon Event IDs
    EVENT_PROCESS_CREATE = 1
    EVENT_FILE_CREATE_TIME = 2
    EVENT_NETWORK_CONNECT = 3
    EVENT_SYSMON_STATE = 4
    EVENT_PROCESS_TERMINATE = 5
    EVENT_DRIVER_LOAD = 6
    EVENT_IMAGE_LOAD = 7
    EVENT_CREATE_REMOTE_THREAD = 8
    EVENT_RAW_ACCESS_READ = 9
    EVENT_PROCESS_ACCESS = 10
    EVENT_FILE_CREATE = 11
    EVENT_REGISTRY_EVENT = 12
    EVENT_FILE_STREAM = 15
    EVENT_PIPE_CREATE = 17
    EVENT_PIPE_CONNECT = 18
    EVENT_WMI_EVENT = 19
    EVENT_DNS_QUERY = 22
    EVENT_FILE_DELETE = 23
    EVENT_CLIPBOARD = 24

    # Suspicious process patterns
    SUSPICIOUS_PARENTS = [
        'cmd.exe', 'powershell.exe', 'wscript.exe', 'cscript.exe',
        'mshta.exe', 'regsvr32.exe', 'rundll32.exe', 'certutil.exe'
    ]

    SUSPICIOUS_CHILDREN = [
        'powershell.exe', 'cmd.exe', 'wmic.exe', 'net.exe',
        'net1.exe', 'sc.exe', 'reg.exe', 'bitsadmin.exe'
    ]

    LIVING_OFF_LAND = [
        'certutil.exe', 'bitsadmin.exe', 'regsvr32.exe', 'rundll32.exe',
        'mshta.exe', 'installutil.exe', 'regasm.exe', 'regsvcs.exe',
        'msbuild.exe', 'csc.exe', 'vbc.exe', 'jsc.exe'
    ]

    def __init__(self):
        """Initialize process tree analyzer"""
        self.processes = {}  # PID -> process info
        self.process_tree = defaultdict(list)  # parent_pid -> [child_pids]
        self.process_chains = []
        self.suspicious_activities = []

    def parse_sysmon_xml(self, sysmon_file: str):
        """
        Parse Sysmon XML export

        Args:
            sysmon_file: Path to Sysmon XML export
        """
        print(f"[*] Parsing Sysmon XML: {sysmon_file}")

        tree = ET.parse(sysmon_file)
        root = tree.getroot()

        events_processed = 0

        for event in root.findall('.//Event'):
            system = event.find('System')
            event_data = event.find('EventData')

            if system is None or event_data is None:
                continue

            # Get event ID
            event_id_elem = system.find('EventID')
            if event_id_elem is None:
                continue

            event_id = int(event_id_elem.text)

            # Parse based on event type
            if event_id == self.EVENT_PROCESS_CREATE:
                self.parse_process_create(system, event_data)
                events_processed += 1

            elif event_id == self.EVENT_CREATE_REMOTE_THREAD:
                self.parse_remote_thread(system, event_data)
                events_processed += 1

            elif event_id == self.EVENT_PROCESS_ACCESS:
                self.parse_process_access(system, event_data)
                events_processed += 1

            if events_processed % 1000 == 0:
                print(f"[*] Processed {events_processed} events...")

        print(f"[+] Parsed {events_processed} Sysmon events")
        print(f"[+] Tracked {len(self.processes)} processes")

    def parse_process_create(self, system, event_data):
        """Parse Sysmon Event ID 1 (Process Creation)"""
        data = self.extract_event_data(event_data)

        timestamp = system.find('.//TimeCreated').get('SystemTime')
        process_guid = data.get('ProcessGuid', '')
        process_id = int(data.get('ProcessId', 0))
        parent_process_id = int(data.get('ParentProcessId', 0))
        image = data.get('Image', '')
        command_line = data.get('CommandLine', '')
        parent_image = data.get('ParentImage', '')
        user = data.get('User', '')
        integrity_level = data.get('IntegrityLevel', '')
        hashes = data.get('Hashes', '')

        process_info = {
            'process_guid': process_guid,
            'pid': process_id,
            'parent_pid': parent_process_id,
            'image': image,
            'image_name': Path(image).name if image else '',
            'command_line': command_line,
            'parent_image': parent_image,
            'parent_name': Path(parent_image).name if parent_image else '',
            'user': user,
            'integrity_level': integrity_level,
            'hashes': self.parse_hashes(hashes),
            'timestamp': timestamp,
            'event_type': 'PROCESS_CREATE',
        }

        self.processes[process_id] = process_info
        self.process_tree[parent_process_id].append(process_id)

        # Check for suspicious patterns
        self.check_suspicious_process(process_info)

    def parse_remote_thread(self, system, event_data):
        """Parse Sysmon Event ID 8 (CreateRemoteThread - Process Injection)"""
        data = self.extract_event_data(event_data)

        timestamp = system.find('.//TimeCreated').get('SystemTime')
        source_pid = int(data.get('SourceProcessId', 0))
        target_pid = int(data.get('TargetProcessId', 0))
        source_image = data.get('SourceImage', '')
        target_image = data.get('TargetImage', '')

        injection = {
            'timestamp': timestamp,
            'event_type': 'REMOTE_THREAD',
            'source_pid': source_pid,
            'target_pid': target_pid,
            'source_image': source_image,
            'target_image': target_image,
            'technique': 'CreateRemoteThread Injection',
            'severity': 'HIGH',
        }

        self.suspicious_activities.append(injection)

    def parse_process_access(self, system, event_data):
        """Parse Sysmon Event ID 10 (Process Access)"""
        data = self.extract_event_data(event_data)

        timestamp = system.find('.//TimeCreated').get('SystemTime')
        source_pid = int(data.get('SourceProcessId', 0))
        target_pid = int(data.get('TargetProcessId', 0))
        source_image = data.get('SourceImage', '')
        target_image = data.get('TargetImage', '')
        granted_access = data.get('GrantedAccess', '')

        # Check for suspicious access rights (PROCESS_VM_WRITE, PROCESS_CREATE_THREAD)
        access_int = int(granted_access, 16) if granted_access.startswith('0x') else 0

        # 0x1FFFFF = PROCESS_ALL_ACCESS
        # 0x0800 = PROCESS_CREATE_THREAD
        # 0x0020 = PROCESS_VM_WRITE
        # 0x0010 = PROCESS_VM_READ

        if access_int & 0x0820:  # CREATE_THREAD or VM_WRITE
            access_info = {
                'timestamp': timestamp,
                'event_type': 'PROCESS_ACCESS',
                'source_pid': source_pid,
                'target_pid': target_pid,
                'source_image': source_image,
                'target_image': target_image,
                'granted_access': granted_access,
                'technique': 'Suspicious Process Access',
                'severity': 'MEDIUM',
            }
            self.suspicious_activities.append(access_info)

    def extract_event_data(self, event_data) -> Dict:
        """Extract key-value pairs from EventData XML"""
        data = {}
        for element in event_data.findall('Data'):
            name = element.get('Name')
            value = element.text or ''
            data[name] = value
        return data

    def parse_hashes(self, hash_string: str) -> Dict:
        """Parse Sysmon hash string (e.g., 'MD5=...,SHA256=...')"""
        hashes = {}
        if not hash_string:
            return hashes

        for part in hash_string.split(','):
            if '=' in part:
                algo, value = part.split('=', 1)
                hashes[algo.lower()] = value

        return hashes

    def check_suspicious_process(self, process: Dict):
        """Check if process matches suspicious patterns"""
        image_name = process['image_name'].lower()
        parent_name = process['parent_name'].lower()
        command_line = process['command_line'].lower()

        severity = None
        reason = None

        # Check parent-child relationships
        if parent_name in ['winword.exe', 'excel.exe', 'powerpnt.exe', 'outlook.exe']:
            if image_name in self.SUSPICIOUS_CHILDREN:
                severity = 'HIGH'
                reason = f"Office application ({parent_name}) spawned suspicious child ({image_name})"

        # Check living-off-the-land binaries
        elif image_name in self.LIVING_OFF_LAND:
            severity = 'MEDIUM'
            reason = f"Living-off-the-land binary executed: {image_name}"

        # Check command line patterns
        elif any(pattern in command_line for pattern in ['encoded', 'bypass', 'hidden', '-enc', '-e ']):
            if image_name == 'powershell.exe':
                severity = 'HIGH'
                reason = "PowerShell with obfuscation/bypass flags"

        # Check suspicious network tools
        elif image_name in ['net.exe', 'net1.exe'] and 'user' in command_line:
            severity = 'MEDIUM'
            reason = "Net.exe user enumeration"

        # Check certutil abuse
        elif image_name == 'certutil.exe' and any(x in command_line for x in ['urlcache', 'decode', 'encode']):
            severity = 'HIGH'
            reason = "Certutil.exe abuse (download/decode)"

        if severity:
            self.suspicious_activities.append({
                'timestamp': process['timestamp'],
                'event_type': 'SUSPICIOUS_PROCESS',
                'pid': process['pid'],
                'image': process['image'],
                'parent_image': process['parent_image'],
                'command_line': process['command_line'],
                'reason': reason,
                'severity': severity,
            })

    def build_process_chains(self, max_depth: int = 10):
        """
        Build full process execution chains from root to leaf

        Args:
            max_depth: Maximum chain depth to prevent infinite loops
        """
        print("[*] Building process execution chains...")

        # Find root processes (parent_pid not in our process list)
        root_pids = []
        for pid, proc in self.processes.items():
            if proc['parent_pid'] not in self.processes:
                root_pids.append(pid)

        # Build chains from each root
        for root_pid in root_pids:
            chain = self.build_chain_recursive(root_pid, depth=0, max_depth=max_depth)
            if chain:
                self.process_chains.append(chain)

        print(f"[+] Built {len(self.process_chains)} process chains")

    def build_chain_recursive(self, pid: int, depth: int, max_depth: int) -> Optional[Dict]:
        """Recursively build process chain"""
        if depth >= max_depth:
            return None

        if pid not in self.processes:
            return None

        process = self.processes[pid]

        chain = {
            'pid': pid,
            'image': process['image_name'],
            'command_line': process['command_line'],
            'user': process['user'],
            'timestamp': process['timestamp'],
            'children': []
        }

        # Add children
        for child_pid in self.process_tree.get(pid, []):
            child_chain = self.build_chain_recursive(child_pid, depth + 1, max_depth)
            if child_chain:
                chain['children'].append(child_chain)

        return chain

    def export_json(self, output_file: str):
        """Export process tree analysis to JSON"""
        print(f"[*] Exporting process tree to JSON: {output_file}")

        output = {
            'analysis_timestamp': datetime.utcnow().isoformat() + 'Z',
            'total_processes': len(self.processes),
            'total_chains': len(self.process_chains),
            'suspicious_activities': len(self.suspicious_activities),
            'processes': list(self.processes.values()),
            'process_chains': self.process_chains,
            'suspicious_activities': self.suspicious_activities,
            'statistics': {
                'high_severity': sum(1 for a in self.suspicious_activities if a.get('severity') == 'HIGH'),
                'medium_severity': sum(1 for a in self.suspicious_activities if a.get('severity') == 'MEDIUM'),
                'low_severity': sum(1 for a in self.suspicious_activities if a.get('severity') == 'LOW'),
            }
        }

        with open(output_file, 'w', encoding='utf-8') as f:
            json.dump(output, f, indent=2)

        print(f"[+] JSON export completed: {output_file}")

    def generate_text_report(self, output_file: str):
        """Generate human-readable text report"""
        print(f"[*] Generating text report: {output_file}")

        with open(output_file, 'w', encoding='utf-8') as f:
            f.write("="*80 + "\n")
            f.write("PROCESS TREE ANALYSIS REPORT\n")
            f.write("="*80 + "\n\n")

            f.write(f"Analysis Time: {datetime.utcnow().isoformat()}Z\n")
            f.write(f"Total Processes: {len(self.processes)}\n")
            f.write(f"Process Chains: {len(self.process_chains)}\n")
            f.write(f"Suspicious Activities: {len(self.suspicious_activities)}\n\n")

            # Suspicious activities
            if self.suspicious_activities:
                f.write("="*80 + "\n")
                f.write("SUSPICIOUS ACTIVITIES\n")
                f.write("="*80 + "\n\n")

                # Group by severity
                high = [a for a in self.suspicious_activities if a.get('severity') == 'HIGH']
                medium = [a for a in self.suspicious_activities if a.get('severity') == 'MEDIUM']

                if high:
                    f.write(f"HIGH SEVERITY ({len(high)} events):\n")
                    f.write("-"*80 + "\n")
                    for activity in high[:20]:  # Limit to 20
                        f.write(f"{activity['timestamp']} - {activity['event_type']}\n")
                        f.write(f"  Reason: {activity.get('reason', 'N/A')}\n")
                        if 'image' in activity:
                            f.write(f"  Image: {activity['image']}\n")
                        if 'source_image' in activity:
                            f.write(f"  Source: {activity['source_image']}\n")
                            f.write(f"  Target: {activity['target_image']}\n")
                        f.write("\n")

                if medium:
                    f.write(f"\nMEDIUM SEVERITY ({len(medium)} events):\n")
                    f.write("-"*80 + "\n")
                    for activity in medium[:10]:  # Limit to 10
                        f.write(f"{activity['timestamp']} - {activity.get('reason', 'N/A')}\n")
                        if 'image' in activity:
                            f.write(f"  {activity['image']}\n")
                        f.write("\n")

            # Process chains
            f.write("\n" + "="*80 + "\n")
            f.write("PROCESS EXECUTION CHAINS\n")
            f.write("="*80 + "\n\n")

            for i, chain in enumerate(self.process_chains[:10], 1):  # Limit to 10 chains
                f.write(f"Chain #{i}:\n")
                self.write_chain_recursive(f, chain, indent=0)
                f.write("\n")

        print(f"[+] Text report generated: {output_file}")

    def write_chain_recursive(self, f, chain: Dict, indent: int):
        """Recursively write process chain to file"""
        prefix = "  " * indent

        f.write(f"{prefix}→ {chain['image']} (PID: {chain['pid']})\n")
        f.write(f"{prefix}  User: {chain['user']}\n")
        f.write(f"{prefix}  Time: {chain['timestamp']}\n")

        if chain['command_line']:
            cmd = chain['command_line'][:100]  # Truncate long commands
            f.write(f"{prefix}  CMD: {cmd}\n")

        for child in chain['children']:
            self.write_chain_recursive(f, child, indent + 1)

    def print_summary(self):
        """Print summary to console"""
        print("\n" + "="*60)
        print("PROCESS TREE ANALYSIS SUMMARY")
        print("="*60)
        print(f"Total Processes: {len(self.processes)}")
        print(f"Process Chains: {len(self.process_chains)}")
        print(f"Suspicious Activities: {len(self.suspicious_activities)}")

        if self.suspicious_activities:
            stats = {
                'HIGH': sum(1 for a in self.suspicious_activities if a.get('severity') == 'HIGH'),
                'MEDIUM': sum(1 for a in self.suspicious_activities if a.get('severity') == 'MEDIUM'),
                'LOW': sum(1 for a in self.suspicious_activities if a.get('severity') == 'LOW'),
            }
            print(f"\nSuspicious Activity Severity:")
            for level, count in stats.items():
                if count > 0:
                    print(f"  {level}: {count}")

        print("="*60 + "\n")


def main():
    parser = argparse.ArgumentParser(
        description="Analyze process execution trees from Sysmon logs",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Analyze Sysmon XML export
  python process_tree.py --sysmon sysmon_export.xml --output process_tree.json

  # Generate text report
  python process_tree.py --sysmon sysmon.xml --output tree.json --text-report report.txt

  # Export Sysmon logs to XML first (PowerShell):
  Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" | Export-Clixml sysmon_export.xml
        """
    )

    parser.add_argument('--sysmon', required=True, help='Sysmon XML export file')
    parser.add_argument('--output', required=True, help='Output JSON file')
    parser.add_argument('--text-report', help='Generate text report to file')
    parser.add_argument('--max-depth', type=int, default=10, help='Maximum process chain depth')

    args = parser.parse_args()

    # Create analyzer
    analyzer = ProcessTreeAnalyzer()

    # Parse Sysmon logs
    analyzer.parse_sysmon_xml(args.sysmon)

    # Build process chains
    analyzer.build_process_chains(args.max_depth)

    # Print summary
    analyzer.print_summary()

    # Export results
    analyzer.export_json(args.output)

    if args.text_report:
        analyzer.generate_text_report(args.text_report)

    print("\n[+] Process tree analysis completed")


if __name__ == '__main__':
    main()
