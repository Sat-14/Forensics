#!/usr/bin/env python3
"""
Path Reconstructor - Phase 3: Path Reconstruction
Reconstructs malware attack path from download to execution

Attack Path Phases:
1. Initial Access (download, email attachment, USB)
2. File Creation (dropped to disk)
3. Execution (first run)
4. Persistence (registry, scheduled tasks)
5. Lateral Movement (network propagation)
6. Data Exfiltration (network connections)

Author: ZIWIZ Forensic Pipeline
License: MIT
"""

import argparse
import json
from datetime import datetime, timedelta
from pathlib import Path
from typing import List, Dict, Optional, Tuple
from collections import defaultdict

class PathReconstructor:
    """Reconstruct malware attack path from timeline events"""

    def __init__(self):
        """Initialize path reconstructor"""
        self.timeline = []
        self.attack_chains = []
        self.focus_files = set()

    def load_timeline(self, timeline_file: str):
        """
        Load aggregated timeline from JSON

        Args:
            timeline_file: Path to timeline JSON from timeline_aggregator.py
        """
        print(f"[*] Loading timeline: {timeline_file}")

        with open(timeline_file, 'r') as f:
            data = json.load(f)
            self.timeline = data.get('timeline', [])

        print(f"[+] Loaded {len(self.timeline):,} timeline events")

    def identify_suspicious_files(self) -> List[str]:
        """
        Identify potentially malicious files from timeline events

        Returns:
            List of suspicious file paths
        """
        print("[*] Identifying suspicious files...")

        suspicious = set()

        for event in self.timeline:
            event_type = event.get('event_type', '')
            source = event.get('source', '')
            file_path = event.get('file_path', '')

            # Malware detected by Phase 1
            if event_type == 'MALWARE_DETECTED':
                suspicious.add(file_path)

            # High risk files from Phase 2
            elif event_type == 'HIGH_RISK_FILE':
                suspicious.add(file_path)

            # Downloaded from Internet (Zone 3 or 4)
            elif source == 'zone_identifier':
                zone_id = event.get('details', {}).get('zone_id')
                if zone_id in [3, 4]:
                    suspicious.add(file_path)

            # Downloaded from browser
            elif event_type == 'FILE_DOWNLOADED':
                suspicious.add(file_path)

            # Suspicious file extensions in temp/public folders
            elif event_type == 'FILE_CREATED':
                lower_path = file_path.lower()
                if any(ext in lower_path for ext in ['.exe', '.dll', '.bat', '.ps1', '.vbs', '.js']):
                    if any(folder in lower_path for folder in ['temp', 'public', 'appdata\\local\\temp', 'downloads']):
                        suspicious.add(file_path)

        self.focus_files = suspicious
        print(f"[+] Identified {len(suspicious)} suspicious files")

        return list(suspicious)

    def reconstruct_attack_chain(self, focus_file: str, context_minutes: int = 30) -> Dict:
        """
        Reconstruct complete attack chain for a specific file

        Args:
            focus_file: File to trace
            context_minutes: Time window before/after events (minutes)

        Returns:
            Attack chain dictionary
        """
        print(f"\n[*] Reconstructing attack chain: {focus_file}")

        # Find all events related to this file
        file_events = []
        for event in self.timeline:
            if focus_file.lower() in event.get('file_path', '').lower() or \
               focus_file.lower() in event.get('description', '').lower():
                file_events.append(event)

        if not file_events:
            print(f"[!] No events found for: {focus_file}")
            return {}

        # Sort by timestamp
        file_events.sort(key=lambda x: x['timestamp'])

        # Identify attack phases
        phases = self.identify_attack_phases(file_events)

        # Get contextual events (activity around same timeframe)
        first_event_time = datetime.fromisoformat(file_events[0]['timestamp'].rstrip('Z'))
        last_event_time = datetime.fromisoformat(file_events[-1]['timestamp'].rstrip('Z'))

        context_start = (first_event_time - timedelta(minutes=context_minutes)).isoformat() + 'Z'
        context_end = (last_event_time + timedelta(minutes=context_minutes)).isoformat() + 'Z'

        contextual_events = [
            e for e in self.timeline
            if context_start <= e['timestamp'] <= context_end
            and e not in file_events
        ]

        attack_chain = {
            'focus_file': focus_file,
            'first_seen': file_events[0]['timestamp'],
            'last_seen': file_events[-1]['timestamp'],
            'total_events': len(file_events),
            'phases': phases,
            'timeline': file_events,
            'contextual_events': contextual_events[:20],  # Limit context
            'indicators': self.extract_indicators(file_events),
        }

        return attack_chain

    def identify_attack_phases(self, events: List[Dict]) -> Dict[str, List[Dict]]:
        """
        Categorize events into attack phases (MITRE ATT&CK-like)

        Args:
            events: List of events for a file

        Returns:
            Dictionary of phases with events
        """
        phases = {
            'initial_access': [],
            'execution': [],
            'persistence': [],
            'lateral_movement': [],
            'collection': [],
            'exfiltration': [],
        }

        for event in events:
            event_type = event.get('event_type', '')
            source = event.get('source', '')
            description = event.get('description', '').lower()

            # Initial Access
            if event_type in ['FILE_DOWNLOADED', 'FILE_CREATED']:
                phases['initial_access'].append(event)

            # Execution
            elif event_type in ['FILE_ACCESSED', 'PROCESS_CREATED', 'FILE_EXECUTED']:
                phases['execution'].append(event)

            # Persistence
            elif 'registry' in description or 'startup' in description or 'scheduled' in description:
                phases['persistence'].append(event)

            # Lateral Movement
            elif 'network' in description or 'share' in description or 'remote' in description:
                phases['lateral_movement'].append(event)

            # Collection (data staging)
            elif 'data' in description or 'collect' in description:
                phases['collection'].append(event)

            # Exfiltration
            elif 'upload' in description or 'exfil' in description or 'transfer' in description:
                phases['exfiltration'].append(event)

        # Remove empty phases
        return {k: v for k, v in phases.items() if v}

    def extract_indicators(self, events: List[Dict]) -> Dict:
        """
        Extract IOCs (Indicators of Compromise) from events

        Args:
            events: List of events

        Returns:
            Dictionary of indicators
        """
        indicators = {
            'file_hashes': set(),
            'urls': set(),
            'ip_addresses': set(),
            'domains': set(),
            'registry_keys': set(),
            'file_paths': set(),
        }

        for event in events:
            details = event.get('details', {})

            # File hashes
            if 'md5' in details:
                indicators['file_hashes'].add(f"MD5: {details['md5']}")
            if 'sha256' in details:
                indicators['file_hashes'].add(f"SHA256: {details['sha256']}")

            # URLs
            if 'url' in details:
                indicators['urls'].add(details['url'])
            if 'host_url' in details:
                indicators['urls'].add(details['host_url'])
            if 'referrer_url' in details:
                indicators['urls'].add(details['referrer_url'])

            # File paths
            file_path = event.get('file_path', '')
            if file_path:
                indicators['file_paths'].add(file_path)

        # Convert sets to lists for JSON serialization
        return {k: list(v) for k, v in indicators.items()}

    def calculate_risk_score(self, attack_chain: Dict) -> Tuple[int, str]:
        """
        Calculate risk score for attack chain (0-100)

        Args:
            attack_chain: Attack chain dictionary

        Returns:
            Tuple of (score, risk_level)
        """
        score = 0

        # Multiple attack phases = higher risk
        num_phases = len(attack_chain.get('phases', {}))
        score += min(num_phases * 15, 45)

        # Persistence phase = very high risk
        if 'persistence' in attack_chain.get('phases', {}):
            score += 30

        # Lateral movement = critical
        if 'lateral_movement' in attack_chain.get('phases', {}):
            score += 25

        # Number of IOCs
        indicators = attack_chain.get('indicators', {})
        total_iocs = sum(len(v) for v in indicators.values())
        score += min(total_iocs * 2, 20)

        # Time span (longer = more concerning)
        try:
            first_seen = datetime.fromisoformat(attack_chain['first_seen'].rstrip('Z'))
            last_seen = datetime.fromisoformat(attack_chain['last_seen'].rstrip('Z'))
            duration_hours = (last_seen - first_seen).total_seconds() / 3600

            if duration_hours > 24:
                score += 15
            elif duration_hours > 1:
                score += 10
        except:
            pass

        # Determine risk level
        score = min(score, 100)

        if score >= 80:
            risk_level = "CRITICAL"
        elif score >= 60:
            risk_level = "HIGH"
        elif score >= 40:
            risk_level = "MEDIUM"
        elif score >= 20:
            risk_level = "LOW"
        else:
            risk_level = "MINIMAL"

        return score, risk_level

    def reconstruct_all_chains(self, context_minutes: int = 30):
        """
        Reconstruct attack chains for all suspicious files

        Args:
            context_minutes: Context window in minutes
        """
        suspicious_files = self.identify_suspicious_files()

        if not suspicious_files:
            print("[!] No suspicious files identified")
            return

        print(f"\n[*] Reconstructing attack chains for {len(suspicious_files)} files...\n")

        for file_path in suspicious_files:
            chain = self.reconstruct_attack_chain(file_path, context_minutes)

            if chain:
                score, risk_level = self.calculate_risk_score(chain)
                chain['risk_score'] = score
                chain['risk_level'] = risk_level

                self.attack_chains.append(chain)

                print(f"[+] {file_path}")
                print(f"    Risk: {risk_level} ({score}/100)")
                print(f"    Phases: {', '.join(chain['phases'].keys())}")
                print(f"    Events: {chain['total_events']}")
                print()

    def generate_report(self, output_file: str):
        """
        Generate comprehensive attack path reconstruction report

        Args:
            output_file: Output file path (JSON)
        """
        print(f"[*] Generating attack path report: {output_file}")

        report = {
            'analysis_timestamp': datetime.utcnow().isoformat() + 'Z',
            'total_suspicious_files': len(self.focus_files),
            'attack_chains': self.attack_chains,
            'summary': {
                'critical_threats': sum(1 for c in self.attack_chains if c.get('risk_level') == 'CRITICAL'),
                'high_threats': sum(1 for c in self.attack_chains if c.get('risk_level') == 'HIGH'),
                'medium_threats': sum(1 for c in self.attack_chains if c.get('risk_level') == 'MEDIUM'),
                'low_threats': sum(1 for c in self.attack_chains if c.get('risk_level') == 'LOW'),
            }
        }

        with open(output_file, 'w', encoding='utf-8') as f:
            json.dump(report, f, indent=2)

        print(f"[+] Report generated: {output_file}")
        self.print_summary(report)

    def generate_text_report(self, output_file: str):
        """
        Generate human-readable text report

        Args:
            output_file: Output file path (TXT)
        """
        print(f"[*] Generating text report: {output_file}")

        with open(output_file, 'w', encoding='utf-8') as f:
            f.write("="*80 + "\n")
            f.write("ATTACK PATH RECONSTRUCTION REPORT\n")
            f.write("="*80 + "\n\n")

            f.write(f"Analysis Time: {datetime.utcnow().isoformat()}Z\n")
            f.write(f"Total Suspicious Files: {len(self.focus_files)}\n")
            f.write(f"Attack Chains Identified: {len(self.attack_chains)}\n\n")

            # Summary
            f.write("THREAT SUMMARY\n")
            f.write("-"*80 + "\n")
            summary = {
                'CRITICAL': sum(1 for c in self.attack_chains if c.get('risk_level') == 'CRITICAL'),
                'HIGH': sum(1 for c in self.attack_chains if c.get('risk_level') == 'HIGH'),
                'MEDIUM': sum(1 for c in self.attack_chains if c.get('risk_level') == 'MEDIUM'),
                'LOW': sum(1 for c in self.attack_chains if c.get('risk_level') == 'LOW'),
            }
            for level, count in summary.items():
                f.write(f"{level:10s}: {count}\n")
            f.write("\n")

            # Individual attack chains
            for i, chain in enumerate(self.attack_chains, 1):
                f.write("="*80 + "\n")
                f.write(f"ATTACK CHAIN #{i}\n")
                f.write("="*80 + "\n\n")

                f.write(f"File: {chain['focus_file']}\n")
                f.write(f"Risk Level: {chain['risk_level']} ({chain['risk_score']}/100)\n")
                f.write(f"First Seen: {chain['first_seen']}\n")
                f.write(f"Last Seen: {chain['last_seen']}\n")
                f.write(f"Total Events: {chain['total_events']}\n\n")

                # Attack phases
                f.write("ATTACK PHASES:\n")
                f.write("-"*80 + "\n")
                for phase, events in chain['phases'].items():
                    f.write(f"\n{phase.upper().replace('_', ' ')} ({len(events)} events):\n")
                    for event in events[:5]:  # Limit to 5 events per phase
                        f.write(f"  {event['timestamp']} - {event['description']}\n")
                    if len(events) > 5:
                        f.write(f"  ... and {len(events) - 5} more events\n")
                f.write("\n")

                # Indicators
                f.write("INDICATORS OF COMPROMISE:\n")
                f.write("-"*80 + "\n")
                indicators = chain['indicators']

                if indicators.get('file_hashes'):
                    f.write("File Hashes:\n")
                    for hash_val in indicators['file_hashes']:
                        f.write(f"  - {hash_val}\n")
                    f.write("\n")

                if indicators.get('urls'):
                    f.write("URLs:\n")
                    for url in indicators['urls']:
                        f.write(f"  - {url}\n")
                    f.write("\n")

                if indicators.get('file_paths'):
                    f.write("File Paths:\n")
                    for path in indicators['file_paths'][:10]:  # Limit to 10
                        f.write(f"  - {path}\n")
                    f.write("\n")

                f.write("\n")

        print(f"[+] Text report generated: {output_file}")

    def print_summary(self, report: Dict):
        """Print summary to console"""
        print("\n" + "="*60)
        print("ATTACK PATH RECONSTRUCTION SUMMARY")
        print("="*60)
        print(f"Total Attack Chains: {len(self.attack_chains)}")
        print(f"\nThreat Breakdown:")
        summary = report['summary']
        print(f"  CRITICAL: {summary['critical_threats']}")
        print(f"  HIGH:     {summary['high_threats']}")
        print(f"  MEDIUM:   {summary['medium_threats']}")
        print(f"  LOW:      {summary['low_threats']}")
        print("="*60 + "\n")


def main():
    parser = argparse.ArgumentParser(
        description="Reconstruct malware attack paths from timeline data",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Reconstruct all attack chains from timeline
  python path_reconstructor.py --timeline unified_timeline.json --output attack_chains.json

  # Generate text report
  python path_reconstructor.py --timeline timeline.json --output report.json --text-report report.txt

  # Focus on specific file
  python path_reconstructor.py --timeline timeline.json --focus-file malware.exe --output malware_chain.json

  # Adjust context window
  python path_reconstructor.py --timeline timeline.json --output chains.json --context 60
        """
    )

    parser.add_argument('--timeline', required=True, help='Aggregated timeline JSON file')
    parser.add_argument('--output', required=True, help='Output JSON file path')
    parser.add_argument('--text-report', help='Generate text report to file')
    parser.add_argument('--focus-file', help='Focus on specific file (optional)')
    parser.add_argument('--context', type=int, default=30, help='Context window in minutes (default: 30)')

    args = parser.parse_args()

    # Create reconstructor
    reconstructor = PathReconstructor()

    # Load timeline
    reconstructor.load_timeline(args.timeline)

    # Reconstruct attack chains
    if args.focus_file:
        print(f"[*] Focusing on file: {args.focus_file}")
        chain = reconstructor.reconstruct_attack_chain(args.focus_file, args.context)

        if chain:
            score, risk_level = reconstructor.calculate_risk_score(chain)
            chain['risk_score'] = score
            chain['risk_level'] = risk_level
            reconstructor.attack_chains = [chain]
    else:
        reconstructor.reconstruct_all_chains(args.context)

    # Generate reports
    if reconstructor.attack_chains:
        reconstructor.generate_report(args.output)

        if args.text_report:
            reconstructor.generate_text_report(args.text_report)
    else:
        print("[!] No attack chains reconstructed")

    print("\n[+] Attack path reconstruction completed")


if __name__ == '__main__':
    main()
