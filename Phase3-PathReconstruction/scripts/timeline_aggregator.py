#!/usr/bin/env python3
"""
Timeline Aggregator - Phase 3: Path Reconstruction
Combines multiple forensic data sources into unified timeline

Data Sources:
- MFT timeline (file system metadata)
- USN Journal (file operations)
- Browser history (Phase 2)
- Zone.Identifier (Phase 2)
- Sysmon logs (process execution)
- Windows Event Logs
- Prefetch files
- Registry modifications

Author: ZIWIZ Forensic Pipeline
License: MIT
"""

import argparse
import json
import csv
import sqlite3
from datetime import datetime
from pathlib import Path
from typing import List, Dict, Optional
import pandas as pd

class TimelineAggregator:
    """Aggregate multiple forensic timelines into unified view"""

    def __init__(self):
        """Initialize timeline aggregator"""
        self.events = []
        self.sources = {
            'mft': 0,
            'usn': 0,
            'browser': 0,
            'zone_identifier': 0,
            'sysmon': 0,
            'event_log': 0,
            'prefetch': 0,
            'registry': 0,
            'phase1_detection': 0,
            'phase2_metadata': 0,
        }

    def load_mft_timeline(self, mft_file: str):
        """
        Load MFT timeline from CSV or JSON

        Args:
            mft_file: Path to MFT timeline export
        """
        print(f"[*] Loading MFT timeline: {mft_file}")

        path = Path(mft_file)

        if path.suffix == '.json':
            with open(mft_file, 'r') as f:
                data = json.load(f)
                timeline = data.get('timeline', [])

                for entry in timeline:
                    timestamps = entry.get('timestamps', {})

                    # Get creation timestamp (prefer fn_created, fallback to si_created)
                    created = timestamps.get('fn_created') or timestamps.get('si_created') or timestamps.get('created')

                    # Add creation event
                    if created:
                        self.add_event(
                            timestamp=created,
                            source='mft',
                            event_type='FILE_CREATED',
                            description=f"File created: {entry.get('file_name', 'Unknown')}",
                            file_path=entry.get('file_path', entry.get('file_name', '')),
                            details={
                                'mft_entry': entry.get('entry_number'),
                                'file_size': entry.get('file_size'),
                                'is_deleted': entry.get('is_deleted', False),
                            }
                        )

                    # Get modification timestamp
                    modified = timestamps.get('fn_modified') or timestamps.get('si_modified') or timestamps.get('modified')

                    # Add modification event
                    if modified and modified != created:
                        self.add_event(
                            timestamp=modified,
                            source='mft',
                            event_type='FILE_MODIFIED',
                            description=f"File modified: {entry.get('file_name', 'Unknown')}",
                            file_path=entry.get('file_path', entry.get('file_name', '')),
                            details={'mft_entry': entry.get('entry_number')}
                        )

                    # Get access timestamp
                    accessed = timestamps.get('fn_accessed') or timestamps.get('si_accessed') or timestamps.get('accessed')

                    # Add access event
                    if accessed and accessed != created and accessed != modified:
                        self.add_event(
                            timestamp=accessed,
                            source='mft',
                            event_type='FILE_ACCESSED',
                            description=f"File accessed: {entry.get('file_name', 'Unknown')}",
                            file_path=entry.get('file_path', entry.get('file_name', '')),
                            details={'mft_entry': entry.get('entry_number')}
                        )

        elif path.suffix == '.csv':
            df = pd.read_csv(mft_file)
            for _, row in df.iterrows():
                if pd.notna(row.get('Created')):
                    self.add_event(
                        timestamp=row['Created'],
                        source='mft',
                        event_type='FILE_CREATED',
                        description=f"File created: {row.get('FileName', 'Unknown')}",
                        file_path=row.get('FilePath', ''),
                        details={'mft_entry': row.get('Entry')}
                    )

        print(f"[+] Loaded {self.sources['mft']} MFT events")

    def load_usn_journal(self, usn_file: str):
        """
        Load USN Journal timeline

        Args:
            usn_file: Path to USN journal export (JSON/CSV)
        """
        print(f"[*] Loading USN Journal: {usn_file}")

        path = Path(usn_file)

        if path.suffix == '.json':
            with open(usn_file, 'r') as f:
                data = json.load(f)
                records = data.get('records', [])

                for record in records:
                    if not record.get('timestamp'):
                        continue

                    reasons = record.get('reasons', [])
                    reason_str = ', '.join(reasons)

                    self.add_event(
                        timestamp=record['timestamp'],
                        source='usn',
                        event_type=reasons[0] if reasons else 'USN_CHANGE',
                        description=f"{reason_str}: {record.get('filename', 'Unknown')}",
                        file_path=record.get('filename', ''),
                        details={
                            'mft_entry': record.get('mft_entry'),
                            'usn': record.get('usn'),
                            'reasons': reasons,
                        }
                    )

        print(f"[+] Loaded {self.sources['usn']} USN Journal events")

    def load_browser_history(self, browser_file: str):
        """
        Load browser history from Phase 2 output

        Args:
            browser_file: Path to browser forensics JSON
        """
        print(f"[*] Loading browser history: {browser_file}")

        with open(browser_file, 'r') as f:
            data = json.load(f)

            # Load browsing history
            for url in data.get('browsing_history', []):
                if url.get('last_visit_time'):
                    self.add_event(
                        timestamp=url['last_visit_time'],
                        source='browser',
                        event_type='URL_VISITED',
                        description=f"Visited: {url.get('url', 'Unknown')}",
                        file_path=url.get('url', ''),
                        details={
                            'title': url.get('title'),
                            'visit_count': url.get('visit_count'),
                        }
                    )

            # Load download history
            for download in data.get('downloads', []):
                if download.get('start_time'):
                    self.add_event(
                        timestamp=download['start_time'],
                        source='browser',
                        event_type='FILE_DOWNLOADED',
                        description=f"Downloaded: {download.get('target_path', 'Unknown')}",
                        file_path=download.get('target_path', ''),
                        details={
                            'url': download.get('url'),
                            'referrer': download.get('referrer'),
                            'danger_type': download.get('danger_type'),
                        }
                    )

        print(f"[+] Loaded {self.sources['browser']} browser events")

    def load_zone_identifier(self, zone_file: str):
        """
        Load Zone.Identifier data from Phase 2

        Args:
            zone_file: Path to Zone.Identifier analysis JSON
        """
        print(f"[*] Loading Zone.Identifier data: {zone_file}")

        with open(zone_file, 'r') as f:
            data = json.load(f)

            for file_data in data.get('files', []):
                zone_info = file_data.get('zone_identifier', {})
                if zone_info:
                    # Use file modification time as proxy for download time
                    timestamp = file_data.get('file_modified', datetime.utcnow().isoformat() + 'Z')

                    self.add_event(
                        timestamp=timestamp,
                        source='zone_identifier',
                        event_type='FILE_DOWNLOADED',
                        description=f"Downloaded from Zone {zone_info.get('zone_id')}: {file_data.get('file_name')}",
                        file_path=file_data.get('file_path', ''),
                        details={
                            'zone_id': zone_info.get('zone_id'),
                            'host_url': zone_info.get('host_url'),
                            'referrer_url': zone_info.get('referrer_url'),
                        }
                    )

        print(f"[+] Loaded {self.sources['zone_identifier']} Zone.Identifier events")

    def load_phase1_detection(self, detection_file: str):
        """
        Load Phase 1 malware detection results

        Args:
            detection_file: Path to Phase 1 detection JSON
        """
        print(f"[*] Loading Phase 1 detection results: {detection_file}")

        with open(detection_file, 'r') as f:
            data = json.load(f)

            # Use current time as detection timestamp (or file modified time)
            timestamp = datetime.utcnow().isoformat() + 'Z'

            if data.get('malware_detected'):
                yara_matches = data.get('scanners', {}).get('yara_advanced', {}).get('matches', [])
                pe_score = data.get('scanners', {}).get('pe_advanced', {}).get('suspicious_score', 0)
                vt_detections = data.get('scanners', {}).get('virustotal', {})

                threats = []
                if yara_matches:
                    threats.append(f"YARA: {len(yara_matches)} rules")
                if pe_score >= 60:
                    threats.append(f"PE Score: {pe_score}")
                if vt_detections.get('malicious', 0) > 0:
                    threats.append(f"VT: {vt_detections['malicious']}/{vt_detections.get('total', 0)}")

                self.add_event(
                    timestamp=timestamp,
                    source='phase1_detection',
                    event_type='MALWARE_DETECTED',
                    description=f"Malware detected: {data.get('file_name', 'Unknown')} - {', '.join(threats)}",
                    file_path=data.get('file_path', ''),
                    details={
                        'risk_level': data.get('risk_level'),
                        'yara_matches': len(yara_matches),
                        'pe_score': pe_score,
                        'vt_detections': vt_detections,
                    }
                )

        print(f"[+] Loaded {self.sources['phase1_detection']} detection events")

    def load_phase2_metadata(self, metadata_file: str):
        """
        Load Phase 2 metadata extraction results

        Args:
            metadata_file: Path to Phase 2 metadata JSON
        """
        print(f"[*] Loading Phase 2 metadata: {metadata_file}")

        with open(metadata_file, 'r') as f:
            data = json.load(f)

            # File system timestamps
            if data.get('file_created'):
                self.add_event(
                    timestamp=data['file_created'],
                    source='phase2_metadata',
                    event_type='FILE_METADATA',
                    description=f"File created: {data.get('file_name', 'Unknown')}",
                    file_path=data.get('file_path', ''),
                    details={
                        'file_size': data.get('file_size'),
                        'md5': data.get('hashes', {}).get('md5'),
                        'sha256': data.get('hashes', {}).get('sha256'),
                    }
                )

            # Risk assessment
            if data.get('risk_assessment'):
                risk = data['risk_assessment']
                if risk.get('risk_level') in ['high', 'critical']:
                    timestamp = data.get('file_modified', datetime.utcnow().isoformat() + 'Z')
                    self.add_event(
                        timestamp=timestamp,
                        source='phase2_metadata',
                        event_type='HIGH_RISK_FILE',
                        description=f"High risk file detected: {data.get('file_name')} - Score: {risk.get('risk_score')}",
                        file_path=data.get('file_path', ''),
                        details=risk
                    )

        print(f"[+] Loaded {self.sources['phase2_metadata']} metadata events")

    def add_event(self, timestamp: str, source: str, event_type: str,
                  description: str, file_path: str = '', details: Dict = None):
        """
        Add event to timeline

        Args:
            timestamp: ISO format timestamp
            source: Data source name
            event_type: Event type category
            description: Human-readable description
            file_path: Related file path
            details: Additional details dictionary
        """
        event = {
            'timestamp': timestamp,
            'source': source,
            'event_type': event_type,
            'description': description,
            'file_path': file_path,
            'details': details or {}
        }

        self.events.append(event)
        self.sources[source] = self.sources.get(source, 0) + 1

    def sort_timeline(self):
        """Sort events chronologically"""
        self.events.sort(key=lambda x: x['timestamp'])

    def filter_by_file(self, filename: str) -> List[Dict]:
        """Filter timeline to events related to specific file"""
        filename_lower = filename.lower()
        return [e for e in self.events
                if filename_lower in e.get('file_path', '').lower() or
                   filename_lower in e.get('description', '').lower()]

    def filter_by_timerange(self, start_date: str, end_date: str) -> List[Dict]:
        """Filter events by time range"""
        filtered = []
        for event in self.events:
            ts = event['timestamp'].rstrip('Z')
            if start_date <= ts <= end_date:
                filtered.append(event)
        return filtered

    def filter_by_source(self, source: str) -> List[Dict]:
        """Filter events by data source"""
        return [e for e in self.events if e['source'] == source]

    def generate_summary(self) -> Dict:
        """Generate timeline summary statistics"""
        return {
            'total_events': len(self.events),
            'events_by_source': self.sources,
            'timerange': {
                'start': self.events[0]['timestamp'] if self.events else None,
                'end': self.events[-1]['timestamp'] if self.events else None,
            },
            'event_types': self._count_event_types(),
        }

    def _count_event_types(self) -> Dict[str, int]:
        """Count events by type"""
        counts = {}
        for event in self.events:
            event_type = event['event_type']
            counts[event_type] = counts.get(event_type, 0) + 1
        return counts

    def export_csv(self, output_file: str, events: Optional[List[Dict]] = None):
        """Export timeline to CSV"""
        if events is None:
            events = self.events

        if not events:
            print("[!] No events to export")
            return

        print(f"[*] Exporting {len(events):,} events to CSV: {output_file}")

        with open(output_file, 'w', newline='', encoding='utf-8') as f:
            fieldnames = ['timestamp', 'source', 'event_type', 'description', 'file_path']
            writer = csv.DictWriter(f, fieldnames=fieldnames, extrasaction='ignore')
            writer.writeheader()

            for event in events:
                writer.writerow(event)

        print(f"[+] CSV export completed: {output_file}")

    def export_json(self, output_file: str, events: Optional[List[Dict]] = None):
        """Export timeline to JSON"""
        if events is None:
            events = self.events

        if not events:
            print("[!] No events to export")
            return

        print(f"[*] Exporting {len(events):,} events to JSON: {output_file}")

        output = {
            'timeline': events,
            'summary': self.generate_summary(),
            'analysis_timestamp': datetime.utcnow().isoformat() + 'Z',
        }

        with open(output_file, 'w', encoding='utf-8') as f:
            json.dump(output, f, indent=2)

        print(f"[+] JSON export completed: {output_file}")

    def export_html(self, output_file: str):
        """Export interactive HTML timeline"""
        print(f"[*] Generating HTML timeline: {output_file}")

        html_content = """
<!DOCTYPE html>
<html>
<head>
    <title>Forensic Timeline</title>
    <style>
        body { font-family: Arial, sans-serif; margin: 20px; background: #f5f5f5; }
        h1 { color: #333; }
        .summary { background: white; padding: 15px; margin-bottom: 20px; border-radius: 5px; }
        .event { background: white; padding: 10px; margin-bottom: 10px; border-left: 4px solid #007bff; border-radius: 3px; }
        .event.mft { border-color: #28a745; }
        .event.usn { border-color: #17a2b8; }
        .event.browser { border-color: #ffc107; }
        .event.phase1_detection { border-color: #dc3545; }
        .event.phase2_metadata { border-color: #6f42c1; }
        .timestamp { font-weight: bold; color: #555; }
        .source { display: inline-block; background: #007bff; color: white; padding: 2px 8px; border-radius: 3px; font-size: 12px; }
        .event_type { display: inline-block; background: #6c757d; color: white; padding: 2px 8px; border-radius: 3px; font-size: 12px; margin-left: 5px; }
        .description { margin-top: 5px; }
        .file_path { color: #666; font-size: 12px; font-family: monospace; }
        .filter { margin-bottom: 20px; }
        .filter input { padding: 8px; width: 300px; border: 1px solid #ddd; border-radius: 3px; }
    </style>
    <script>
        function filterTimeline() {
            var input = document.getElementById('searchInput');
            var filter = input.value.toLowerCase();
            var events = document.getElementsByClassName('event');

            for (var i = 0; i < events.length; i++) {
                var text = events[i].textContent || events[i].innerText;
                if (text.toLowerCase().indexOf(filter) > -1) {
                    events[i].style.display = "";
                } else {
                    events[i].style.display = "none";
                }
            }
        }
    </script>
</head>
<body>
    <h1>Forensic Timeline Analysis</h1>

    <div class="summary">
        <h2>Summary</h2>
        <p><strong>Total Events:</strong> """ + str(len(self.events)) + """</p>
        <p><strong>Sources:</strong> """ + ', '.join([f"{k}: {v}" for k, v in self.sources.items() if v > 0]) + """</p>
    </div>

    <div class="filter">
        <input type="text" id="searchInput" onkeyup="filterTimeline()" placeholder="Filter timeline...">
    </div>

    <div class="timeline">
"""

        for event in self.events:
            source_class = event['source'].replace('_', '')
            html_content += f"""
        <div class="event {source_class}">
            <div class="timestamp">{event['timestamp']}</div>
            <span class="source">{event['source']}</span>
            <span class="event_type">{event['event_type']}</span>
            <div class="description">{event['description']}</div>
            <div class="file_path">{event.get('file_path', '')}</div>
        </div>
"""

        html_content += """
    </div>
</body>
</html>
"""

        with open(output_file, 'w', encoding='utf-8') as f:
            f.write(html_content)

        print(f"[+] HTML timeline generated: {output_file}")

    def print_summary(self):
        """Print timeline summary to console"""
        summary = self.generate_summary()

        print("\n" + "="*60)
        print("TIMELINE SUMMARY")
        print("="*60)
        print(f"Total Events: {summary['total_events']:,}")
        print(f"\nTime Range:")
        print(f"  Start: {summary['timerange']['start']}")
        print(f"  End:   {summary['timerange']['end']}")
        print(f"\nEvents by Source:")
        for source, count in sorted(summary['events_by_source'].items(), key=lambda x: x[1], reverse=True):
            if count > 0:
                print(f"  {source:20s}: {count:,}")
        print(f"\nEvents by Type:")
        for event_type, count in sorted(summary['event_types'].items(), key=lambda x: x[1], reverse=True)[:10]:
            print(f"  {event_type:25s}: {count:,}")
        print("="*60 + "\n")


def main():
    parser = argparse.ArgumentParser(
        description="Aggregate multiple forensic timelines into unified view",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Combine MFT and USN Journal
  python timeline_aggregator.py --mft timeline.json --usn journal.json --output unified.json

  # Add Phase 1 and Phase 2 data
  python timeline_aggregator.py --mft mft.json --phase1 detection.json --phase2 metadata.json --output full_timeline.html

  # Focus on specific file
  python timeline_aggregator.py --mft mft.json --usn usn.json --filter-file malware.exe --output malware_timeline.csv
        """
    )

    parser.add_argument('--mft', help='MFT timeline JSON/CSV file')
    parser.add_argument('--usn', help='USN Journal JSON file')
    parser.add_argument('--browser', help='Browser forensics JSON file (Phase 2)')
    parser.add_argument('--zone', help='Zone.Identifier JSON file (Phase 2)')
    parser.add_argument('--phase1', help='Phase 1 detection JSON file')
    parser.add_argument('--phase2', help='Phase 2 metadata JSON file')
    parser.add_argument('--output', required=True, help='Output file path')
    parser.add_argument('--format', choices=['csv', 'json', 'html'], default='json', help='Output format')
    parser.add_argument('--filter-file', help='Filter timeline to specific file')
    parser.add_argument('--start-date', help='Filter start date (ISO format)')
    parser.add_argument('--end-date', help='Filter end date (ISO format)')

    args = parser.parse_args()

    # Create aggregator
    aggregator = TimelineAggregator()

    # Load data sources
    if args.mft:
        aggregator.load_mft_timeline(args.mft)

    if args.usn:
        aggregator.load_usn_journal(args.usn)

    if args.browser:
        aggregator.load_browser_history(args.browser)

    if args.zone:
        aggregator.load_zone_identifier(args.zone)

    if args.phase1:
        aggregator.load_phase1_detection(args.phase1)

    if args.phase2:
        aggregator.load_phase2_metadata(args.phase2)

    # Sort timeline
    aggregator.sort_timeline()

    # Apply filters
    events = aggregator.events

    if args.filter_file:
        print(f"[*] Filtering by file: {args.filter_file}")
        events = aggregator.filter_by_file(args.filter_file)
        print(f"[+] {len(events)} events matched")

    if args.start_date and args.end_date:
        print(f"[*] Filtering by time range: {args.start_date} to {args.end_date}")
        events = aggregator.filter_by_timerange(args.start_date, args.end_date)
        print(f"[+] {len(events)} events matched")

    # Print summary
    aggregator.print_summary()

    # Export results
    if args.format == 'csv':
        aggregator.export_csv(args.output, events)
    elif args.format == 'html':
        aggregator.export_html(args.output)
    else:
        aggregator.export_json(args.output, events)

    print("\n[+] Timeline aggregation completed")


if __name__ == '__main__':
    main()
