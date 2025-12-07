#!/usr/bin/env python3
"""
USN Journal Parser - Phase 3: Path Reconstruction
Parses NTFS USN (Update Sequence Number) Journal to track file operations

The USN Journal records all file system changes:
- File creation, deletion, rename
- Content modification
- Security/attribute changes
- Hard link operations

Author: ZIWIZ Forensic Pipeline
License: MIT
"""

import struct
import argparse
import json
import csv
from datetime import datetime, timedelta
from pathlib import Path
from typing import List, Dict, Optional, BinaryIO
from collections import defaultdict

class USNJournalParser:
    """Parse NTFS USN Journal ($UsnJrnl:$J stream)"""

    # USN Journal record version
    USN_VERSION_2 = 2
    USN_VERSION_3 = 3
    USN_VERSION_4 = 4

    # NTFS timestamp epoch (January 1, 1601)
    NTFS_EPOCH = datetime(1601, 1, 1)

    # USN Reason flags (why record was created)
    USN_REASONS = {
        0x00000001: "DATA_OVERWRITE",
        0x00000002: "DATA_EXTEND",
        0x00000004: "DATA_TRUNCATION",
        0x00000010: "NAMED_DATA_OVERWRITE",
        0x00000020: "NAMED_DATA_EXTEND",
        0x00000040: "NAMED_DATA_TRUNCATION",
        0x00000100: "FILE_CREATE",
        0x00000200: "FILE_DELETE",
        0x00000400: "EA_CHANGE",
        0x00000800: "SECURITY_CHANGE",
        0x00001000: "RENAME_OLD_NAME",
        0x00002000: "RENAME_NEW_NAME",
        0x00004000: "INDEXABLE_CHANGE",
        0x00008000: "BASIC_INFO_CHANGE",
        0x00010000: "HARD_LINK_CHANGE",
        0x00020000: "COMPRESSION_CHANGE",
        0x00040000: "ENCRYPTION_CHANGE",
        0x00080000: "OBJECT_ID_CHANGE",
        0x00100000: "REPARSE_POINT_CHANGE",
        0x00200000: "STREAM_CHANGE",
        0x80000000: "CLOSE",
    }

    # File attribute flags
    FILE_ATTRIBUTES = {
        0x00000001: "READONLY",
        0x00000002: "HIDDEN",
        0x00000004: "SYSTEM",
        0x00000010: "DIRECTORY",
        0x00000020: "ARCHIVE",
        0x00000040: "DEVICE",
        0x00000080: "NORMAL",
        0x00000100: "TEMPORARY",
        0x00000200: "SPARSE_FILE",
        0x00000400: "REPARSE_POINT",
        0x00000800: "COMPRESSED",
        0x00001000: "OFFLINE",
        0x00002000: "NOT_CONTENT_INDEXED",
        0x00004000: "ENCRYPTED",
    }

    def __init__(self, journal_file: str):
        """
        Initialize USN Journal parser

        Args:
            journal_file: Path to $UsnJrnl:$J file
        """
        self.journal_file = Path(journal_file)
        self.records = []
        self.file_references = {}  # Map file_ref to file name
        self.statistics = {
            'total_records': 0,
            'file_creates': 0,
            'file_deletes': 0,
            'file_renames': 0,
            'data_modifications': 0,
            'security_changes': 0,
        }

    def ntfs_timestamp_to_datetime(self, ntfs_time: int) -> Optional[datetime]:
        """
        Convert NTFS timestamp to Python datetime

        Args:
            ntfs_time: 64-bit FILETIME value

        Returns:
            datetime object or None if invalid
        """
        try:
            if ntfs_time == 0:
                return None

            # Convert 100-nanosecond intervals to seconds
            timestamp_seconds = ntfs_time / 10_000_000

            dt = self.NTFS_EPOCH + timedelta(seconds=timestamp_seconds)

            # Sanity check
            if dt.year < 1980 or dt.year > 2100:
                return None

            return dt
        except (ValueError, OverflowError):
            return None

    def decode_reasons(self, reason_flags: int) -> List[str]:
        """
        Decode USN reason flags into human-readable list

        Args:
            reason_flags: Bitmask of reasons

        Returns:
            List of reason strings
        """
        reasons = []
        for flag, name in self.USN_REASONS.items():
            if reason_flags & flag:
                reasons.append(name)
        return reasons

    def decode_attributes(self, attr_flags: int) -> List[str]:
        """
        Decode file attribute flags

        Args:
            attr_flags: Bitmask of attributes

        Returns:
            List of attribute strings
        """
        attributes = []
        for flag, name in self.FILE_ATTRIBUTES.items():
            if attr_flags & flag:
                attributes.append(name)
        return attributes if attributes else ["NORMAL"]

    def parse_usn_record_v2(self, data: bytes) -> Optional[Dict]:
        """
        Parse USN_RECORD_V2 structure (most common)

        Structure:
        - DWORD RecordLength
        - WORD MajorVersion
        - WORD MinorVersion
        - DWORDLONG FileReferenceNumber
        - DWORDLONG ParentFileReferenceNumber
        - USN Usn
        - LARGE_INTEGER TimeStamp
        - DWORD Reason
        - DWORD SourceInfo
        - DWORD SecurityId
        - DWORD FileAttributes
        - WORD FileNameLength
        - WORD FileNameOffset
        - WCHAR FileName[1]

        Args:
            data: Raw record bytes

        Returns:
            Parsed record dictionary or None
        """
        try:
            if len(data) < 60:  # Minimum record size
                return None

            # Parse fixed-size header
            record_length = struct.unpack('<I', data[0:4])[0]
            major_version = struct.unpack('<H', data[4:6])[0]
            minor_version = struct.unpack('<H', data[6:8])[0]

            if major_version != 2:
                return None  # Not V2 record

            file_ref = struct.unpack('<Q', data[8:16])[0]
            parent_ref = struct.unpack('<Q', data[16:24])[0]
            usn = struct.unpack('<Q', data[24:32])[0]
            timestamp = struct.unpack('<Q', data[32:40])[0]
            reason = struct.unpack('<I', data[40:44])[0]
            source_info = struct.unpack('<I', data[44:48])[0]
            security_id = struct.unpack('<I', data[48:52])[0]
            file_attributes = struct.unpack('<I', data[52:56])[0]
            filename_length = struct.unpack('<H', data[56:58])[0]
            filename_offset = struct.unpack('<H', data[58:60])[0]

            # Extract filename (UTF-16LE)
            filename_start = filename_offset
            filename_end = filename_start + filename_length

            if filename_end > len(data):
                return None

            filename_bytes = data[filename_start:filename_end]
            filename = filename_bytes.decode('utf-16-le', errors='ignore')

            # Convert timestamp
            dt = self.ntfs_timestamp_to_datetime(timestamp)

            # Decode flags
            reasons = self.decode_reasons(reason)
            attributes = self.decode_attributes(file_attributes)

            # Extract MFT entry number from file reference
            mft_entry = file_ref & 0xFFFFFFFFFFFF  # Lower 48 bits
            mft_sequence = (file_ref >> 48) & 0xFFFF  # Upper 16 bits

            parent_entry = parent_ref & 0xFFFFFFFFFFFF
            parent_sequence = (parent_ref >> 48) & 0xFFFF

            record = {
                'record_length': record_length,
                'version': f"{major_version}.{minor_version}",
                'file_reference': file_ref,
                'mft_entry': mft_entry,
                'mft_sequence': mft_sequence,
                'parent_reference': parent_ref,
                'parent_entry': parent_entry,
                'parent_sequence': parent_sequence,
                'usn': usn,
                'timestamp': dt.isoformat() + 'Z' if dt else None,
                'timestamp_raw': timestamp,
                'reason_flags': reason,
                'reasons': reasons,
                'source_info': source_info,
                'security_id': security_id,
                'file_attributes': file_attributes,
                'attributes': attributes,
                'filename': filename,
            }

            # Store filename mapping
            self.file_references[file_ref] = filename

            return record

        except (struct.error, UnicodeDecodeError) as e:
            return None

    def parse_journal(self) -> List[Dict]:
        """
        Parse entire USN Journal file

        Returns:
            List of parsed USN records
        """
        print(f"[*] Parsing USN Journal: {self.journal_file}")

        if not self.journal_file.exists():
            print(f"[!] Journal file not found: {self.journal_file}")
            return []

        self.records = []
        processed = 0

        with open(self.journal_file, 'rb') as f:
            file_size = self.journal_file.stat().st_size
            print(f"[*] Journal file size: {file_size:,} bytes")

            while True:
                # Read record length
                length_bytes = f.read(4)
                if len(length_bytes) < 4:
                    break  # End of file

                record_length = struct.unpack('<I', length_bytes)[0]

                # Sanity check
                if record_length == 0 or record_length > 65536:
                    # Skip to next potential record (align to 8 bytes)
                    f.seek(-3, 1)
                    continue

                # Read rest of record
                f.seek(-4, 1)  # Rewind to start
                record_data = f.read(record_length)

                if len(record_data) < record_length:
                    break  # Incomplete record at end

                # Parse record
                record = self.parse_usn_record_v2(record_data)

                if record:
                    self.records.append(record)
                    self.update_statistics(record)
                    processed += 1

                    if processed % 10000 == 0:
                        print(f"[*] Processed {processed:,} records...")

                # Records are aligned to 8-byte boundaries
                current_pos = f.tell()
                aligned_pos = (current_pos + 7) & ~7
                f.seek(aligned_pos)

        self.statistics['total_records'] = len(self.records)

        print(f"[+] Parsed {len(self.records):,} USN journal records")
        self.print_statistics()

        return self.records

    def update_statistics(self, record: Dict):
        """Update statistics counters"""
        reasons = record.get('reasons', [])

        if 'FILE_CREATE' in reasons:
            self.statistics['file_creates'] += 1
        if 'FILE_DELETE' in reasons:
            self.statistics['file_deletes'] += 1
        if 'RENAME_NEW_NAME' in reasons or 'RENAME_OLD_NAME' in reasons:
            self.statistics['file_renames'] += 1
        if any(r.startswith('DATA_') for r in reasons):
            self.statistics['data_modifications'] += 1
        if 'SECURITY_CHANGE' in reasons:
            self.statistics['security_changes'] += 1

    def print_statistics(self):
        """Print parsing statistics"""
        print("\n" + "="*60)
        print("USN JOURNAL STATISTICS")
        print("="*60)
        for key, value in self.statistics.items():
            print(f"{key.replace('_', ' ').title()}: {value:,}")
        print("="*60 + "\n")

    def filter_by_filename(self, pattern: str) -> List[Dict]:
        """Filter records by filename pattern (case-insensitive)"""
        pattern_lower = pattern.lower()
        return [r for r in self.records if pattern_lower in r['filename'].lower()]

    def filter_by_reason(self, reason: str) -> List[Dict]:
        """Filter records by specific reason"""
        reason_upper = reason.upper()
        return [r for r in self.records if reason_upper in r['reasons']]

    def filter_by_timerange(self, start_date: str, end_date: str) -> List[Dict]:
        """Filter records by time range"""
        start_dt = datetime.fromisoformat(start_date)
        end_dt = datetime.fromisoformat(end_date)

        filtered = []
        for record in self.records:
            if record['timestamp']:
                ts = datetime.fromisoformat(record['timestamp'].rstrip('Z'))
                if start_dt <= ts <= end_dt:
                    filtered.append(record)
        return filtered

    def export_csv(self, output_file: str, records: Optional[List[Dict]] = None):
        """Export records to CSV"""
        if records is None:
            records = self.records

        if not records:
            print("[!] No records to export")
            return

        print(f"[*] Exporting {len(records):,} records to CSV: {output_file}")

        with open(output_file, 'w', newline='', encoding='utf-8') as f:
            fieldnames = [
                'timestamp', 'filename', 'mft_entry', 'parent_entry',
                'reasons', 'attributes', 'usn', 'record_length'
            ]

            writer = csv.DictWriter(f, fieldnames=fieldnames, extrasaction='ignore')
            writer.writeheader()

            for record in records:
                # Join list fields
                record['reasons'] = ', '.join(record['reasons'])
                record['attributes'] = ', '.join(record['attributes'])
                writer.writerow(record)

        print(f"[+] CSV export completed: {output_file}")

    def export_json(self, output_file: str, records: Optional[List[Dict]] = None):
        """Export records to JSON"""
        if records is None:
            records = self.records

        if not records:
            print("[!] No records to export")
            return

        print(f"[*] Exporting {len(records):,} records to JSON: {output_file}")

        output = {
            'journal_file': str(self.journal_file),
            'total_records': len(records),
            'analysis_timestamp': datetime.utcnow().isoformat() + 'Z',
            'statistics': self.statistics,
            'records': records
        }

        with open(output_file, 'w', encoding='utf-8') as f:
            json.dump(output, f, indent=2)

        print(f"[+] JSON export completed: {output_file}")

    def generate_timeline(self, output_file: str):
        """Generate chronological timeline of file operations"""
        print(f"[*] Generating timeline: {output_file}")

        # Sort by timestamp
        sorted_records = sorted(
            [r for r in self.records if r['timestamp']],
            key=lambda x: x['timestamp']
        )

        with open(output_file, 'w', encoding='utf-8') as f:
            f.write("TIMELINE: USN Journal File Operations\n")
            f.write("="*80 + "\n\n")

            for record in sorted_records:
                timestamp = record['timestamp'].rstrip('Z')
                filename = record['filename']
                reasons = ', '.join(record['reasons'])

                f.write(f"{timestamp} - {filename}\n")
                f.write(f"  Operations: {reasons}\n")
                f.write(f"  MFT Entry: {record['mft_entry']}\n")
                f.write("\n")

        print(f"[+] Timeline generated: {output_file}")


def main():
    parser = argparse.ArgumentParser(
        description="Parse NTFS USN Journal ($UsnJrnl:$J) for file system operations",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Parse entire journal to CSV
  python usn_journal_parser.py --journal $J --output journal.csv --format csv

  # Parse and filter by filename
  python usn_journal_parser.py --journal $J --filter-name malware.exe --output malware_activity.json

  # Generate timeline
  python usn_journal_parser.py --journal $J --timeline timeline.txt

  # Filter by operation type
  python usn_journal_parser.py --journal $J --filter-reason FILE_CREATE --output created_files.csv
        """
    )

    parser.add_argument('--journal', required=True, help='Path to $UsnJrnl:$J file')
    parser.add_argument('--output', help='Output file path')
    parser.add_argument('--format', choices=['csv', 'json'], default='json', help='Output format')
    parser.add_argument('--timeline', help='Generate timeline to text file')
    parser.add_argument('--filter-name', help='Filter by filename pattern')
    parser.add_argument('--filter-reason', help='Filter by reason (e.g., FILE_CREATE, FILE_DELETE)')
    parser.add_argument('--start-date', help='Filter start date (ISO format)')
    parser.add_argument('--end-date', help='Filter end date (ISO format)')

    args = parser.parse_args()

    # Parse journal
    usn_parser = USNJournalParser(args.journal)
    records = usn_parser.parse_journal()

    if not records:
        print("[!] No records parsed. Exiting.")
        return

    # Apply filters
    filtered = records

    if args.filter_name:
        print(f"[*] Filtering by filename: {args.filter_name}")
        filtered = usn_parser.filter_by_filename(args.filter_name)
        print(f"[+] {len(filtered)} records matched")

    if args.filter_reason:
        print(f"[*] Filtering by reason: {args.filter_reason}")
        filtered = usn_parser.filter_by_reason(args.filter_reason)
        print(f"[+] {len(filtered)} records matched")

    if args.start_date and args.end_date:
        print(f"[*] Filtering by time range: {args.start_date} to {args.end_date}")
        filtered = usn_parser.filter_by_timerange(args.start_date, args.end_date)
        print(f"[+] {len(filtered)} records matched")

    # Export results
    if args.output:
        if args.format == 'csv':
            usn_parser.export_csv(args.output, filtered)
        else:
            usn_parser.export_json(args.output, filtered)

    # Generate timeline
    if args.timeline:
        usn_parser.generate_timeline(args.timeline)

    print("\n[+] USN Journal parsing completed")


if __name__ == '__main__':
    main()
