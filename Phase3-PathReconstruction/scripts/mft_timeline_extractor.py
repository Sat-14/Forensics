#!/usr/bin/env python3
"""
MFT Timeline Extractor - Phase 3
=================================
Extracts file system timeline from NTFS $MFT (Master File Table).

Parses $MFT file to extract file metadata including:
- File names and paths
- Timestamps (Created, Modified, Accessed, MFT Modified)
- File sizes and attributes
- Deleted file indicators

Usage:
  python mft_timeline_extractor.py --mft C:\\$MFT --output timeline.csv
  python mft_timeline_extractor.py --mft /evidence/$MFT --format json --output mft_timeline.json
"""

import os
import sys
import struct
import argparse
import json
import csv
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, List, Optional, Tuple


class MFTTimelineExtractor:
    """Extract timeline from NTFS $MFT file"""

    # NTFS epoch: January 1, 1601
    NTFS_EPOCH = datetime(1601, 1, 1)

    # MFT File Record size (usually 1024 bytes)
    MFT_RECORD_SIZE = 1024

    # Attribute types
    ATTR_STANDARD_INFORMATION = 0x10
    ATTR_FILE_NAME = 0x30
    ATTR_DATA = 0x80

    def __init__(self, mft_path: str):
        self.mft_path = mft_path
        self.timeline_entries = []

    def ntfs_timestamp_to_datetime(self, ntfs_time: int) -> Optional[datetime]:
        """
        Convert NTFS timestamp to datetime
        NTFS timestamp = 100-nanosecond intervals since January 1, 1601
        """
        try:
            if ntfs_time == 0:
                return None

            # Convert 100-nanosecond intervals to seconds
            timestamp_seconds = ntfs_time / 10_000_000

            # Calculate datetime
            dt = self.NTFS_EPOCH + timedelta(seconds=timestamp_seconds)

            # Validate reasonable date (between 1970 and 2100)
            if dt.year < 1970 or dt.year > 2100:
                return None

            return dt
        except:
            return None

    def parse_mft_entry(self, record_data: bytes, entry_number: int) -> Optional[Dict]:
        """
        Parse single MFT entry

        Returns:
            Dict with file metadata or None if invalid
        """
        try:
            # Check for FILE signature
            if len(record_data) < 1024:
                return None

            signature = record_data[0:4]
            if signature != b'FILE' and signature != b'BAAD':
                return None

            # Basic entry info
            entry = {
                'entry_number': entry_number,
                'signature': signature.decode('latin-1'),
                'file_names': [],
                'standard_info': None,
                'timestamps': [],
                'is_directory': False,
                'is_deleted': False,
                'file_size': 0
            }

            # Check flags
            flags = struct.unpack('<H', record_data[22:24])[0]
            entry['is_deleted'] = not (flags & 0x01)  # In-use flag
            entry['is_directory'] = bool(flags & 0x02)  # Directory flag

            # Parse attributes
            attrs_offset = struct.unpack('<H', record_data[20:22])[0]
            current_offset = attrs_offset

            while current_offset < len(record_data) - 16:
                # Read attribute type
                attr_type = struct.unpack('<I', record_data[current_offset:current_offset+4])[0]

                # End of attributes
                if attr_type == 0xFFFFFFFF:
                    break

                # Read attribute length
                attr_length = struct.unpack('<I', record_data[current_offset+4:current_offset+8])[0]

                if attr_length == 0 or current_offset + attr_length > len(record_data):
                    break

                attr_data = record_data[current_offset:current_offset+attr_length]

                # Parse specific attributes
                if attr_type == self.ATTR_STANDARD_INFORMATION:
                    entry['standard_info'] = self.parse_standard_info(attr_data)

                elif attr_type == self.ATTR_FILE_NAME:
                    file_name_info = self.parse_file_name(attr_data)
                    if file_name_info:
                        entry['file_names'].append(file_name_info)

                elif attr_type == self.ATTR_DATA:
                    # Get file size from data attribute
                    try:
                        non_resident = attr_data[8]
                        if non_resident:
                            # Non-resident data
                            actual_size_offset = 48
                            if len(attr_data) >= actual_size_offset + 8:
                                entry['file_size'] = struct.unpack('<Q', attr_data[actual_size_offset:actual_size_offset+8])[0]
                        else:
                            # Resident data
                            content_length_offset = 16
                            if len(attr_data) >= content_length_offset + 4:
                                entry['file_size'] = struct.unpack('<I', attr_data[content_length_offset:content_length_offset+4])[0]
                    except:
                        pass

                current_offset += attr_length

            return entry if entry['file_names'] or entry['standard_info'] else None

        except Exception as e:
            # Skip invalid entries
            return None

    def parse_standard_info(self, attr_data: bytes) -> Optional[Dict]:
        """Parse $STANDARD_INFORMATION attribute"""
        try:
            # Skip attribute header (usually 24 bytes for resident attributes)
            content_offset = 24
            data = attr_data[content_offset:]

            if len(data) < 48:
                return None

            # Extract timestamps (8 bytes each, FILETIME format)
            created = struct.unpack('<Q', data[0:8])[0]
            modified = struct.unpack('<Q', data[8:16])[0]
            mft_modified = struct.unpack('<Q', data[16:24])[0]
            accessed = struct.unpack('<Q', data[24:32])[0]

            return {
                'created': self.ntfs_timestamp_to_datetime(created),
                'modified': self.ntfs_timestamp_to_datetime(modified),
                'mft_modified': self.ntfs_timestamp_to_datetime(mft_modified),
                'accessed': self.ntfs_timestamp_to_datetime(accessed)
            }

        except:
            return None

    def parse_file_name(self, attr_data: bytes) -> Optional[Dict]:
        """Parse $FILE_NAME attribute"""
        try:
            # Skip attribute header
            content_offset = 24
            data = attr_data[content_offset:]

            if len(data) < 66:
                return None

            # Parent directory reference
            parent_ref = struct.unpack('<Q', data[0:8])[0]
            parent_entry = parent_ref & 0xFFFFFFFFFFFF  # Lower 48 bits

            # Timestamps
            created = struct.unpack('<Q', data[8:16])[0]
            modified = struct.unpack('<Q', data[16:24])[0]
            mft_modified = struct.unpack('<Q', data[24:32])[0]
            accessed = struct.unpack('<Q', data[32:40])[0]

            # File size
            allocated_size = struct.unpack('<Q', data[40:48])[0]
            real_size = struct.unpack('<Q', data[48:56])[0]

            # File name
            name_length = data[64]  # Length in characters
            name_offset = 66

            if len(data) < name_offset + (name_length * 2):
                return None

            # UTF-16LE encoded file name
            file_name_bytes = data[name_offset:name_offset + (name_length * 2)]
            file_name = file_name_bytes.decode('utf-16le', errors='ignore')

            return {
                'file_name': file_name,
                'parent_entry': parent_entry,
                'created': self.ntfs_timestamp_to_datetime(created),
                'modified': self.ntfs_timestamp_to_datetime(modified),
                'mft_modified': self.ntfs_timestamp_to_datetime(mft_modified),
                'accessed': self.ntfs_timestamp_to_datetime(accessed),
                'real_size': real_size,
                'allocated_size': allocated_size
            }

        except:
            return None

    def extract_timeline(self) -> List[Dict]:
        """Extract complete timeline from $MFT file"""
        print(f"[*] Parsing MFT file: {self.mft_path}")

        if not os.path.exists(self.mft_path):
            raise FileNotFoundError(f"MFT file not found: {self.mft_path}")

        file_size = os.path.getsize(self.mft_path)
        num_entries = file_size // self.MFT_RECORD_SIZE

        print(f"[*] MFT file size: {file_size:,} bytes")
        print(f"[*] Estimated entries: {num_entries:,}")

        timeline = []
        parsed_count = 0
        skipped_count = 0

        with open(self.mft_path, 'rb') as mft_file:
            entry_number = 0

            while True:
                record_data = mft_file.read(self.MFT_RECORD_SIZE)

                if len(record_data) < self.MFT_RECORD_SIZE:
                    break

                entry = self.parse_mft_entry(record_data, entry_number)

                if entry:
                    # Create timeline events for each file name
                    for file_name_info in entry['file_names']:
                        timeline_entry = {
                            'entry_number': entry['entry_number'],
                            'file_name': file_name_info['file_name'],
                            'parent_entry': file_name_info['parent_entry'],
                            'is_directory': entry['is_directory'],
                            'is_deleted': entry['is_deleted'],
                            'file_size': file_name_info.get('real_size', entry['file_size']),
                            'timestamps': {
                                'fn_created': file_name_info['created'],
                                'fn_modified': file_name_info['modified'],
                                'fn_mft_modified': file_name_info['mft_modified'],
                                'fn_accessed': file_name_info['accessed']
                            }
                        }

                        # Add $STANDARD_INFO timestamps if available
                        if entry['standard_info']:
                            timeline_entry['timestamps'].update({
                                'si_created': entry['standard_info']['created'],
                                'si_modified': entry['standard_info']['modified'],
                                'si_mft_modified': entry['standard_info']['mft_modified'],
                                'si_accessed': entry['standard_info']['accessed']
                            })

                        timeline.append(timeline_entry)

                    parsed_count += 1

                    if parsed_count % 10000 == 0:
                        print(f"[*] Parsed {parsed_count:,} entries...")

                else:
                    skipped_count += 1

                entry_number += 1

        print(f"[+] Parsing complete!")
        print(f"[+] Parsed entries: {parsed_count:,}")
        print(f"[+] Skipped entries: {skipped_count:,}")
        print(f"[+] Timeline events: {len(timeline):,}")

        self.timeline_entries = timeline
        return timeline

    def export_csv(self, output_file: str):
        """Export timeline to CSV format"""
        print(f"[*] Exporting to CSV: {output_file}")

        with open(output_file, 'w', newline='', encoding='utf-8') as csvfile:
            fieldnames = [
                'entry_number', 'file_name', 'parent_entry', 'is_directory',
                'is_deleted', 'file_size',
                'fn_created', 'fn_modified', 'fn_accessed', 'fn_mft_modified',
                'si_created', 'si_modified', 'si_accessed', 'si_mft_modified'
            ]

            writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
            writer.writeheader()

            for entry in self.timeline_entries:
                row = {
                    'entry_number': entry['entry_number'],
                    'file_name': entry['file_name'],
                    'parent_entry': entry['parent_entry'],
                    'is_directory': entry['is_directory'],
                    'is_deleted': entry['is_deleted'],
                    'file_size': entry['file_size']
                }

                # Add timestamps
                timestamps = entry['timestamps']
                for ts_key, ts_value in timestamps.items():
                    if ts_value:
                        row[ts_key] = ts_value.isoformat() + 'Z'
                    else:
                        row[ts_key] = ''

                writer.writerow(row)

        print(f"[+] CSV export complete: {len(self.timeline_entries)} entries")

    def export_json(self, output_file: str):
        """Export timeline to JSON format"""
        print(f"[*] Exporting to JSON: {output_file}")

        # Convert datetime objects to ISO format strings
        json_timeline = []

        for entry in self.timeline_entries:
            json_entry = {
                'entry_number': entry['entry_number'],
                'file_name': entry['file_name'],
                'parent_entry': entry['parent_entry'],
                'is_directory': entry['is_directory'],
                'is_deleted': entry['is_deleted'],
                'file_size': entry['file_size'],
                'timestamps': {}
            }

            # Convert timestamps
            for ts_key, ts_value in entry['timestamps'].items():
                if ts_value:
                    json_entry['timestamps'][ts_key] = ts_value.isoformat() + 'Z'
                else:
                    json_entry['timestamps'][ts_key] = None

            json_timeline.append(json_entry)

        output_data = {
            'mft_source': self.mft_path,
            'extraction_timestamp': datetime.utcnow().isoformat() + 'Z',
            'total_entries': len(json_timeline),
            'timeline': json_timeline
        }

        with open(output_file, 'w', encoding='utf-8') as jsonfile:
            json.dump(output_data, jsonfile, indent=2)

        print(f"[+] JSON export complete: {len(self.timeline_entries)} entries")

    def export_bodyfile(self, output_file: str):
        """
        Export to Plaso bodyfile format for timeline tools
        Format: MD5|name|inode|mode_as_string|UID|GID|size|atime|mtime|ctime|crtime
        """
        print(f"[*] Exporting to bodyfile format: {output_file}")

        with open(output_file, 'w', encoding='utf-8') as bf:
            for entry in self.timeline_entries:
                timestamps = entry['timestamps']

                # Get timestamps (prefer $FILE_NAME timestamps)
                atime = timestamps.get('fn_accessed') or timestamps.get('si_accessed')
                mtime = timestamps.get('fn_modified') or timestamps.get('si_modified')
                ctime = timestamps.get('fn_mft_modified') or timestamps.get('si_mft_modified')
                crtime = timestamps.get('fn_created') or timestamps.get('si_created')

                # Convert to Unix timestamps
                atime_unix = int(atime.timestamp()) if atime else 0
                mtime_unix = int(mtime.timestamp()) if mtime else 0
                ctime_unix = int(ctime.timestamp()) if ctime else 0
                crtime_unix = int(crtime.timestamp()) if crtime else 0

                # Bodyfile format
                line = f"0|{entry['file_name']}|{entry['entry_number']}||0|0|{entry['file_size']}|{atime_unix}|{mtime_unix}|{ctime_unix}|{crtime_unix}\n"
                bf.write(line)

        print(f"[+] Bodyfile export complete")


def main():
    parser = argparse.ArgumentParser(
        description='Extract timeline from NTFS $MFT file',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__
    )

    parser.add_argument('--mft', '-m', required=True,
                       help='Path to $MFT file')
    parser.add_argument('--output', '-o', required=True,
                       help='Output file path')
    parser.add_argument('--format', '-f', choices=['csv', 'json', 'bodyfile'], default='csv',
                       help='Output format (default: csv)')

    args = parser.parse_args()

    # Extract timeline
    extractor = MFTTimelineExtractor(args.mft)
    extractor.extract_timeline()

    # Export based on format
    if args.format == 'csv':
        extractor.export_csv(args.output)
    elif args.format == 'json':
        extractor.export_json(args.output)
    elif args.format == 'bodyfile':
        extractor.export_bodyfile(args.output)

    print(f"\n[+] Timeline extraction complete!")
    print(f"[+] Output saved to: {args.output}")


if __name__ == '__main__':
    main()
