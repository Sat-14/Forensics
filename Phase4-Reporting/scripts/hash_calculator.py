#!/usr/bin/env python3
"""
Hash Calculator - Phase 4: Forensic Reporting
Multi-algorithm hash calculator for file integrity verification

Supports: MD5, SHA1, SHA256, SHA512, CRC32
Features: Batch processing, hash database, NIST NSRL support

Author: ZIWIZ Forensic Pipeline
License: MIT
"""

import hashlib
import argparse
import json
import csv
from pathlib import Path
from typing import Dict, List, Optional
import zlib

class HashCalculator:
    """Multi-algorithm hash calculator"""

    BUFFER_SIZE = 65536  # 64KB chunks

    def __init__(self):
        """Initialize hash calculator"""
        self.known_hashes = {
            'good': set(),  # Known-good hashes (NIST NSRL)
            'bad': set(),   # Known-bad hashes (malware)
        }

    def calculate_file_hashes(self, file_path: str, algorithms: List[str] = None) -> Dict[str, str]:
        """
        Calculate multiple hash algorithms for a file

        Args:
            file_path: Path to file
            algorithms: List of algorithms (default: all)

        Returns:
            Dictionary of algorithm: hash pairs
        """
        if algorithms is None:
            algorithms = ['md5', 'sha1', 'sha256', 'sha512', 'crc32']

        path = Path(file_path)
        if not path.exists():
            raise FileNotFoundError(f"File not found: {file_path}")

        # Initialize hash objects
        hashers = {}
        for algo in algorithms:
            if algo == 'crc32':
                hashers['crc32'] = 0
            else:
                hashers[algo] = hashlib.new(algo)

        # Read file in chunks
        with open(file_path, 'rb') as f:
            while True:
                data = f.read(self.BUFFER_SIZE)
                if not data:
                    break

                for algo in algorithms:
                    if algo == 'crc32':
                        hashers['crc32'] = zlib.crc32(data, hashers['crc32'])
                    else:
                        hashers[algo].update(data)

        # Get hex digests
        results = {}
        for algo in algorithms:
            if algo == 'crc32':
                results['crc32'] = format(hashers['crc32'] & 0xFFFFFFFF, '08x')
            else:
                results[algo] = hashers[algo].hexdigest()

        return results

    def calculate_string_hashes(self, data: str, algorithms: List[str] = None) -> Dict[str, str]:
        """
        Calculate hashes for string data

        Args:
            data: String data
            algorithms: List of algorithms

        Returns:
            Dictionary of hashes
        """
        if algorithms is None:
            algorithms = ['md5', 'sha1', 'sha256', 'sha512']

        data_bytes = data.encode('utf-8')

        results = {}
        for algo in algorithms:
            if algo == 'crc32':
                results['crc32'] = format(zlib.crc32(data_bytes) & 0xFFFFFFFF, '08x')
            else:
                hasher = hashlib.new(algo)
                hasher.update(data_bytes)
                results[algo] = hasher.hexdigest()

        return results

    def batch_calculate(self, file_list: List[str], algorithms: List[str] = None) -> List[Dict]:
        """
        Calculate hashes for multiple files

        Args:
            file_list: List of file paths
            algorithms: Hash algorithms to use

        Returns:
            List of results with file info and hashes
        """
        results = []

        for file_path in file_list:
            try:
                path = Path(file_path)
                hashes = self.calculate_file_hashes(file_path, algorithms)

                result = {
                    'file_path': str(path.absolute()),
                    'file_name': path.name,
                    'file_size': path.stat().st_size,
                    'hashes': hashes,
                    'status': 'success',
                    'known_status': self.check_known_hash(hashes),
                }

                results.append(result)
                print(f"[+] {path.name}: {hashes.get('md5', 'N/A')}")

            except Exception as e:
                results.append({
                    'file_path': file_path,
                    'file_name': Path(file_path).name,
                    'error': str(e),
                    'status': 'error',
                })
                print(f"[!] {file_path}: {e}")

        return results

    def load_known_hashes(self, hash_file: str, category: str = 'bad'):
        """
        Load known-good or known-bad hashes from file

        Args:
            hash_file: Path to hash file (one hash per line)
            category: 'good' or 'bad'
        """
        if category not in ['good', 'bad']:
            raise ValueError("Category must be 'good' or 'bad'")

        with open(hash_file, 'r') as f:
            for line in f:
                hash_value = line.strip().lower()
                if hash_value:
                    self.known_hashes[category].add(hash_value)

        print(f"[+] Loaded {len(self.known_hashes[category])} known-{category} hashes")

    def check_known_hash(self, hashes: Dict[str, str]) -> Optional[str]:
        """
        Check if any hash is in known-good or known-bad database

        Args:
            hashes: Dictionary of hashes

        Returns:
            'known-good', 'known-bad', or None
        """
        for hash_value in hashes.values():
            hash_lower = hash_value.lower()
            if hash_lower in self.known_hashes['good']:
                return 'known-good'
            if hash_lower in self.known_hashes['bad']:
                return 'known-bad'

        return None

    def export_csv(self, results: List[Dict], output_file: str):
        """Export hash results to CSV"""
        if not results:
            print("[!] No results to export")
            return

        print(f"[*] Exporting to CSV: {output_file}")

        with open(output_file, 'w', newline='', encoding='utf-8') as f:
            # Determine fieldnames from first result
            sample = results[0]
            if 'hashes' in sample:
                fieldnames = ['file_path', 'file_name', 'file_size', 'status', 'known_status']
                hash_algos = list(sample['hashes'].keys())
                fieldnames.extend(hash_algos)
            else:
                fieldnames = ['file_path', 'file_name', 'error', 'status']

            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()

            for result in results:
                row = {
                    'file_path': result.get('file_path', ''),
                    'file_name': result.get('file_name', ''),
                    'file_size': result.get('file_size', ''),
                    'status': result.get('status', ''),
                    'known_status': result.get('known_status', ''),
                }

                if 'hashes' in result:
                    for algo, hash_val in result['hashes'].items():
                        row[algo] = hash_val
                elif 'error' in result:
                    row['error'] = result['error']

                writer.writerow(row)

        print(f"[+] CSV export completed: {output_file}")

    def export_json(self, results: List[Dict], output_file: str):
        """Export hash results to JSON"""
        if not results:
            print("[!] No results to export")
            return

        print(f"[*] Exporting to JSON: {output_file}")

        output = {
            'total_files': len(results),
            'successful': sum(1 for r in results if r.get('status') == 'success'),
            'failed': sum(1 for r in results if r.get('status') == 'error'),
            'results': results
        }

        with open(output_file, 'w', encoding='utf-8') as f:
            json.dump(output, f, indent=2)

        print(f"[+] JSON export completed: {output_file}")

    def verify_hash(self, file_path: str, expected_hash: str, algorithm: str = 'sha256') -> bool:
        """
        Verify file hash matches expected value

        Args:
            file_path: Path to file
            expected_hash: Expected hash value
            algorithm: Hash algorithm

        Returns:
            True if match, False otherwise
        """
        hashes = self.calculate_file_hashes(file_path, [algorithm])
        calculated = hashes.get(algorithm, '')

        match = calculated.lower() == expected_hash.lower()

        if match:
            print(f"[+] Hash verification: PASS")
        else:
            print(f"[!] Hash verification: FAIL")
            print(f"    Expected:   {expected_hash}")
            print(f"    Calculated: {calculated}")

        return match

    def print_hash_summary(self, results: List[Dict]):
        """Print summary of hash calculation results"""
        print("\n" + "="*60)
        print("HASH CALCULATION SUMMARY")
        print("="*60)
        print(f"Total Files: {len(results)}")
        print(f"Successful: {sum(1 for r in results if r.get('status') == 'success')}")
        print(f"Failed: {sum(1 for r in results if r.get('status') == 'error')}")

        known_good = sum(1 for r in results if r.get('known_status') == 'known-good')
        known_bad = sum(1 for r in results if r.get('known_status') == 'known-bad')

        if known_good > 0:
            print(f"Known-Good: {known_good}")
        if known_bad > 0:
            print(f"Known-Bad: {known_bad}")

        print("="*60 + "\n")


def main():
    parser = argparse.ArgumentParser(
        description="Multi-algorithm hash calculator for forensic analysis",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Calculate all hashes for a single file
  python hash_calculator.py --file malware.exe

  # Calculate specific algorithms
  python hash_calculator.py --file evidence.bin --algorithms md5 sha256

  # Batch calculate with CSV output
  python hash_calculator.py --batch file1.exe file2.dll --output hashes.csv --format csv

  # Verify hash
  python hash_calculator.py --file malware.exe --verify abc123... --algorithm sha256

  # Load known-bad hashes and check files
  python hash_calculator.py --batch *.exe --known-bad malware_hashes.txt --output results.json
        """
    )

    parser.add_argument('--file', help='Single file to hash')
    parser.add_argument('--batch', nargs='+', help='Multiple files to hash')
    parser.add_argument('--algorithms', nargs='+',
                       choices=['md5', 'sha1', 'sha256', 'sha512', 'crc32'],
                       help='Hash algorithms to use (default: all)')
    parser.add_argument('--output', help='Output file path')
    parser.add_argument('--format', choices=['csv', 'json'], default='json',
                       help='Output format')
    parser.add_argument('--verify', help='Expected hash value for verification')
    parser.add_argument('--algorithm', default='sha256',
                       help='Algorithm for verification (default: sha256)')
    parser.add_argument('--known-good', help='File with known-good hashes')
    parser.add_argument('--known-bad', help='File with known-bad hashes')
    parser.add_argument('--string', help='Calculate hash of string instead of file')

    args = parser.parse_args()

    # Create calculator
    calculator = HashCalculator()

    # Load known hashes if provided
    if args.known_good:
        calculator.load_known_hashes(args.known_good, 'good')

    if args.known_bad:
        calculator.load_known_hashes(args.known_bad, 'bad')

    # Calculate hashes
    if args.string:
        # Hash string
        hashes = calculator.calculate_string_hashes(args.string, args.algorithms)
        print(f"\nString: {args.string[:50]}{'...' if len(args.string) > 50 else ''}")
        print("\nHashes:")
        for algo, hash_val in hashes.items():
            print(f"  {algo.upper():10s}: {hash_val}")

    elif args.verify and args.file:
        # Verify hash
        calculator.verify_hash(args.file, args.verify, args.algorithm)

    elif args.file:
        # Single file
        hashes = calculator.calculate_file_hashes(args.file, args.algorithms)
        known_status = calculator.check_known_hash(hashes)

        print(f"\nFile: {args.file}")
        print(f"Size: {Path(args.file).stat().st_size:,} bytes")
        if known_status:
            print(f"Status: {known_status.upper()}")
        print("\nHashes:")
        for algo, hash_val in hashes.items():
            print(f"  {algo.upper():10s}: {hash_val}")

    elif args.batch:
        # Batch processing
        results = calculator.batch_calculate(args.batch, args.algorithms)
        calculator.print_hash_summary(results)

        # Export if requested
        if args.output:
            if args.format == 'csv':
                calculator.export_csv(results, args.output)
            else:
                calculator.export_json(results, args.output)

    else:
        parser.print_help()


if __name__ == '__main__':
    main()
