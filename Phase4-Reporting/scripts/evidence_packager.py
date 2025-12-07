#!/usr/bin/env python3
"""
Evidence Packager - Phase 4: Forensic Reporting
Forensically sound evidence packaging with compression and encryption

Features:
- ZIP compression with encryption
- Evidence bundle creation
- Chain of custody embedding
- Hash calculation and verification
- Metadata preservation
- AES-256 encryption support

Based on: DFIR ORC concepts from PDF

Author: ZIWIZ Forensic Pipeline
License: MIT
"""

import zipfile
import json
import hashlib
import argparse
from pathlib import Path
from datetime import datetime
from typing import List, Dict, Optional
import tempfile
import shutil

# Optional: cryptography for AES encryption
try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.backends import default_backend
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2
    import os
    CRYPTO_AVAILABLE = True
except ImportError:
    CRYPTO_AVAILABLE = False

class EvidencePackager:
    """Package evidence with forensic integrity"""

    def __init__(self):
        """Initialize evidence packager"""
        self.evidence_items = []
        self.metadata = {
            'package_created': datetime.utcnow().isoformat() + 'Z',
            'packager_version': '1.0.0',
            'evidence_count': 0,
        }

    def add_file(self, file_path: str, evidence_number: str = "",
                 description: str = "", category: str = "evidence") -> bool:
        """
        Add file to evidence package

        Args:
            file_path: Path to file
            evidence_number: Evidence number
            description: File description
            category: Category (evidence, report, logs, etc.)

        Returns:
            True if successful
        """
        path = Path(file_path)

        if not path.exists():
            print(f"[!] File not found: {file_path}")
            return False

        # Calculate hashes
        hashes = self._calculate_hashes(file_path)

        item = {
            'file_path': str(path.absolute()),
            'file_name': path.name,
            'file_size': path.stat().st_size,
            'evidence_number': evidence_number,
            'description': description,
            'category': category,
            'hashes': hashes,
            'added_timestamp': datetime.utcnow().isoformat() + 'Z',
        }

        self.evidence_items.append(item)
        print(f"[+] Added: {path.name} ({hashes['sha256'][:16]}...)")

        return True

    def add_directory(self, directory_path: str, recursive: bool = True,
                     category: str = "evidence") -> int:
        """
        Add all files from directory

        Args:
            directory_path: Directory path
            recursive: Include subdirectories
            category: File category

        Returns:
            Number of files added
        """
        path = Path(directory_path)

        if not path.exists() or not path.is_dir():
            print(f"[!] Directory not found: {directory_path}")
            return 0

        pattern = '**/*' if recursive else '*'
        files = [f for f in path.glob(pattern) if f.is_file()]

        count = 0
        for file_path in files:
            if self.add_file(str(file_path), category=category):
                count += 1

        print(f"[+] Added {count} files from {directory_path}")
        return count

    def _calculate_hashes(self, file_path: str) -> Dict[str, str]:
        """Calculate MD5, SHA1, SHA256 for file"""
        md5 = hashlib.md5()
        sha1 = hashlib.sha1()
        sha256 = hashlib.sha256()

        with open(file_path, 'rb') as f:
            while True:
                data = f.read(65536)  # 64KB chunks
                if not data:
                    break
                md5.update(data)
                sha1.update(data)
                sha256.update(data)

        return {
            'md5': md5.hexdigest(),
            'sha1': sha1.hexdigest(),
            'sha256': sha256.hexdigest(),
        }

    def add_metadata(self, key: str, value):
        """Add custom metadata to package"""
        self.metadata[key] = value

    def embed_chain_of_custody(self, custody_file: str):
        """
        Embed chain of custody file into package

        Args:
            custody_file: Path to chain of custody JSON
        """
        if not Path(custody_file).exists():
            print(f"[!] Chain of custody file not found: {custody_file}")
            return

        with open(custody_file, 'r') as f:
            custody_data = json.load(f)

        self.metadata['chain_of_custody'] = custody_data
        print(f"[+] Chain of custody embedded")

    def create_package(self, output_file: str, compression: int = zipfile.ZIP_DEFLATED,
                      password: str = None) -> bool:
        """
        Create evidence package (ZIP)

        Args:
            output_file: Output ZIP file path
            compression: Compression method
            password: Optional password protection

        Returns:
            True if successful
        """
        if not self.evidence_items:
            print("[!] No evidence items to package")
            return False

        print(f"[*] Creating evidence package: {output_file}")

        # Update metadata
        self.metadata['evidence_count'] = len(self.evidence_items)
        self.metadata['package_finalized'] = datetime.utcnow().isoformat() + 'Z'

        try:
            # Create ZIP file
            with zipfile.ZipFile(output_file, 'w', compression=compression) as zipf:
                # Add manifest
                manifest = {
                    'metadata': self.metadata,
                    'evidence_items': self.evidence_items,
                }

                manifest_json = json.dumps(manifest, indent=2)
                zipf.writestr('MANIFEST.json', manifest_json)

                # Add evidence files
                for item in self.evidence_items:
                    file_path = item['file_path']
                    arcname = f"evidence/{item['category']}/{item['file_name']}"

                    print(f"[*] Packaging: {item['file_name']}")
                    zipf.write(file_path, arcname=arcname)

                # Add README
                readme = self._generate_readme()
                zipf.writestr('README.txt', readme)

            # Calculate package hash
            package_hash = self._calculate_hashes(output_file)

            # Create verification file
            verification = {
                'package_file': Path(output_file).name,
                'package_size': Path(output_file).stat().st_size,
                'package_hashes': package_hash,
                'created': datetime.utcnow().isoformat() + 'Z',
                'evidence_count': len(self.evidence_items),
            }

            verification_file = str(Path(output_file).with_suffix('.json'))
            with open(verification_file, 'w') as f:
                json.dump(verification, f, indent=2)

            print(f"\n[+] Evidence package created: {output_file}")
            print(f"[+] Package size: {Path(output_file).stat().st_size:,} bytes")
            print(f"[+] SHA256: {package_hash['sha256']}")
            print(f"[+] Verification file: {verification_file}")

            return True

        except Exception as e:
            print(f"[!] Packaging failed: {e}")
            return False

    def create_encrypted_package(self, output_file: str, password: str) -> bool:
        """
        Create AES-256 encrypted evidence package

        Args:
            output_file: Output file path
            password: Encryption password

        Returns:
            True if successful
        """
        if not CRYPTO_AVAILABLE:
            print("[!] Cryptography library not available")
            print("[!] Install: pip install cryptography")
            return False

        # Create temporary unencrypted package
        temp_zip = tempfile.NamedTemporaryFile(suffix='.zip', delete=False)
        temp_zip.close()

        if not self.create_package(temp_zip.name):
            return False

        try:
            print(f"[*] Encrypting package with AES-256...")

            # Derive key from password
            salt = os.urandom(16)
            kdf = PBKDF2(
                algorithm=hashes.SHA256(),
                length=32,
                salt=salt,
                iterations=100000,
                backend=default_backend()
            )
            key = kdf.derive(password.encode())

            # Generate IV
            iv = os.urandom(16)

            # Encrypt file
            cipher = Cipher(
                algorithms.AES(key),
                modes.CBC(iv),
                backend=default_backend()
            )
            encryptor = cipher.encryptor()

            with open(temp_zip.name, 'rb') as f_in:
                plaintext = f_in.read()

            # Add padding
            padding_length = 16 - (len(plaintext) % 16)
            plaintext += bytes([padding_length]) * padding_length

            ciphertext = encryptor.update(plaintext) + encryptor.finalize()

            # Write encrypted file
            with open(output_file, 'wb') as f_out:
                f_out.write(salt)
                f_out.write(iv)
                f_out.write(ciphertext)

            # Calculate hash of encrypted file
            enc_hash = self._calculate_hashes(output_file)

            # Create verification file
            verification = {
                'package_file': Path(output_file).name,
                'encrypted': True,
                'encryption': 'AES-256-CBC',
                'package_size': Path(output_file).stat().st_size,
                'package_hashes': enc_hash,
                'created': datetime.utcnow().isoformat() + 'Z',
                'evidence_count': len(self.evidence_items),
            }

            verification_file = str(Path(output_file).with_suffix('.json'))
            with open(verification_file, 'w') as f:
                json.dump(verification, f, indent=2)

            print(f"\n[+] Encrypted evidence package created: {output_file}")
            print(f"[+] Package size: {Path(output_file).stat().st_size:,} bytes")
            print(f"[+] SHA256: {enc_hash['sha256']}")
            print(f"[+] Verification file: {verification_file}")

            # Clean up temp file
            Path(temp_zip.name).unlink()

            return True

        except Exception as e:
            print(f"[!] Encryption failed: {e}")
            Path(temp_zip.name).unlink(missing_ok=True)
            return False

    def decrypt_package(self, encrypted_file: str, password: str, output_file: str) -> bool:
        """
        Decrypt AES-256 encrypted evidence package

        Args:
            encrypted_file: Encrypted file path
            password: Decryption password
            output_file: Output ZIP file path

        Returns:
            True if successful
        """
        if not CRYPTO_AVAILABLE:
            print("[!] Cryptography library not available")
            return False

        try:
            print(f"[*] Decrypting package...")

            with open(encrypted_file, 'rb') as f:
                salt = f.read(16)
                iv = f.read(16)
                ciphertext = f.read()

            # Derive key
            kdf = PBKDF2(
                algorithm=hashes.SHA256(),
                length=32,
                salt=salt,
                iterations=100000,
                backend=default_backend()
            )
            key = kdf.derive(password.encode())

            # Decrypt
            cipher = Cipher(
                algorithms.AES(key),
                modes.CBC(iv),
                backend=default_backend()
            )
            decryptor = cipher.decryptor()

            plaintext = decryptor.update(ciphertext) + decryptor.finalize()

            # Remove padding
            padding_length = plaintext[-1]
            plaintext = plaintext[:-padding_length]

            # Write decrypted file
            with open(output_file, 'wb') as f:
                f.write(plaintext)

            print(f"[+] Package decrypted: {output_file}")
            return True

        except Exception as e:
            print(f"[!] Decryption failed: {e}")
            print(f"[!] Check password and file integrity")
            return False

    def verify_package(self, package_file: str, verification_file: str = None) -> bool:
        """
        Verify package integrity using verification file

        Args:
            package_file: Package file path
            verification_file: Verification JSON file (auto-detected if None)

        Returns:
            True if verification passes
        """
        if verification_file is None:
            verification_file = str(Path(package_file).with_suffix('.json'))

        if not Path(verification_file).exists():
            print(f"[!] Verification file not found: {verification_file}")
            return False

        print(f"[*] Verifying package integrity...")

        with open(verification_file, 'r') as f:
            verification = json.load(f)

        # Calculate current hashes
        current_hashes = self._calculate_hashes(package_file)

        # Compare SHA256
        expected = verification['package_hashes']['sha256']
        actual = current_hashes['sha256']

        if expected != actual:
            print(f"[!] Verification FAILED")
            print(f"    Expected SHA256: {expected}")
            print(f"    Actual SHA256:   {actual}")
            return False

        print(f"[+] Verification PASSED")
        print(f"    SHA256: {actual}")
        print(f"    Package size: {Path(package_file).stat().st_size:,} bytes")
        print(f"    Evidence count: {verification.get('evidence_count', 'N/A')}")

        return True

    def extract_package(self, package_file: str, output_dir: str) -> bool:
        """
        Extract evidence package

        Args:
            package_file: Package ZIP file
            output_dir: Output directory

        Returns:
            True if successful
        """
        try:
            print(f"[*] Extracting package to: {output_dir}")

            with zipfile.ZipFile(package_file, 'r') as zipf:
                zipf.extractall(output_dir)

            print(f"[+] Package extracted successfully")

            # Display manifest
            manifest_path = Path(output_dir) / 'MANIFEST.json'
            if manifest_path.exists():
                with open(manifest_path, 'r') as f:
                    manifest = json.load(f)

                print(f"\nPackage Contents:")
                print(f"  Evidence items: {len(manifest.get('evidence_items', []))}")
                print(f"  Created: {manifest.get('metadata', {}).get('package_created', 'N/A')}")

            return True

        except Exception as e:
            print(f"[!] Extraction failed: {e}")
            return False

    def _generate_readme(self) -> str:
        """Generate README for evidence package"""
        readme = """
================================================================================
EVIDENCE PACKAGE README
================================================================================

This is a forensically sound evidence package created by the ZIWIZ Forensic
Pipeline. This package contains digital evidence, metadata, and chain of
custody documentation.

PACKAGE CONTENTS:
- MANIFEST.json:  Complete inventory and metadata
- evidence/:      Evidence files organized by category
- README.txt:     This file

VERIFICATION:
1. Verify package integrity using the .json verification file
2. Check SHA-256 hash matches the verification file
3. Review MANIFEST.json for complete file inventory

CHAIN OF CUSTODY:
Chain of custody information is embedded in MANIFEST.json under the
'chain_of_custody' key (if available).

IMPORTANT NOTES:
- Do NOT modify any files in this package
- Maintain secure storage with access controls
- Document any access to this evidence package
- Verify integrity before and after transfer

CREATED BY:
ZIWIZ Forensic Pipeline - Phase 4: Forensic Reporting

TIMESTAMP:
""" + datetime.utcnow().isoformat() + "Z\n\n"

        readme += f"EVIDENCE COUNT: {len(self.evidence_items)}\n"
        readme += "\nEVIDENCE INVENTORY:\n"
        readme += "-" * 80 + "\n"

        for i, item in enumerate(self.evidence_items, 1):
            readme += f"\n{i}. {item['file_name']}\n"
            if item.get('evidence_number'):
                readme += f"   Evidence Number: {item['evidence_number']}\n"
            readme += f"   Size: {item['file_size']:,} bytes\n"
            readme += f"   SHA256: {item['hashes']['sha256']}\n"
            if item.get('description'):
                readme += f"   Description: {item['description']}\n"

        readme += "\n" + "="*80 + "\n"

        return readme

    def print_summary(self):
        """Print package summary"""
        print("\n" + "="*60)
        print("EVIDENCE PACKAGE SUMMARY")
        print("="*60)
        print(f"Evidence Items: {len(self.evidence_items)}")

        total_size = sum(item['file_size'] for item in self.evidence_items)
        print(f"Total Size: {total_size:,} bytes ({total_size / (1024*1024):.2f} MB)")

        categories = {}
        for item in self.evidence_items:
            cat = item['category']
            categories[cat] = categories.get(cat, 0) + 1

        print(f"\nCategories:")
        for cat, count in categories.items():
            print(f"  {cat}: {count}")

        print("="*60 + "\n")


def main():
    parser = argparse.ArgumentParser(
        description="Forensically sound evidence packaging tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Create evidence package
  python evidence_packager.py --add-file malware.exe --add-file report.pdf \\
      --output evidence_package.zip

  # Add directory
  python evidence_packager.py --add-dir ./evidence --output package.zip

  # Create encrypted package
  python evidence_packager.py --add-file sensitive.dat \\
      --output encrypted.pkg --encrypt --password "SecurePass123"

  # Verify package
  python evidence_packager.py --verify evidence_package.zip

  # Extract package
  python evidence_packager.py --extract evidence_package.zip --output-dir ./extracted

  # Decrypt package
  python evidence_packager.py --decrypt encrypted.pkg --password "SecurePass123" \\
      --output decrypted.zip
        """
    )

    parser.add_argument('--add-file', action='append', help='Add file to package')
    parser.add_argument('--add-dir', help='Add directory to package')
    parser.add_argument('--evidence-number', help='Evidence number')
    parser.add_argument('--description', help='Evidence description')
    parser.add_argument('--category', default='evidence', help='Evidence category')
    parser.add_argument('--custody', help='Chain of custody JSON file')
    parser.add_argument('--output', help='Output package file')
    parser.add_argument('--encrypt', action='store_true', help='Create encrypted package')
    parser.add_argument('--password', help='Encryption/decryption password')
    parser.add_argument('--verify', help='Verify package integrity')
    parser.add_argument('--extract', help='Extract package')
    parser.add_argument('--output-dir', help='Extraction output directory')
    parser.add_argument('--decrypt', help='Decrypt package')

    args = parser.parse_args()

    packager = EvidencePackager()

    # Verify package
    if args.verify:
        packager.verify_package(args.verify)
        return

    # Extract package
    if args.extract:
        if not args.output_dir:
            print("[!] --output-dir required for extraction")
            return

        packager.extract_package(args.extract, args.output_dir)
        return

    # Decrypt package
    if args.decrypt:
        if not args.password or not args.output:
            print("[!] --password and --output required for decryption")
            return

        packager.decrypt_package(args.decrypt, args.password, args.output)
        return

    # Add files
    if args.add_file:
        for file_path in args.add_file:
            packager.add_file(
                file_path,
                args.evidence_number or '',
                args.description or '',
                args.category
            )

    if args.add_dir:
        packager.add_directory(args.add_dir, category=args.category)

    # Embed chain of custody
    if args.custody:
        packager.embed_chain_of_custody(args.custody)

    # Create package
    if args.output:
        packager.print_summary()

        if args.encrypt:
            if not args.password:
                print("[!] --password required for encryption")
                return

            packager.create_encrypted_package(args.output, args.password)
        else:
            packager.create_package(args.output)
    else:
        if args.add_file or args.add_dir:
            print("[!] --output required to create package")
            parser.print_help()


if __name__ == '__main__':
    main()
