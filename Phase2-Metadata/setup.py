#!/usr/bin/env python3
"""
Phase 2 Setup Script
====================
Installs dependencies and external tools for metadata extraction:
- ExifTool (for EXIF metadata)
- Python dependencies from requirements.txt
- Validates installation

Usage:
  python setup.py --install
  python setup.py --verify
  python setup.py --install --verify
"""

import os
import sys
import platform
import subprocess
import urllib.request
import zipfile
import shutil
from pathlib import Path


class Phase2Setup:
    """Setup and verify Phase 2 metadata extraction tools"""

    def __init__(self):
        self.platform = platform.system()
        self.project_root = Path(__file__).parent
        self.tools_dir = self.project_root / 'tools'
        self.tools_dir.mkdir(exist_ok=True)

        # ExifTool download URLs
        self.exiftool_urls = {
            'Windows': 'https://exiftool.org/exiftool-12.70.zip',
            'Linux': 'https://exiftool.org/Image-ExifTool-12.70.tar.gz',
            'Darwin': 'https://exiftool.org/ExifTool-12.70.dmg'
        }

    def install_python_dependencies(self):
        """Install Python packages from requirements.txt"""
        print("\n[*] Installing Python dependencies...")

        requirements_file = self.project_root / 'requirements.txt'

        if not requirements_file.exists():
            print("[!] requirements.txt not found")
            return False

        try:
            subprocess.run(
                [sys.executable, '-m', 'pip', 'install', '-r', str(requirements_file)],
                check=True
            )
            print("[+] Python dependencies installed successfully")
            return True

        except subprocess.CalledProcessError as e:
            print(f"[!] Failed to install Python dependencies: {e}")
            return False

    def install_exiftool_windows(self):
        """Install ExifTool on Windows"""
        print("\n[*] Installing ExifTool for Windows...")

        download_url = self.exiftool_urls['Windows']
        zip_path = self.tools_dir / 'exiftool.zip'
        exiftool_dir = self.tools_dir / 'exiftool'

        try:
            # Download ExifTool
            print(f"[*] Downloading from {download_url}...")
            urllib.request.urlretrieve(download_url, zip_path)

            # Extract
            print("[*] Extracting ExifTool...")
            exiftool_dir.mkdir(exist_ok=True)

            with zipfile.ZipFile(zip_path, 'r') as zip_ref:
                zip_ref.extractall(exiftool_dir)

            # Rename exiftool(-k).exe to exiftool.exe
            for file in exiftool_dir.glob('exiftool*.exe'):
                target = exiftool_dir / 'exiftool.exe'
                if file != target:
                    shutil.move(str(file), str(target))
                break

            # Cleanup
            zip_path.unlink()

            print(f"[+] ExifTool installed to: {exiftool_dir}")
            print(f"[!] Add to PATH: {exiftool_dir}")

            return True

        except Exception as e:
            print(f"[!] Failed to install ExifTool: {e}")
            return False

    def install_exiftool_linux(self):
        """Install ExifTool on Linux"""
        print("\n[*] Installing ExifTool for Linux...")

        # Try apt-get first (Debian/Ubuntu)
        try:
            print("[*] Attempting installation via apt...")
            subprocess.run(
                ['sudo', 'apt-get', 'update'],
                check=True,
                capture_output=True
            )
            subprocess.run(
                ['sudo', 'apt-get', 'install', '-y', 'libimage-exiftool-perl'],
                check=True
            )
            print("[+] ExifTool installed via apt")
            return True

        except (subprocess.CalledProcessError, FileNotFoundError):
            pass

        # Try manual installation
        print("[*] Installing ExifTool manually...")
        download_url = self.exiftool_urls['Linux']
        tar_path = self.tools_dir / 'exiftool.tar.gz'
        exiftool_dir = self.tools_dir / 'exiftool'

        try:
            # Download
            print(f"[*] Downloading from {download_url}...")
            urllib.request.urlretrieve(download_url, tar_path)

            # Extract
            print("[*] Extracting ExifTool...")
            subprocess.run(
                ['tar', '-xzf', str(tar_path), '-C', str(self.tools_dir)],
                check=True
            )

            # Cleanup
            tar_path.unlink()

            print(f"[+] ExifTool installed to: {exiftool_dir}")
            print("[!] Run: cd tools/Image-ExifTool-* && perl Makefile.PL && make install")

            return True

        except Exception as e:
            print(f"[!] Failed to install ExifTool: {e}")
            return False

    def install_exiftool(self):
        """Install ExifTool based on platform"""
        if self.platform == 'Windows':
            return self.install_exiftool_windows()
        elif self.platform == 'Linux':
            return self.install_exiftool_linux()
        elif self.platform == 'Darwin':
            print("[!] For macOS, install ExifTool via Homebrew:")
            print("    brew install exiftool")
            return False
        else:
            print(f"[!] Unsupported platform: {self.platform}")
            return False

    def verify_exiftool(self):
        """Verify ExifTool installation"""
        print("\n[*] Verifying ExifTool installation...")

        try:
            # Check if exiftool is in PATH
            result = subprocess.run(
                ['exiftool', '-ver'],
                capture_output=True,
                text=True,
                timeout=5
            )

            if result.returncode == 0:
                version = result.stdout.strip()
                print(f"[+] ExifTool found: version {version}")
                return True

        except (subprocess.TimeoutExpired, FileNotFoundError):
            pass

        # Check in tools directory
        exiftool_path = self.tools_dir / 'exiftool' / 'exiftool.exe'
        if exiftool_path.exists():
            print(f"[+] ExifTool found in tools directory: {exiftool_path}")
            print("[!] Add to PATH for global access")
            return True

        print("[!] ExifTool not found")
        return False

    def verify_python_modules(self):
        """Verify Python modules can be imported"""
        print("\n[*] Verifying Python modules...")

        required_modules = [
            'pefile',
            'PIL',  # Pillow
            'piexif',
            'pandas',
            'elasticsearch'
        ]

        all_ok = True

        for module_name in required_modules:
            try:
                __import__(module_name)
                print(f"[+] {module_name:20s} OK")
            except ImportError:
                print(f"[!] {module_name:20s} NOT FOUND")
                all_ok = False

        return all_ok

    def verify_phase2_scripts(self):
        """Verify Phase 2 scripts exist"""
        print("\n[*] Verifying Phase 2 scripts...")

        scripts_dir = self.project_root / 'scripts'
        required_scripts = [
            'exif_extractor.py',
            'pe_analyzer.py',
            'zone_identifier.py',
            'browser_forensics.py',
            'metadata_extractor.py'
        ]

        all_ok = True

        for script in required_scripts:
            script_path = scripts_dir / script
            if script_path.exists():
                print(f"[+] {script:30s} OK")
            else:
                print(f"[!] {script:30s} NOT FOUND")
                all_ok = False

        return all_ok

    def run_installation(self):
        """Run complete installation"""
        print("=" * 80)
        print("PHASE 2 METADATA EXTRACTION - SETUP")
        print("=" * 80)

        results = []

        # Install Python dependencies
        results.append(("Python dependencies", self.install_python_dependencies()))

        # Install ExifTool
        results.append(("ExifTool", self.install_exiftool()))

        # Summary
        print("\n" + "=" * 80)
        print("INSTALLATION SUMMARY")
        print("=" * 80)

        for component, success in results:
            status = "[+] SUCCESS" if success else "[!] FAILED"
            print(f"{status:15s} {component}")

        print("\n[*] Run 'python setup.py --verify' to verify installation")

    def run_verification(self):
        """Run complete verification"""
        print("=" * 80)
        print("PHASE 2 METADATA EXTRACTION - VERIFICATION")
        print("=" * 80)

        results = []

        # Verify Phase 2 scripts
        results.append(("Phase 2 scripts", self.verify_phase2_scripts()))

        # Verify Python modules
        results.append(("Python modules", self.verify_python_modules()))

        # Verify ExifTool
        results.append(("ExifTool", self.verify_exiftool()))

        # Summary
        print("\n" + "=" * 80)
        print("VERIFICATION SUMMARY")
        print("=" * 80)

        all_ok = True
        for component, success in results:
            status = "[+] OK" if success else "[!] FAILED"
            print(f"{status:15s} {component}")
            if not success:
                all_ok = False

        if all_ok:
            print("\n[+] Phase 2 is ready to use!")
            print("\n[*] Quick start:")
            print("    python scripts/metadata_extractor.py --file <path> --assess-risk")
        else:
            print("\n[!] Some components failed verification")
            print("[!] Run 'python setup.py --install' to install missing components")

        return all_ok


def main():
    import argparse

    parser = argparse.ArgumentParser(
        description='Setup Phase 2 metadata extraction tools',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__
    )

    parser.add_argument('--install', action='store_true',
                       help='Install dependencies and tools')
    parser.add_argument('--verify', action='store_true',
                       help='Verify installation')

    args = parser.parse_args()

    if not args.install and not args.verify:
        parser.print_help()
        sys.exit(1)

    setup = Phase2Setup()

    if args.install:
        setup.run_installation()

    if args.verify:
        success = setup.run_verification()
        sys.exit(0 if success else 1)


if __name__ == '__main__':
    main()
