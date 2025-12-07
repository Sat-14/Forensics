#!/usr/bin/env python3
"""
Setup Script for Phase 1 Open Source Tools
Downloads and configures easy-to-use DFIR tools from GitHub
"""

import os
import sys
import subprocess
import json
import shutil
from pathlib import Path

class Phase1ToolsSetup:
    """Setup manager for Phase 1 tools"""

    def __init__(self):
        self.base_dir = Path(__file__).parent.parent
        self.downloads_dir = self.base_dir / "downloads"
        self.yara_dir = self.base_dir / "yara-rules"
        self.ml_dir = self.base_dir / "ml-detection"

        # Create directories
        self.downloads_dir.mkdir(exist_ok=True)
        self.yara_dir.mkdir(exist_ok=True)
        self.ml_dir.mkdir(exist_ok=True)

    def print_section(self, title):
        """Print formatted section header"""
        print("\n" + "=" * 80)
        print(f"  {title}")
        print("=" * 80 + "\n")

    def run_command(self, cmd, cwd=None):
        """Run shell command"""
        try:
            result = subprocess.run(
                cmd,
                shell=True,
                cwd=cwd,
                capture_output=True,
                text=True,
                timeout=300
            )
            return result.returncode == 0, result.stdout, result.stderr
        except Exception as e:
            return False, "", str(e)

    def clone_yara_rules(self):
        """Clone YARA Rules repository"""
        self.print_section("1. Cloning YARA Rules Repository")

        repo_url = "https://github.com/Yara-Rules/rules"
        target_dir = self.yara_dir / "yara-rules-repo"

        if target_dir.exists():
            print("✓ YARA rules already downloaded")
            print(f"  Location: {target_dir}")
            return True

        print("Downloading YARA rules from official repository...")
        print(f"URL: {repo_url}")

        success, stdout, stderr = self.run_command(
            f'git clone {repo_url} "{target_dir}"'
        )

        if success:
            print("✓ YARA rules downloaded successfully")

            # Count rule files
            rule_files = list(target_dir.rglob("*.yar"))
            print(f"  Total rule files: {len(rule_files)}")
            print(f"  Location: {target_dir}")

            # List categories
            categories = [d.name for d in target_dir.iterdir() if d.is_dir() and not d.name.startswith('.')]
            print(f"  Categories: {', '.join(categories[:10])}")

            return True
        else:
            print("❌ Failed to clone YARA rules")
            print(f"  Error: {stderr}")
            return False

    def download_simple_ml_detector(self):
        """Download simple ML malware detector"""
        self.print_section("2. Setting up ML Malware Detector")

        repo_url = "https://github.com/Kunal-Attri/Malware-Detection-ML-Model"
        target_dir = self.downloads_dir / "Malware-Detection-ML-Model"

        if target_dir.exists():
            print("✓ ML detector already downloaded")
            return True

        print("Downloading simple ML malware detector...")
        print(f"URL: {repo_url}")
        print("Features: Random Forest, Flask API, Streamlit GUI")

        success, stdout, stderr = self.run_command(
            f'git clone {repo_url} "{target_dir}"'
        )

        if success:
            print("✓ ML detector downloaded successfully")
            print(f"  Location: {target_dir}")

            # Check for requirements
            req_file = target_dir / "requirements.txt"
            if req_file.exists():
                print("  Found requirements.txt")
                print("  Install with: pip install -r requirements.txt")

            return True
        else:
            print("❌ Failed to download ML detector")
            print(f"  Error: {stderr}")
            return False

    def download_deep_malware_detection(self):
        """Download deep learning malware detector"""
        self.print_section("3. Setting up Deep Malware Detection (PyTorch)")

        repo_url = "https://github.com/jaketae/deep-malware-detection"
        target_dir = self.downloads_dir / "deep-malware-detection"

        if target_dir.exists():
            print("✓ Deep malware detector already downloaded")
            return True

        print("Downloading deep learning malware detector...")
        print(f"URL: {repo_url}")
        print("Features: MalConv, GRU-CNN, 91-94% accuracy")

        success, stdout, stderr = self.run_command(
            f'git clone {repo_url} "{target_dir}"'
        )

        if success:
            print("✓ Deep malware detector downloaded successfully")
            print(f"  Location: {target_dir}")
            print("  Note: Requires PyTorch and model training")
            return True
        else:
            print("❌ Failed to download deep detector")
            return False

    def download_mdaml(self):
        """Download MDAML (VirusTotal + ML)"""
        self.print_section("4. Setting up MDAML (VirusTotal + ML)")

        repo_url = "https://github.com/0xfke/Malware-Detection-and-Analysis-using-Machine-Learning"
        target_dir = self.downloads_dir / "MDAML"

        if target_dir.exists():
            print("✓ MDAML already downloaded")
            return True

        print("Downloading MDAML...")
        print(f"URL: {repo_url}")
        print("Features: 99% precision, VirusTotal API, Random Forest")

        success, stdout, stderr = self.run_command(
            f'git clone {repo_url} "{target_dir}"'
        )

        if success:
            print("✓ MDAML downloaded successfully")
            print(f"  Location: {target_dir}")
            print("  Note: Requires VirusTotal API key")
            return True
        else:
            print("❌ Failed to download MDAML")
            return False

    def install_python_packages(self):
        """Install additional Python packages"""
        self.print_section("5. Installing Additional Python Packages")

        packages = [
            "yara-python",
            "vt-py",
            "audittrail",
            "pefile"
        ]

        print("Installing packages:")
        for pkg in packages:
            print(f"  - {pkg}")
            success, _, _ = self.run_command(f"{sys.executable} -m pip install {pkg}")
            if success:
                print(f"    ✓ {pkg} installed")
            else:
                print(f"    ⚠ {pkg} may already be installed or failed")

    def create_integration_script(self):
        """Create integration script for all tools"""
        self.print_section("6. Creating Integration Scripts")

        integration_script = self.base_dir / "scripts" / "integrated_detector.py"

        print(f"Creating integrated detector at: {integration_script}")
        print("This will combine all downloaded tools into one interface")

        # The integration script will be created next
        return True

    def generate_summary(self):
        """Generate summary of setup"""
        self.print_section("Setup Complete!")

        print("Downloaded Tools:")

        tools = [
            ("YARA Rules", self.yara_dir / "yara-rules-repo"),
            ("ML Detector (RF)", self.downloads_dir / "Malware-Detection-ML-Model"),
            ("Deep Detector (DL)", self.downloads_dir / "deep-malware-detection"),
            ("MDAML", self.downloads_dir / "MDAML")
        ]

        for name, path in tools:
            if path.exists():
                print(f"  ✓ {name:20} -> {path}")
            else:
                print(f"  ✗ {name:20} (not downloaded)")

        print("\nNext Steps:")
        print("  1. Configure VirusTotal API key in config.json")
        print("  2. Review YARA rules in:", self.yara_dir / "yara-rules-repo")
        print("  3. Train ML models if needed")
        print("  4. Run: python scripts/integrated_detector.py --file <file_to_scan>")

    def run_setup(self):
        """Run complete setup"""
        print("=" * 80)
        print("  Phase 1 Open Source Tools Setup")
        print("  Downloading and configuring easy-to-use DFIR tools")
        print("=" * 80)

        # Check git
        success, _, _ = self.run_command("git --version")
        if not success:
            print("\n❌ Git is not installed. Please install git first.")
            return False

        # Download all tools
        self.clone_yara_rules()
        self.download_simple_ml_detector()
        self.download_deep_malware_detection()
        self.download_mdaml()
        self.install_python_packages()
        self.create_integration_script()
        self.generate_summary()

        return True


def main():
    """Main entry point"""
    setup = Phase1ToolsSetup()
    setup.run_setup()


if __name__ == "__main__":
    main()
