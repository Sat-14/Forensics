#!/usr/bin/env python3
"""
GenDFIR - Rule-Based AI Filter (R-BAI)
Pre-filters logs to remove noise before LLM analysis
Reference: "Advancing Cyber Incident Timeline Analysis Through Rule-Based AI"
"""

import json
import logging
import re
from typing import List, Dict, Set, Optional
from pathlib import Path
from datetime import datetime

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class RuleBasedFilter:
    """
    Rule-based pre-filtering to reduce log volume before LLM analysis
    Discards benign/noisy events using static rules
    """

    def __init__(self, config_path: Optional[str] = None):
        """
        Initialize rule-based filter

        Args:
            config_path: Path to filter configuration JSON
        """
        self.whitelist_ips: Set[str] = set()
        self.whitelist_processes: Set[str] = set()
        self.whitelist_files: Set[str] = set()
        self.whitelist_domains: Set[str] = set()

        self.blacklist_ips: Set[str] = set()
        self.blacklist_domains: Set[str] = set()
        self.blacklist_processes: Set[str] = set()

        self.suspicious_keywords: List[str] = []
        self.high_frequency_threshold: int = 100  # Drop events occurring > N times

        # Load configuration
        if config_path and Path(config_path).exists():
            self.load_config(config_path)
        else:
            self._load_default_rules()

    def _load_default_rules(self) -> None:
        """Load default filtering rules"""
        # Whitelist: Known benign IPs/domains
        self.whitelist_ips = {
            '127.0.0.1',
            '::1',
            '0.0.0.0'
        }

        self.whitelist_domains = {
            'microsoft.com',
            'windows.com',
            'windowsupdate.com',
            'google.com',
            'mozilla.org'
        }

        # Whitelist: Common benign processes
        self.whitelist_processes = {
            'svchost.exe',
            'explorer.exe',
            'System',
            'Registry',
            'csrss.exe',
            'smss.exe',
            'services.exe',
            'lsass.exe',
            'winlogon.exe',
            'dwm.exe',
            'taskhost.exe',
            'conhost.exe',
            'RuntimeBroker.exe',
            'SearchIndexer.exe'
        }

        # Whitelist: Common system paths
        self.whitelist_files = {
            'C:\\Windows\\System32',
            'C:\\Windows\\SysWOW64',
            'C:\\Program Files',
            'C:\\Program Files (x86)',
            '/usr/bin',
            '/usr/sbin',
            '/bin',
            '/sbin',
            '/lib',
            '/lib64'
        }

        # Suspicious keywords (keep these events)
        self.suspicious_keywords = [
            'powershell',
            'cmd.exe',
            'wscript',
            'cscript',
            'mshta',
            'regsvr32',
            'rundll32',
            'certutil',
            'bitsadmin',
            'psexec',
            'mimikatz',
            'netcat',
            'nc.exe',
            'wget',
            'curl',
            'invoke-',
            'downloadstring',
            'iex',
            'encoded',
            '-nop',
            '-w hidden',
            'bypass',
            'base64'
        ]

        logger.info("Loaded default filtering rules")

    def load_config(self, config_path: str) -> None:
        """Load filter configuration from JSON"""
        try:
            with open(config_path, 'r') as f:
                config = json.load(f)

            self.whitelist_ips = set(config.get('whitelist_ips', []))
            self.whitelist_processes = set(config.get('whitelist_processes', []))
            self.whitelist_files = set(config.get('whitelist_files', []))
            self.whitelist_domains = set(config.get('whitelist_domains', []))

            self.blacklist_ips = set(config.get('blacklist_ips', []))
            self.blacklist_domains = set(config.get('blacklist_domains', []))
            self.blacklist_processes = set(config.get('blacklist_processes', []))

            self.suspicious_keywords = config.get('suspicious_keywords', [])
            self.high_frequency_threshold = config.get('high_frequency_threshold', 100)

            logger.info(f"Loaded filter config from {config_path}")
        except Exception as e:
            logger.warning(f"Failed to load config: {e}. Using defaults.")
            self._load_default_rules()

    def filter_logs(self, logs: List[Dict]) -> List[Dict]:
        """
        Filter logs to remove noise

        Args:
            logs: List of log entries

        Returns:
            Filtered list of logs
        """
        logger.info(f"Filtering {len(logs)} log entries...")

        filtered = []
        stats = {
            'total': len(logs),
            'whitelisted': 0,
            'blacklisted': 0,
            'suspicious': 0,
            'high_frequency': 0,
            'kept': 0
        }

        # Count event frequencies
        event_frequencies = self._count_frequencies(logs)

        for log in logs:
            decision = self._evaluate_log(log, event_frequencies)

            if decision == 'KEEP':
                filtered.append(log)
                stats['kept'] += 1
                if self._has_suspicious_keyword(log):
                    stats['suspicious'] += 1
            elif decision == 'WHITELIST':
                stats['whitelisted'] += 1
            elif decision == 'BLACKLIST':
                filtered.append(log)
                stats['kept'] += 1
                stats['blacklisted'] += 1
            elif decision == 'HIGH_FREQUENCY':
                stats['high_frequency'] += 1

        logger.info(f"Filter results: {stats}")
        return filtered

    def _evaluate_log(self, log: Dict, event_frequencies: Dict) -> str:
        """
        Evaluate single log entry

        Returns:
            'KEEP', 'WHITELIST', 'BLACKLIST', or 'HIGH_FREQUENCY'
        """
        # Check blacklist first (highest priority)
        if self._is_blacklisted(log):
            return 'BLACKLIST'

        # Check for suspicious keywords (keep suspicious events)
        if self._has_suspicious_keyword(log):
            return 'KEEP'

        # Check whitelist (drop benign events)
        if self._is_whitelisted(log):
            return 'WHITELIST'

        # Check high frequency (drop repetitive events)
        if self._is_high_frequency(log, event_frequencies):
            return 'HIGH_FREQUENCY'

        # Default: keep
        return 'KEEP'

    def _is_whitelisted(self, log: Dict) -> bool:
        """Check if log matches whitelist rules"""
        # Check IP whitelist
        for field in ['SourceIp', 'DestinationIp', 'src_ip', 'dest_ip', 'ip']:
            if field in log:
                ip = log[field]
                if ip in self.whitelist_ips:
                    return True

        # Check domain whitelist
        for field in ['Domain', 'domain', 'hostname']:
            if field in log:
                domain = log[field]
                if any(whitelist in domain for whitelist in self.whitelist_domains):
                    return True

        # Check process whitelist
        for field in ['Image', 'ProcessName', 'process', 'exe', 'comm']:
            if field in log:
                process = log[field]
                process_name = Path(process).name if process else ''
                if process_name in self.whitelist_processes:
                    return True

        # Check file path whitelist
        for field in ['TargetFilename', 'file_path', 'path', 'name']:
            if field in log:
                file_path = log[field]
                if any(file_path.startswith(whitelist) for whitelist in self.whitelist_files):
                    return True

        return False

    def _is_blacklisted(self, log: Dict) -> bool:
        """Check if log matches blacklist rules"""
        # Check IP blacklist
        for field in ['SourceIp', 'DestinationIp', 'src_ip', 'dest_ip', 'ip']:
            if field in log:
                ip = log[field]
                if ip in self.blacklist_ips:
                    return True

        # Check domain blacklist
        for field in ['Domain', 'domain', 'hostname']:
            if field in log:
                domain = log[field]
                if any(blacklist in domain for blacklist in self.blacklist_domains):
                    return True

        # Check process blacklist
        for field in ['Image', 'ProcessName', 'process', 'exe']:
            if field in log:
                process = log[field]
                process_name = Path(process).name if process else ''
                if process_name in self.blacklist_processes:
                    return True

        return False

    def _has_suspicious_keyword(self, log: Dict) -> bool:
        """Check if log contains suspicious keywords"""
        # Convert log to string for searching
        log_str = json.dumps(log).lower()

        for keyword in self.suspicious_keywords:
            if keyword.lower() in log_str:
                return True

        return False

    def _count_frequencies(self, logs: List[Dict]) -> Dict:
        """Count frequency of each event signature"""
        frequencies = {}

        for log in logs:
            signature = self._generate_signature(log)
            frequencies[signature] = frequencies.get(signature, 0) + 1

        return frequencies

    def _generate_signature(self, log: Dict) -> str:
        """Generate signature for log entry (for frequency counting)"""
        # Use key fields to create signature
        key_fields = ['EventID', 'event_id', 'type', 'Image', 'ProcessName']
        signature_parts = []

        for field in key_fields:
            if field in log:
                signature_parts.append(str(log[field]))

        return '|'.join(signature_parts) if signature_parts else str(hash(json.dumps(log, sort_keys=True)))

    def _is_high_frequency(self, log: Dict, frequencies: Dict) -> bool:
        """Check if event occurs too frequently (likely noise)"""
        signature = self._generate_signature(log)
        frequency = frequencies.get(signature, 0)

        return frequency > self.high_frequency_threshold

    def add_whitelist_rule(self, rule_type: str, value: str) -> None:
        """Add whitelist rule dynamically"""
        if rule_type == 'ip':
            self.whitelist_ips.add(value)
        elif rule_type == 'process':
            self.whitelist_processes.add(value)
        elif rule_type == 'file':
            self.whitelist_files.add(value)
        elif rule_type == 'domain':
            self.whitelist_domains.add(value)

    def add_blacklist_rule(self, rule_type: str, value: str) -> None:
        """Add blacklist rule dynamically"""
        if rule_type == 'ip':
            self.blacklist_ips.add(value)
        elif rule_type == 'process':
            self.blacklist_processes.add(value)
        elif rule_type == 'domain':
            self.blacklist_domains.add(value)

    def export_config(self, output_path: str) -> None:
        """Export current configuration to JSON"""
        config = {
            'whitelist_ips': list(self.whitelist_ips),
            'whitelist_processes': list(self.whitelist_processes),
            'whitelist_files': list(self.whitelist_files),
            'whitelist_domains': list(self.whitelist_domains),
            'blacklist_ips': list(self.blacklist_ips),
            'blacklist_domains': list(self.blacklist_domains),
            'blacklist_processes': list(self.blacklist_processes),
            'suspicious_keywords': self.suspicious_keywords,
            'high_frequency_threshold': self.high_frequency_threshold
        }

        with open(output_path, 'w') as f:
            json.dump(config, f, indent=2)

        logger.info(f"Config exported to {output_path}")


if __name__ == '__main__':
    # Example usage
    print("Testing Rule-Based Filter...")

    # Sample logs
    sample_logs = [
        {
            'EventID': 1,
            'Image': 'C:\\Windows\\System32\\svchost.exe',
            'SourceIp': '127.0.0.1'
        },
        {
            'EventID': 1,
            'Image': 'C:\\Users\\Public\\malware.exe',
            'CommandLine': 'powershell -enc base64payload'
        },
        {
            'EventID': 3,
            'DestinationIp': '192.168.1.100',
            'ProcessName': 'cmd.exe'
        }
    ] * 10  # Repeat to test frequency filtering

    # Initialize filter
    filter_engine = RuleBasedFilter()

    # Filter logs
    filtered = filter_engine.filter_logs(sample_logs)

    print(f"\nOriginal logs: {len(sample_logs)}")
    print(f"Filtered logs: {len(filtered)}")
