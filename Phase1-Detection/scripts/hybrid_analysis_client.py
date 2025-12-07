#!/usr/bin/env python3
"""
Hybrid Analysis API Client for ZIWIZ
Real cloud-based malware sandbox analysis integration
API Documentation: https://hybrid-analysis.com/docs/api/v2
"""

import requests
import time
import hashlib
import logging
from typing import Dict, Optional, List
from pathlib import Path

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class HybridAnalysisClient:
    """
    Client for Hybrid Analysis (Falcon Sandbox) API v2
    Provides cloud-based dynamic malware analysis
    """

    BASE_URL = "https://hybrid-analysis.com/api/v2"

    # Environment IDs
    ENVIRONMENTS = {
        'win7_32': 100,
        'win7_32_hwp': 110,
        'win7_64': 120,
        'win10_64': 160,
        'android': 200,
        'linux_64': 300
    }

    def __init__(self, api_key: str, default_environment: str = 'win10_64'):
        """
        Initialize Hybrid Analysis client

        Args:
            api_key: API key from https://hybrid-analysis.com profile
            default_environment: Default analysis environment
        """
        self.api_key = api_key
        self.default_env_id = self.ENVIRONMENTS.get(default_environment, 160)
        self.headers = {
            'api-key': api_key,
            'User-Agent': 'ZIWIZ Malware Scanner v1.0',
            'Accept': 'application/json'
        }

    def _make_request(self, method: str, endpoint: str, **kwargs) -> Optional[Dict]:
        """Make HTTP request to API with error handling"""
        url = f"{self.BASE_URL}{endpoint}"

        try:
            response = requests.request(
                method=method,
                url=url,
                headers=self.headers,
                timeout=30,
                **kwargs
            )

            # Check rate limiting
            if response.status_code == 429:
                logger.warning("Rate limit exceeded. Waiting 60 seconds...")
                time.sleep(60)
                return self._make_request(method, endpoint, **kwargs)

            response.raise_for_status()
            return response.json()

        except requests.exceptions.HTTPError as e:
            if e.response.status_code == 401:
                logger.error("Invalid API key")
            elif e.response.status_code == 403:
                logger.error("API quota exceeded or forbidden")
            elif e.response.status_code == 404:
                logger.error(f"Endpoint not found: {endpoint}")
            else:
                logger.error(f"HTTP error {e.response.status_code}: {e.response.text}")
            return None

        except requests.exceptions.RequestException as e:
            logger.error(f"Request failed: {e}")
            return None

    def search_hash(self, file_hash: str) -> Optional[List[Dict]]:
        """
        Search for existing analysis by file hash

        Args:
            file_hash: MD5, SHA1, or SHA256 hash

        Returns:
            List of existing analysis reports or None
        """
        logger.info(f"Searching Hybrid Analysis for hash: {file_hash}")

        params = {'hash': file_hash}
        result = self._make_request('GET', '/search/hash', params=params)

        if result and isinstance(result, list) and len(result) > 0:
            logger.info(f"Found {len(result)} existing report(s)")
            return result

        logger.info("No existing reports found")
        return None

    def submit_file(
        self,
        file_path: str,
        environment_id: Optional[int] = None,
        comment: Optional[str] = None
    ) -> Optional[Dict]:
        """
        Submit file for analysis

        Args:
            file_path: Path to file
            environment_id: Environment ID (default: win10_64)
            comment: Optional comment

        Returns:
            Submission result with job_id or None
        """
        if environment_id is None:
            environment_id = self.default_env_id

        file_path = Path(file_path)
        if not file_path.exists():
            logger.error(f"File not found: {file_path}")
            return None

        # Check file size (API limit: 100MB)
        file_size = file_path.stat().st_size
        if file_size > 100 * 1024 * 1024:
            logger.error(f"File too large: {file_size / 1024 / 1024:.2f}MB (max 100MB)")
            return None

        logger.info(f"Submitting {file_path.name} to Hybrid Analysis (env: {environment_id})")

        try:
            with open(file_path, 'rb') as f:
                files = {'file': (file_path.name, f, 'application/octet-stream')}
                data = {'environment_id': environment_id}

                if comment:
                    data['comment'] = comment

                result = self._make_request(
                    'POST',
                    '/submit/file',
                    files=files,
                    data=data
                )

                if result and 'job_id' in result:
                    logger.info(f"File submitted successfully. Job ID: {result['job_id']}")
                    return result
                else:
                    logger.error("Submission failed - no job_id returned")
                    return None

        except Exception as e:
            logger.error(f"Failed to submit file: {e}")
            return None

    def get_report_state(self, job_id: str) -> Optional[str]:
        """
        Check submission state

        Args:
            job_id: Job ID from submission

        Returns:
            State: IN_QUEUE, IN_PROGRESS, SUCCESS, ERROR
        """
        result = self._make_request('GET', f'/report/{job_id}/state')

        if result and 'state' in result:
            return result['state']

        return None

    def get_report_summary(self, job_id: str) -> Optional[Dict]:
        """
        Get complete analysis report

        Args:
            job_id: Job ID from submission

        Returns:
            Full analysis report or None
        """
        logger.info(f"Fetching report for job {job_id}")

        result = self._make_request('GET', f'/report/{job_id}/summary')

        if result:
            logger.info("Report retrieved successfully")
            return result

        return None

    def wait_for_report(
        self,
        job_id: str,
        max_wait_seconds: int = 600,
        poll_interval: int = 30
    ) -> Optional[Dict]:
        """
        Wait for analysis to complete and return report

        Args:
            job_id: Job ID from submission
            max_wait_seconds: Maximum time to wait
            poll_interval: Seconds between polls

        Returns:
            Full report or None if timeout/error
        """
        logger.info(f"Waiting for analysis to complete (max {max_wait_seconds}s)...")

        start_time = time.time()

        while (time.time() - start_time) < max_wait_seconds:
            state = self.get_report_state(job_id)

            if state == 'SUCCESS':
                logger.info("Analysis complete!")
                return self.get_report_summary(job_id)

            elif state == 'ERROR':
                logger.error("Analysis failed")
                return None

            elif state in ['IN_QUEUE', 'IN_PROGRESS']:
                logger.info(f"Status: {state}, waiting {poll_interval}s...")
                time.sleep(poll_interval)

            else:
                logger.warning(f"Unknown state: {state}")
                time.sleep(poll_interval)

        logger.error(f"Timeout after {max_wait_seconds}s")
        return None

    def analyze_file(
        self,
        file_path: str,
        environment_id: Optional[int] = None,
        check_existing: bool = True,
        wait_for_result: bool = True,
        max_wait: int = 600
    ) -> Optional[Dict]:
        """
        Complete file analysis workflow

        Args:
            file_path: Path to file
            environment_id: Analysis environment
            check_existing: Check for existing reports by hash
            wait_for_result: Wait for analysis to complete
            max_wait: Maximum wait time in seconds

        Returns:
            Analysis report or None
        """
        file_path = Path(file_path)

        # Calculate file hash
        with open(file_path, 'rb') as f:
            sha256 = hashlib.sha256(f.read()).hexdigest()

        # Check for existing report
        if check_existing:
            existing = self.search_hash(sha256)
            if existing and len(existing) > 0:
                logger.info("Using existing analysis report")
                # Return most recent report
                return existing[0]

        # Submit new analysis
        submission = self.submit_file(file_path, environment_id)

        if not submission or 'job_id' not in submission:
            return None

        job_id = submission['job_id']

        # Wait for result if requested
        if wait_for_result:
            return self.wait_for_report(job_id, max_wait_seconds=max_wait)
        else:
            return {'job_id': job_id, 'state': 'SUBMITTED'}

    def parse_report_for_ziwiz(self, report: Dict) -> Dict:
        """
        Parse Hybrid Analysis report into ZIWIZ format

        Args:
            report: Raw Hybrid Analysis report

        Returns:
            Parsed report for ZIWIZ integration
        """
        if not report:
            return {
                'status': 'error',
                'error': 'No report data'
            }

        # Extract key information
        verdict = report.get('verdict', 'unknown')
        threat_score = report.get('threat_score', 0)
        threat_level = report.get('threat_level', 0)

        # Map verdict to malicious flag
        is_malicious = verdict in ['malicious', 'suspicious']

        # Extract MITRE ATT&CK techniques
        mitre_techniques = []
        for attack in report.get('mitre_attcks', []):
            mitre_techniques.append({
                'id': attack.get('attck_id', ''),
                'technique': attack.get('technique', ''),
                'tactic': attack.get('tactic', ''),
                'malicious_count': attack.get('malicious_identifiers_count', 0),
                'suspicious_count': attack.get('suspicious_identifiers_count', 0)
            })

        # Extract IOCs
        domains = report.get('domains', [])
        hosts = report.get('hosts', [])
        compromised_hosts = report.get('compromised_hosts', [])

        # Extract behavioral signatures
        signatures = []
        for sig in report.get('signatures', []):
            signatures.append({
                'name': sig.get('name', ''),
                'threat_level': sig.get('threat_level', 0),
                'category': sig.get('category', ''),
                'description': sig.get('description', '')
            })

        # Extract process information
        processes = []
        for proc in report.get('processes', []):
            processes.append({
                'name': proc.get('name', ''),
                'normalized_path': proc.get('normalized_path', ''),
                'command_line': proc.get('command_line', ''),
                'pid': proc.get('pid', 0)
            })

        # Compile result
        result = {
            'status': 'completed',
            'scanner': 'Hybrid Analysis (Cloud Sandbox)',
            'verdict': verdict,
            'is_malicious': is_malicious,
            'threat_score': threat_score,  # 0-100
            'threat_level': threat_level,  # 0=no threat, 1=suspicious, 2=malicious
            'av_detect': report.get('av_detect', 0),
            'vx_family': report.get('vx_family', ''),
            'classification_tags': report.get('classification_tags', []),
            'mitre_techniques': mitre_techniques,
            'signatures': signatures,
            'processes': processes,
            'network': {
                'domains': domains,
                'hosts': hosts,
                'compromised_hosts': compromised_hosts,
                'total_connections': report.get('total_network_connections', 0)
            },
            'file_metadata': {
                'type': report.get('type', ''),
                'size': report.get('size', 0),
                'md5': report.get('md5', ''),
                'sha1': report.get('sha1', ''),
                'sha256': report.get('sha256', ''),
                'ssdeep': report.get('ssdeep', ''),
                'imphash': report.get('imphash', '')
            },
            'analysis_time': report.get('analysis_start_time', ''),
            'environment': report.get('environment_description', ''),
            'job_id': report.get('job_id', ''),
            'report_url': f"https://hybrid-analysis.com/sample/{report.get('sha256', '')}"
        }

        return result


if __name__ == '__main__':
    # Example usage
    import sys

    if len(sys.argv) < 3:
        print("Usage: python hybrid_analysis_client.py <api_key> <file_path>")
        sys.exit(1)

    api_key = sys.argv[1]
    file_path = sys.argv[2]

    client = HybridAnalysisClient(api_key)

    print(f"\n[*] Analyzing {file_path} with Hybrid Analysis...")
    report = client.analyze_file(file_path, wait_for_result=True)

    if report:
        parsed = client.parse_report_for_ziwiz(report)
        print(f"\n[+] Analysis complete!")
        print(f"    Verdict: {parsed['verdict']}")
        print(f"    Threat Score: {parsed['threat_score']}/100")
        print(f"    AV Detections: {parsed['av_detect']}")
        print(f"    MITRE Techniques: {len(parsed['mitre_techniques'])}")
        print(f"    Signatures: {len(parsed['signatures'])}")
        print(f"    Report URL: {parsed['report_url']}")
    else:
        print("\n[-] Analysis failed")
