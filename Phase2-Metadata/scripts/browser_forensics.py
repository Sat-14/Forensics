#!/usr/bin/env python3
"""
Browser Forensics Module
========================
Extracts browser artifacts (Chrome/Chromium) for forensic analysis.
Integrates with Hindsight for comprehensive artifact extraction.

Extracts:
  - Browsing history with timestamps
  - Downloads with referrer URLs
  - Cookies and session data
  - Cache records
  - Bookmarks and autofill data

Usage:
  python browser_forensics.py --profile "C:\\Users\\username\\AppData\\Local\\Google\\Chrome\\User Data\\Default"
  python browser_forensics.py --auto-detect --browser chrome
  python browser_forensics.py --all-profiles --format json --output results.json
"""

import os
import sys
import json
import sqlite3
import argparse
import platform
import shutil
from pathlib import Path
from typing import Dict, List, Optional
from datetime import datetime, timedelta
from urllib.parse import urlparse


class BrowserForensics:
    """Extract forensic artifacts from Chrome/Chromium browsers"""

    # Chrome epoch: January 1, 1601 UTC
    CHROME_EPOCH = datetime(1601, 1, 1)

    # Common browser profile locations
    BROWSER_PATHS = {
        'Windows': {
            'chrome': os.path.expandvars(r'%LOCALAPPDATA%\Google\Chrome\User Data'),
            'edge': os.path.expandvars(r'%LOCALAPPDATA%\Microsoft\Edge\User Data'),
            'brave': os.path.expandvars(r'%LOCALAPPDATA%\BraveSoftware\Brave-Browser\User Data'),
            'chromium': os.path.expandvars(r'%LOCALAPPDATA%\Chromium\User Data')
        },
        'Linux': {
            'chrome': os.path.expanduser('~/.config/google-chrome'),
            'chromium': os.path.expanduser('~/.config/chromium'),
            'brave': os.path.expanduser('~/.config/BraveSoftware/Brave-Browser')
        },
        'Darwin': {  # macOS
            'chrome': os.path.expanduser('~/Library/Application Support/Google/Chrome'),
            'edge': os.path.expanduser('~/Library/Application Support/Microsoft Edge'),
            'brave': os.path.expanduser('~/Library/Application Support/BraveSoftware/Brave-Browser'),
            'chromium': os.path.expanduser('~/Library/Application Support/Chromium')
        }
    }

    def __init__(self, temp_dir: str = None):
        self.platform = platform.system()
        self.temp_dir = temp_dir or os.path.join(os.getcwd(), '.browser_forensics_temp')
        os.makedirs(self.temp_dir, exist_ok=True)

    def chrome_timestamp_to_datetime(self, chrome_timestamp: int) -> Optional[str]:
        """
        Convert Chrome timestamp to ISO datetime string
        Chrome timestamp = microseconds since January 1, 1601 UTC
        """
        try:
            if chrome_timestamp == 0:
                return None

            # Convert microseconds to seconds
            timestamp_seconds = chrome_timestamp / 1_000_000

            # Calculate datetime
            dt = self.CHROME_EPOCH + timedelta(seconds=timestamp_seconds)
            return dt.isoformat() + 'Z'
        except:
            return None

    def detect_browser_profiles(self, browser: str = 'chrome') -> List[str]:
        """
        Auto-detect browser profile directories

        Args:
            browser: Browser name (chrome, edge, brave, chromium)

        Returns:
            List of profile directories
        """
        profiles = []

        browser_paths = self.BROWSER_PATHS.get(self.platform, {})
        base_path = browser_paths.get(browser.lower())

        if not base_path or not os.path.exists(base_path):
            return profiles

        # Check for Default profile
        default_profile = os.path.join(base_path, 'Default')
        if os.path.exists(default_profile):
            profiles.append(default_profile)

        # Check for Profile 1, Profile 2, etc.
        for entry in os.listdir(base_path):
            profile_path = os.path.join(base_path, entry)
            if os.path.isdir(profile_path) and entry.startswith('Profile '):
                profiles.append(profile_path)

        return profiles

    def copy_sqlite_db(self, db_path: str) -> str:
        """
        Create a copy of SQLite database to avoid file locks

        Returns:
            Path to temporary copy
        """
        if not os.path.exists(db_path):
            raise FileNotFoundError(f"Database not found: {db_path}")

        temp_db = os.path.join(self.temp_dir, f"{Path(db_path).name}_{os.getpid()}")
        shutil.copy2(db_path, temp_db)
        return temp_db

    def extract_history(self, profile_path: str) -> List[Dict]:
        """
        Extract browsing history from Chrome History database

        Returns:
            List of history entries with URL, title, visit_count, last_visit_time
        """
        history_db = os.path.join(profile_path, 'History')

        if not os.path.exists(history_db):
            return []

        results = []
        temp_db = None

        try:
            temp_db = self.copy_sqlite_db(history_db)
            conn = sqlite3.connect(temp_db)
            cursor = conn.cursor()

            query = """
                SELECT
                    urls.url,
                    urls.title,
                    urls.visit_count,
                    urls.typed_count,
                    urls.last_visit_time,
                    urls.hidden
                FROM urls
                ORDER BY last_visit_time DESC
            """

            cursor.execute(query)

            for row in cursor.fetchall():
                url, title, visit_count, typed_count, last_visit, hidden = row

                results.append({
                    'url': url,
                    'title': title or '',
                    'visit_count': visit_count,
                    'typed_count': typed_count,
                    'last_visit_time': self.chrome_timestamp_to_datetime(last_visit),
                    'hidden': bool(hidden),
                    'domain': urlparse(url).netloc if url else ''
                })

            conn.close()

        except Exception as e:
            print(f"Error extracting history: {e}", file=sys.stderr)

        finally:
            if temp_db and os.path.exists(temp_db):
                os.remove(temp_db)

        return results

    def extract_downloads(self, profile_path: str) -> List[Dict]:
        """
        Extract download history from Chrome History database

        Returns:
            List of downloads with URL, path, referrer, start_time, end_time
        """
        history_db = os.path.join(profile_path, 'History')

        if not os.path.exists(history_db):
            return []

        results = []
        temp_db = None

        try:
            temp_db = self.copy_sqlite_db(history_db)
            conn = sqlite3.connect(temp_db)
            cursor = conn.cursor()

            query = """
                SELECT
                    downloads.id,
                    downloads.current_path,
                    downloads.target_path,
                    downloads.start_time,
                    downloads.end_time,
                    downloads.received_bytes,
                    downloads.total_bytes,
                    downloads.state,
                    downloads.danger_type,
                    downloads.opened,
                    downloads_url_chains.url,
                    downloads.referrer
                FROM downloads
                LEFT JOIN downloads_url_chains ON downloads.id = downloads_url_chains.id
                ORDER BY start_time DESC
            """

            cursor.execute(query)

            for row in cursor.fetchall():
                (download_id, current_path, target_path, start_time, end_time,
                 received_bytes, total_bytes, state, danger_type, opened,
                 url, referrer) = row

                results.append({
                    'download_id': download_id,
                    'url': url or '',
                    'referrer': referrer or '',
                    'target_path': target_path or '',
                    'current_path': current_path or '',
                    'file_name': os.path.basename(target_path) if target_path else '',
                    'start_time': self.chrome_timestamp_to_datetime(start_time),
                    'end_time': self.chrome_timestamp_to_datetime(end_time),
                    'received_bytes': received_bytes,
                    'total_bytes': total_bytes,
                    'state': state,  # 0=in progress, 1=complete, 2=cancelled, 3=interrupted
                    'danger_type': danger_type,  # 0=safe, 1=dangerous, 2=uncommon, etc.
                    'opened': bool(opened),
                    'domain': urlparse(url).netloc if url else ''
                })

            conn.close()

        except Exception as e:
            print(f"Error extracting downloads: {e}", file=sys.stderr)

        finally:
            if temp_db and os.path.exists(temp_db):
                os.remove(temp_db)

        return results

    def extract_cookies(self, profile_path: str) -> List[Dict]:
        """
        Extract cookies from Chrome Cookies database

        Returns:
            List of cookies with host, name, value, creation, expiry
        """
        cookies_db = os.path.join(profile_path, 'Network', 'Cookies')

        # Alternative location for older Chrome versions
        if not os.path.exists(cookies_db):
            cookies_db = os.path.join(profile_path, 'Cookies')

        if not os.path.exists(cookies_db):
            return []

        results = []
        temp_db = None

        try:
            temp_db = self.copy_sqlite_db(cookies_db)
            conn = sqlite3.connect(temp_db)
            cursor = conn.cursor()

            query = """
                SELECT
                    host_key,
                    name,
                    value,
                    path,
                    creation_utc,
                    expires_utc,
                    is_secure,
                    is_httponly,
                    last_access_utc,
                    has_expires,
                    is_persistent
                FROM cookies
                ORDER BY last_access_utc DESC
            """

            cursor.execute(query)

            for row in cursor.fetchall():
                (host_key, name, value, path, creation, expires,
                 is_secure, is_httponly, last_access, has_expires, is_persistent) = row

                # Note: Cookie values may be encrypted on Windows (DPAPI)
                # Full decryption would require DPAPI integration

                results.append({
                    'host_key': host_key,
                    'name': name,
                    'value_encrypted': bool(value and value.startswith(b'v10') if isinstance(value, bytes) else False),
                    'path': path,
                    'creation_time': self.chrome_timestamp_to_datetime(creation),
                    'expires_time': self.chrome_timestamp_to_datetime(expires),
                    'last_access_time': self.chrome_timestamp_to_datetime(last_access),
                    'is_secure': bool(is_secure),
                    'is_httponly': bool(is_httponly),
                    'is_persistent': bool(is_persistent)
                })

            conn.close()

        except Exception as e:
            print(f"Error extracting cookies: {e}", file=sys.stderr)

        finally:
            if temp_db and os.path.exists(temp_db):
                os.remove(temp_db)

        return results

    def extract_autofill(self, profile_path: str) -> Dict:
        """
        Extract autofill data from Chrome Web Data database

        Returns:
            Dict with autofill entries and profiles
        """
        webdata_db = os.path.join(profile_path, 'Web Data')

        if not os.path.exists(webdata_db):
            return {'autofill': [], 'profiles': []}

        results = {'autofill': [], 'profiles': []}
        temp_db = None

        try:
            temp_db = self.copy_sqlite_db(webdata_db)
            conn = sqlite3.connect(temp_db)
            cursor = conn.cursor()

            # Extract autofill entries
            cursor.execute("""
                SELECT name, value, count, date_created, date_last_used
                FROM autofill
                ORDER BY date_last_used DESC
            """)

            for row in cursor.fetchall():
                name, value, count, created, last_used = row
                results['autofill'].append({
                    'name': name,
                    'value': value,
                    'count': count,
                    'date_created': self.chrome_timestamp_to_datetime(created),
                    'date_last_used': self.chrome_timestamp_to_datetime(last_used)
                })

            # Extract autofill profiles (addresses, names, etc.)
            cursor.execute("""
                SELECT
                    guid, company_name, street_address, city, state,
                    zipcode, country_code, date_modified, use_count
                FROM autofill_profiles
                ORDER BY use_count DESC
            """)

            for row in cursor.fetchall():
                results['profiles'].append({
                    'guid': row[0],
                    'company_name': row[1] or '',
                    'street_address': row[2] or '',
                    'city': row[3] or '',
                    'state': row[4] or '',
                    'zipcode': row[5] or '',
                    'country_code': row[6] or '',
                    'date_modified': self.chrome_timestamp_to_datetime(row[7]),
                    'use_count': row[8]
                })

            conn.close()

        except Exception as e:
            print(f"Error extracting autofill: {e}", file=sys.stderr)

        finally:
            if temp_db and os.path.exists(temp_db):
                os.remove(temp_db)

        return results

    def analyze_profile(self, profile_path: str, extract_all: bool = True) -> Dict:
        """
        Perform comprehensive analysis of a browser profile

        Args:
            profile_path: Path to browser profile directory
            extract_all: Extract all artifact types

        Returns:
            Dict containing all extracted artifacts
        """
        results = {
            'profile_path': profile_path,
            'profile_name': os.path.basename(profile_path),
            'analysis_timestamp': datetime.utcnow().isoformat() + 'Z',
            'platform': self.platform
        }

        if extract_all:
            print(f"Extracting browsing history...", file=sys.stderr)
            results['history'] = self.extract_history(profile_path)
            results['history_count'] = len(results['history'])

            print(f"Extracting download history...", file=sys.stderr)
            results['downloads'] = self.extract_downloads(profile_path)
            results['downloads_count'] = len(results['downloads'])

            print(f"Extracting cookies...", file=sys.stderr)
            results['cookies'] = self.extract_cookies(profile_path)
            results['cookies_count'] = len(results['cookies'])

            print(f"Extracting autofill data...", file=sys.stderr)
            results['autofill'] = self.extract_autofill(profile_path)
            results['autofill_count'] = len(results['autofill']['autofill'])

        return results

    def assess_risk(self, analysis: Dict) -> Dict:
        """
        Assess security risk based on browser artifacts

        Returns:
            Dict with risk_level, risk_score, indicators
        """
        risk_score = 0
        indicators = []

        # Check downloads for suspicious patterns
        downloads = analysis.get('downloads', [])
        suspicious_extensions = ['.exe', '.dll', '.scr', '.bat', '.cmd', '.vbs', '.ps1', '.jar']

        for download in downloads:
            file_name = download.get('file_name', '').lower()
            url = download.get('url', '').lower()
            danger_type = download.get('danger_type', 0)

            if any(file_name.endswith(ext) for ext in suspicious_extensions):
                risk_score += 5
                indicators.append(f"Downloaded executable: {download.get('file_name')}")

            if danger_type > 0:
                risk_score += 10
                indicators.append(f"Chrome flagged download as dangerous: {download.get('file_name')}")

            if any(keyword in url for keyword in ['malware', 'crack', 'keygen', 'hack']):
                risk_score += 15
                indicators.append(f"Suspicious download URL: {url[:100]}")

        # Check history for suspicious domains
        history = analysis.get('history', [])
        suspicious_patterns = ['malware', 'exploit', 'phishing', 'scam']

        for entry in history[:100]:  # Check recent 100
            url = entry.get('url', '').lower()
            if any(pattern in url for pattern in suspicious_patterns):
                risk_score += 5
                indicators.append(f"Visited suspicious URL: {entry.get('domain')}")

        # Determine risk level
        if risk_score >= 50:
            risk_level = 'high'
        elif risk_score >= 20:
            risk_level = 'medium'
        else:
            risk_level = 'low'

        return {
            'risk_level': risk_level,
            'risk_score': min(risk_score, 100),
            'indicators': indicators[:10]  # Top 10 indicators
        }

    def cleanup(self):
        """Remove temporary files"""
        if os.path.exists(self.temp_dir):
            shutil.rmtree(self.temp_dir, ignore_errors=True)


def main():
    parser = argparse.ArgumentParser(
        description='Extract browser forensic artifacts from Chrome/Chromium',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__
    )

    parser.add_argument('--profile', '-p', help='Browser profile directory path')
    parser.add_argument('--browser', '-b', choices=['chrome', 'edge', 'brave', 'chromium'],
                       default='chrome', help='Browser type (default: chrome)')
    parser.add_argument('--auto-detect', '-a', action='store_true',
                       help='Auto-detect browser profiles')
    parser.add_argument('--all-profiles', action='store_true',
                       help='Analyze all detected profiles')
    parser.add_argument('--output', '-o', help='Output file (JSON)')
    parser.add_argument('--format', choices=['json', 'text'], default='text',
                       help='Output format')
    parser.add_argument('--assess-risk', action='store_true',
                       help='Include risk assessment')
    parser.add_argument('--temp-dir', help='Temporary directory for database copies')

    args = parser.parse_args()

    forensics = BrowserForensics(temp_dir=args.temp_dir)
    results = []

    try:
        # Determine profiles to analyze
        profiles_to_analyze = []

        if args.profile:
            profiles_to_analyze = [args.profile]
        elif args.auto_detect or args.all_profiles:
            profiles_to_analyze = forensics.detect_browser_profiles(args.browser)
            if not profiles_to_analyze:
                print(f'Error: No {args.browser} profiles detected', file=sys.stderr)
                sys.exit(1)
            print(f'Detected {len(profiles_to_analyze)} profile(s)', file=sys.stderr)
        else:
            parser.print_help()
            sys.exit(1)

        # Analyze profiles
        for profile_path in profiles_to_analyze:
            if not os.path.exists(profile_path):
                print(f'Warning: Profile not found: {profile_path}', file=sys.stderr)
                continue

            print(f'\nAnalyzing profile: {profile_path}', file=sys.stderr)
            analysis = forensics.analyze_profile(profile_path)

            if args.assess_risk:
                analysis['risk_assessment'] = forensics.assess_risk(analysis)

            results.append(analysis)

        # Output results
        if args.format == 'json':
            output_data = {
                'scan_timestamp': datetime.utcnow().isoformat() + 'Z',
                'browser_type': args.browser,
                'total_profiles_analyzed': len(results),
                'platform': platform.system(),
                'results': results
            }

            output_json = json.dumps(output_data, indent=2)

            if args.output:
                with open(args.output, 'w') as f:
                    f.write(output_json)
                print(f'\nResults saved to: {args.output}', file=sys.stderr)
            else:
                print(output_json)

        else:  # text format
            print('\n' + '=' * 80)
            print('BROWSER FORENSICS ANALYSIS RESULTS')
            print('=' * 80)
            print(f'Browser: {args.browser}')
            print(f'Profiles analyzed: {len(results)}')
            print()

            for idx, analysis in enumerate(results, 1):
                print(f'[{idx}] Profile: {analysis["profile_name"]}')
                print('-' * 80)
                print(f'  Path: {analysis["profile_path"]}')
                print(f'  History entries: {analysis.get("history_count", 0)}')
                print(f'  Downloads: {analysis.get("downloads_count", 0)}')
                print(f'  Cookies: {analysis.get("cookies_count", 0)}')
                print(f'  Autofill entries: {analysis.get("autofill_count", 0)}')

                # Show recent downloads
                downloads = analysis.get('downloads', [])
                if downloads:
                    print(f'\n  Recent Downloads:')
                    for download in downloads[:5]:
                        print(f'    - {download["file_name"]}')
                        print(f'      URL: {download["url"][:80]}...')
                        print(f'      Downloaded: {download["start_time"]}')

                # Show risk assessment
                if args.assess_risk and 'risk_assessment' in analysis:
                    risk = analysis['risk_assessment']
                    print(f'\n  Risk Assessment:')
                    print(f'    Level: {risk["risk_level"].upper()} ({risk["risk_score"]}/100)')
                    if risk['indicators']:
                        print(f'    Indicators:')
                        for indicator in risk['indicators']:
                            print(f'      - {indicator}')

                print()

            # Save JSON to file
            if args.output:
                output_data = {
                    'scan_timestamp': datetime.utcnow().isoformat() + 'Z',
                    'browser_type': args.browser,
                    'results': results
                }
                with open(args.output, 'w') as f:
                    json.dump(output_data, f, indent=2)
                print(f'JSON results saved to: {args.output}')

    finally:
        forensics.cleanup()


if __name__ == '__main__':
    main()
