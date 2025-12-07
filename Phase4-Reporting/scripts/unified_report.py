#!/usr/bin/env python3
"""
ZIWIZ Unified Report Generator
Integrates all 4 phases (Detection, Metadata, Path Reconstruction, Reporting)
Generates comprehensive forensic reports
"""

import json
import os
import sys
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Any, Optional
from collections import defaultdict

# Import Phase 4 modules
try:
    # Add current directory and ZORA to path
    sys.path.insert(0, str(Path(__file__).parent))
    sys.path.insert(0, str(Path(__file__).parent.parent.parent / 'ZORA'))
    from report_generator import ReportGenerator
    from case_manager import CaseManager
    from hash_calculator import HashCalculator
    from chain_of_custody import ChainOfCustody
    from zora_predictor import ZORAPredictor
except ImportError as e:
    print(f"[!] Phase 4 modules not found: {e}")
    print("[!] Make sure all Phase 4 modules are in the scripts directory and ZORA is in the parent directory.")
    sys.exit(1)


class UnifiedReportGenerator:
    """
    Unified report generator combining all 4 phases:
    - Phase 1: Detection (YARA, PE, VirusTotal)
    - Phase 2: Metadata (EXIF, Zone.Identifier, Browser)
    - Phase 3: Path Reconstruction (Timeline, Attack Chains)
    - Phase 4: Reporting (Case Management, Reports)
    """

    def __init__(self, output_dir: str = None):
        """
        Initialize unified report generator

        Args:
            output_dir: Output directory for reports
        """
        self.output_dir = output_dir or Path.cwd() / 'unified_reports'
        Path(self.output_dir).mkdir(parents=True, exist_ok=True)

        # Initialize Phase 4 components
        self.report_gen = ReportGenerator()
        self.hash_calc = HashCalculator()
        self.zora_predictor = ZORAPredictor()  # ZORA ensemble predictor with 6,236 CTI reports

        # Data from all phases
        self.phase1_data = {}  # Detection results
        self.phase2_data = {}  # Metadata extraction
        self.phase3_data = {}  # Path reconstruction
        self.phase4_data = {}  # Case management

        # Aggregated data
        self.all_iocs = []
        self.all_evidence = []
        self.all_timeline = []
        self.mitre_techniques = []
        self.threat_actors = []

    def load_phase1_results(self, json_file: str):
        """
        Load Phase 1 detection results

        Expected structure:
        {
            "yara_matches": [...],
            "pe_analysis": {...},
            "virustotal_results": {...}
        }
        """
        try:
            with open(json_file, 'r', encoding='utf-8') as f:
                self.phase1_data = json.load(f)
            print(f"[+] Loaded Phase 1 data: {json_file}")
            return True
        except Exception as e:
            print(f"[!] Error loading Phase 1 data: {e}")
            return False

    def load_phase2_results(self, json_file: str):
        """
        Load Phase 2 metadata extraction results

        Expected structure:
        {
            "exif_data": {...},
            "zone_identifier": {...},
            "browser_history": [...]
        }
        """
        try:
            with open(json_file, 'r', encoding='utf-8') as f:
                self.phase2_data = json.load(f)
            print(f"[+] Loaded Phase 2 data: {json_file}")
            return True
        except Exception as e:
            print(f"[!] Error loading Phase 2 data: {e}")
            return False

    def load_phase3_results(self, json_file: str):
        """
        Load Phase 3 path reconstruction results

        Expected structure:
        {
            "mft_timeline": [...],
            "attack_chains": [...],
            "registry_timeline": [...]
        }
        """
        try:
            with open(json_file, 'r', encoding='utf-8') as f:
                self.phase3_data = json.load(f)
            print(f"[+] Loaded Phase 3 data: {json_file}")
            return True
        except Exception as e:
            print(f"[!] Error loading Phase 3 data: {e}")
            return False

    def extract_iocs(self):
        """Extract IOCs from all phases"""
        iocs = []

        # Phase 1: YARA matches, PE indicators
        if 'yara_matches' in self.phase1_data:
            for match in self.phase1_data['yara_matches']:
                iocs.append({
                    'type': 'YARA Rule',
                    'value': match.get('rule', 'Unknown'),
                    'description': f"YARA match: {match.get('description', '')}",
                    'confidence': 'HIGH',
                    'source': 'Phase 1 - Detection'
                })

        if 'pe_analysis' in self.phase1_data:
            pe_data = self.phase1_data['pe_analysis']
            if 'suspicious_imports' in pe_data:
                for imp in pe_data['suspicious_imports']:
                    iocs.append({
                        'type': 'Suspicious Import',
                        'value': imp,
                        'description': 'Suspicious PE import function',
                        'confidence': 'MEDIUM',
                        'source': 'Phase 1 - PE Analysis'
                    })

        # Phase 2: Zone.Identifier URLs
        if 'zone_identifier' in self.phase2_data:
            zone_data = self.phase2_data['zone_identifier']
            if 'ReferrerUrl' in zone_data:
                iocs.append({
                    'type': 'URL',
                    'value': zone_data['ReferrerUrl'],
                    'description': 'File download referrer URL',
                    'confidence': 'MEDIUM',
                    'source': 'Phase 2 - Zone.Identifier'
                })
            if 'HostUrl' in zone_data:
                iocs.append({
                    'type': 'URL',
                    'value': zone_data['HostUrl'],
                    'description': 'File download host URL',
                    'confidence': 'HIGH',
                    'source': 'Phase 2 - Zone.Identifier'
                })

        # Phase 2: Browser history URLs
        if 'browser_history' in self.phase2_data:
            for entry in self.phase2_data['browser_history']:
                if 'malicious' in entry.get('url', '').lower() or \
                   'suspicious' in entry.get('url', '').lower():
                    iocs.append({
                        'type': 'URL',
                        'value': entry['url'],
                        'description': 'Suspicious browser history entry',
                        'confidence': 'LOW',
                        'source': 'Phase 2 - Browser History'
                    })

        # Phase 3: Attack chain IOCs
        if 'attack_chains' in self.phase3_data:
            for chain in self.phase3_data['attack_chains']:
                for event in chain.get('events', []):
                    if event.get('iocs'):
                        for ioc in event['iocs']:
                            iocs.append({
                                'type': ioc.get('type', 'Unknown'),
                                'value': ioc.get('value', ''),
                                'description': ioc.get('description', ''),
                                'confidence': ioc.get('confidence', 'MEDIUM'),
                                'source': 'Phase 3 - Attack Chains'
                            })

        self.all_iocs = iocs
        return iocs

    def extract_timeline(self):
        """Extract timeline events from all phases"""
        timeline = []

        # Phase 3: MFT timeline
        if 'mft_timeline' in self.phase3_data:
            mft_data = self.phase3_data['mft_timeline']
            if 'timeline' in mft_data:
                for entry in mft_data['timeline']:
                    timestamps = entry.get('timestamps', {})
                    timeline.append({
                        'timestamp': timestamps.get('fn_created', ''),
                        'event_type': 'File Created',
                        'description': f"File: {entry.get('file_name', 'Unknown')}",
                        'source': 'MFT Timeline'
                    })

        # Phase 3: Registry timeline
        if 'registry_timeline' in self.phase3_data:
            for entry in self.phase3_data['registry_timeline']:
                timeline.append({
                    'timestamp': entry.get('timestamp', ''),
                    'event_type': 'Registry Change',
                    'description': f"Key: {entry.get('key_path', 'Unknown')}",
                    'source': 'Registry Timeline'
                })

        # Phase 3: Attack chains
        if 'attack_chains' in self.phase3_data:
            for chain in self.phase3_data['attack_chains']:
                for event in chain.get('events', []):
                    timeline.append({
                        'timestamp': event.get('timestamp', ''),
                        'event_type': event.get('event_type', 'Unknown'),
                        'description': event.get('description', ''),
                        'source': 'Attack Chain Analysis'
                    })

        # Sort by timestamp
        timeline.sort(key=lambda x: x.get('timestamp', ''))

        self.all_timeline = timeline
        return timeline

    def map_mitre_techniques(self):
        """Map findings to MITRE ATT&CK techniques"""
        techniques = []

        # Phase 1: Malware detection techniques
        if 'yara_matches' in self.phase1_data:
            for match in self.phase1_data['yara_matches']:
                rule_name = match.get('rule', '').lower()

                # Map common patterns to MITRE techniques
                if 'ransomware' in rule_name:
                    techniques.append({
                        'id': 'T1486',
                        'name': 'Data Encrypted for Impact',
                        'tactic': 'Impact',
                        'description': 'Ransomware detected'
                    })
                elif 'keylog' in rule_name:
                    techniques.append({
                        'id': 'T1056.001',
                        'name': 'Keylogging',
                        'tactic': 'Collection',
                        'description': 'Keylogger detected'
                    })
                elif 'credential' in rule_name or 'password' in rule_name:
                    techniques.append({
                        'id': 'T1003',
                        'name': 'OS Credential Dumping',
                        'tactic': 'Credential Access',
                        'description': 'Credential theft detected'
                    })

        # Phase 2: Zone.Identifier indicates download
        if 'zone_identifier' in self.phase2_data:
            techniques.append({
                'id': 'T1566.001',
                'name': 'Spearphishing Attachment',
                'tactic': 'Initial Access',
                'description': 'File downloaded from web (potential phishing)'
            })

        # Phase 3: Attack chain techniques
        if 'attack_chains' in self.phase3_data:
            for chain in self.phase3_data['attack_chains']:
                chain_type = chain.get('chain_type', '').lower()

                if 'execution' in chain_type:
                    techniques.append({
                        'id': 'T1204.002',
                        'name': 'User Execution: Malicious File',
                        'tactic': 'Execution',
                        'description': 'User executed malicious file'
                    })
                elif 'persistence' in chain_type:
                    techniques.append({
                        'id': 'T1547.001',
                        'name': 'Registry Run Keys / Startup Folder',
                        'tactic': 'Persistence',
                        'description': 'Persistence mechanism detected'
                    })

        # Remove duplicates
        seen = set()
        unique_techniques = []
        for tech in techniques:
            key = tech['id']
            if key not in seen:
                seen.add(key)
                unique_techniques.append(tech)

        self.mitre_techniques = unique_techniques
        return unique_techniques

    def analyze_threat_level(self) -> str:
        """Determine overall threat level"""
        high_severity_count = 0
        medium_severity_count = 0

        # Count high-severity indicators
        if 'yara_matches' in self.phase1_data:
            high_severity_count += len(self.phase1_data['yara_matches'])

        if 'pe_analysis' in self.phase1_data:
            pe_data = self.phase1_data['pe_analysis']
            if pe_data.get('packed', False):
                high_severity_count += 1
            if len(pe_data.get('suspicious_imports', [])) > 5:
                high_severity_count += 1

        if 'attack_chains' in self.phase3_data:
            high_severity_count += len(self.phase3_data['attack_chains'])

        # Determine threat level
        if high_severity_count >= 3:
            return "CRITICAL"
        elif high_severity_count >= 1:
            return "HIGH"
        elif medium_severity_count >= 3:
            return "MEDIUM"
        else:
            return "LOW"

    def generate_executive_summary(self) -> Dict[str, Any]:
        """Generate executive summary from all phases"""
        key_findings = []

        # Phase 1 findings
        if 'yara_matches' in self.phase1_data:
            count = len(self.phase1_data['yara_matches'])
            if count > 0:
                key_findings.append(f"{count} YARA rule matches detected (malware indicators)")

        if 'pe_analysis' in self.phase1_data:
            if self.phase1_data['pe_analysis'].get('packed', False):
                key_findings.append("Malware is packed/obfuscated")

        # Phase 2 findings
        if 'zone_identifier' in self.phase2_data:
            if 'HostUrl' in self.phase2_data['zone_identifier']:
                key_findings.append("File downloaded from external URL")

        # Phase 3 findings
        if 'attack_chains' in self.phase3_data:
            count = len(self.phase3_data['attack_chains'])
            if count > 0:
                key_findings.append(f"{count} attack chains reconstructed")

        if 'mft_timeline' in self.phase3_data:
            total_entries = self.phase3_data['mft_timeline'].get('total_entries', 0)
            key_findings.append(f"{total_entries} MFT entries analyzed")

        # Threat level
        threat_level = self.analyze_threat_level()

        summary_text = (
            f"Comprehensive forensic analysis detected {len(self.all_iocs)} indicators of compromise "
            f"across {len(self.all_timeline)} timeline events. "
            f"Analysis identified {len(self.mitre_techniques)} MITRE ATT&CK techniques. "
            f"Threat level assessed as {threat_level}."
        )

        return {
            'summary': summary_text,
            'key_findings': key_findings,
            'threat_level': threat_level,
            'incident_type': self._determine_incident_type()
        }

    def _determine_incident_type(self) -> str:
        """Determine incident type from findings"""
        # Check YARA rule names
        if 'yara_matches' in self.phase1_data:
            for match in self.phase1_data['yara_matches']:
                rule_name = match.get('rule', '').lower()
                if 'ransomware' in rule_name:
                    return "Ransomware"
                elif 'trojan' in rule_name:
                    return "Trojan"
                elif 'backdoor' in rule_name:
                    return "Backdoor"
                elif 'spyware' in rule_name or 'keylog' in rule_name:
                    return "Spyware"

        # Check attack chains
        if 'attack_chains' in self.phase3_data:
            for chain in self.phase3_data['attack_chains']:
                chain_type = chain.get('chain_type', '').lower()
                if 'ransomware' in chain_type:
                    return "Ransomware"

        return "Malware Infection"

    def generate_unified_report(self, case_number: str, case_name: str,
                               examiner: str, organization: str = "",
                               output_formats: List[str] = None):
        """
        Generate unified report combining all 4 phases

        Args:
            case_number: Case identifier
            case_name: Case name
            examiner: Examiner name
            organization: Organization name
            output_formats: List of formats (html, pdf, md, json)
        """
        if output_formats is None:
            output_formats = ['html', 'pdf', 'md', 'json']

        print("\n[*] Generating unified report...")
        print(f"[*] Case: {case_number} - {case_name}")

        # Extract data from all phases
        print("[*] Extracting IOCs...")
        self.extract_iocs()

        print("[*] Extracting timeline...")
        self.extract_timeline()

        print("[*] Mapping MITRE ATT&CK techniques...")
        self.map_mitre_techniques()

        print("[*] Generating executive summary...")
        exec_summary = self.generate_executive_summary()

        # Configure report generator
        self.report_gen.set_case_info(
            case_number=case_number,
            case_name=case_name,
            examiner=examiner,
            organization=organization,
            description=f"Unified forensic analysis report combining Detection, Metadata, "
                       f"Path Reconstruction, and Reporting phases"
        )

        self.report_gen.set_executive_summary(
            summary=exec_summary['summary'],
            key_findings=exec_summary['key_findings'],
            threat_level=exec_summary['threat_level'],
            incident_type=exec_summary['incident_type']
        )

        # Add technical findings from each phase
        self._add_phase1_findings()
        self._add_phase2_findings()
        self._add_phase3_findings()

        # Add IOCs
        for ioc in self.all_iocs:
            self.report_gen.add_ioc(
                ioc_type=ioc['type'],
                value=ioc['value'],
                description=ioc.get('description', ''),
                confidence=ioc.get('confidence', 'MEDIUM')
            )

        # Add timeline events
        for event in self.all_timeline[:100]:  # Limit to 100 events
            self.report_gen.add_timeline_event(
                timestamp=event['timestamp'],
                event_type=event['event_type'],
                description=event['description'],
                source=event['source']
            )

        # Add MITRE techniques
        for technique in self.mitre_techniques:
            self.report_gen.add_mitre_technique(
                technique_id=technique['id'],
                technique_name=technique['name'],
                tactic=technique['tactic'],
                description=technique.get('description', '')
            )

        # Add recommendations
        self._add_recommendations()

        # Generate reports in specified formats
        timestamp = datetime.utcnow().strftime('%Y%m%d_%H%M%S')
        base_filename = f"unified_report_{case_number}_{timestamp}"

        print(f"\n[*] Generating reports in formats: {', '.join(output_formats)}")

        if 'html' in output_formats:
            html_file = Path(self.output_dir) / f"{base_filename}.html"
            self.report_gen.generate_html_report(
                str(html_file),
                report_type=ReportGenerator.REPORT_TECHNICAL
            )

        if 'pdf' in output_formats:
            pdf_file = Path(self.output_dir) / f"{base_filename}.pdf"
            self.report_gen.generate_pdf_report(
                str(pdf_file),
                report_type=ReportGenerator.REPORT_TECHNICAL
            )

        if 'md' in output_formats:
            md_file = Path(self.output_dir) / f"{base_filename}.md"
            self.report_gen.generate_markdown_report(
                str(md_file),
                report_type=ReportGenerator.REPORT_TECHNICAL
            )

        if 'json' in output_formats:
            json_file = Path(self.output_dir) / f"{base_filename}.json"
            self.report_gen.export_to_json(str(json_file))

        print(f"\n[+] Unified report generation complete!")
        print(f"[+] Reports saved to: {self.output_dir}")

    def _add_phase1_findings(self):
        """Add Phase 1 detection findings to report"""
        # YARA matches
        if 'yara_matches' in self.phase1_data:
            for match in self.phase1_data['yara_matches']:
                self.report_gen.add_technical_finding(
                    category="Malware Detection",
                    title=f"YARA Rule Match: {match.get('rule', 'Unknown')}",
                    description=match.get('description', 'YARA rule matched'),
                    severity="HIGH"
                )

        # PE analysis
        if 'pe_analysis' in self.phase1_data:
            pe_data = self.phase1_data['pe_analysis']
            if pe_data.get('packed', False):
                self.report_gen.add_technical_finding(
                    category="Static Analysis",
                    title="Packed Executable Detected",
                    description="PE file appears to be packed or obfuscated",
                    severity="HIGH"
                )

    def _add_phase2_findings(self):
        """Add Phase 2 metadata findings to report"""
        # Zone.Identifier
        if 'zone_identifier' in self.phase2_data:
            zone_data = self.phase2_data['zone_identifier']
            if 'HostUrl' in zone_data:
                self.report_gen.add_technical_finding(
                    category="File Provenance",
                    title="File Downloaded from External URL",
                    description=f"File was downloaded from: {zone_data['HostUrl']}",
                    severity="MEDIUM"
                )

    def _add_phase3_findings(self):
        """Add Phase 3 path reconstruction findings to report"""
        # Attack chains
        if 'attack_chains' in self.phase3_data:
            for chain in self.phase3_data['attack_chains']:
                self.report_gen.add_technical_finding(
                    category="Attack Chain Analysis",
                    title=f"Attack Chain: {chain.get('chain_type', 'Unknown')}",
                    description=f"Reconstructed attack chain with {len(chain.get('events', []))} events",
                    severity="HIGH"
                )

    def _add_recommendations(self):
        """Add AI-powered security recommendations based on MITRE TIE predictions"""
        # Get observed MITRE techniques
        observed_technique_ids = [t['id'] for t in self.mitre_techniques]

        if observed_technique_ids:
            print(f"[*] Using MITRE TIE to predict next attacker moves based on {len(observed_technique_ids)} observed techniques...")

            # Predict next techniques using ZORA ensemble model
            predictions = self.zora_predictor.predict(observed_technique_ids, top_k=20)

            if predictions:
                print(f"[+] Generated {len(predictions)} AI-powered predictive recommendations")

                # ADD ZORA PREDICTIONS TO REPORT DATA (THIS WAS MISSING!)
                self.report_gen.report_data['zora_predictions'] = [
                    {
                        'technique_id': pred.get('technique_id', 'N/A'),
                        'technique_name': pred.get('technique_name', 'N/A'),
                        'probability': pred.get('probability', 0.0),
                        'reasoning': pred.get('reasoning', 'Based on observed attack patterns')
                    }
                    for pred in predictions
                ]

                # Get threat actor attributions
                threat_actors = self.zora_predictor.attribute_threat_actors(observed_technique_ids, top_k=10)
                if threat_actors:
                    print(f"[+] Identified {len(threat_actors)} potential threat actors")
                    # ADD THREAT ACTORS TO REPORT DATA (THIS WAS MISSING!)
                    self.report_gen.report_data['threat_actors'] = [
                        {
                            'actor_name': actor.get('actor_name', 'Unknown'),
                            'confidence': actor.get('confidence', 0.0),
                            'match_percentage': actor.get('match_percentage', 0.0),
                            'technique_count': actor.get('technique_count', 0)
                        }
                        for actor in threat_actors
                    ]

                # Generate predicted attack timeline (24 hours)
                print(f"[*] Generating predicted attack timeline...")
                attack_timeline = self.zora_predictor.predict_attack_timeline(
                    observed_technique_ids,
                    hours=24,
                    threat_actor=threat_actors[0]['actor_name'] if threat_actors else None
                )
                if attack_timeline:
                    print(f"[+] Generated attack timeline with {len(attack_timeline)} events")
                    # ADD ATTACK TIMELINE TO REPORT DATA
                    self.report_gen.report_data['attack_timeline'] = attack_timeline

                # Generate recommendations from predictions
                tie_recommendations = self.zora_predictor.get_recommendations_from_predictions(predictions)

                # Add TIE-generated recommendations to report
                for rec in tie_recommendations:
                    self.report_gen.add_recommendation(
                        category=rec['category'],
                        title=rec['title'],
                        description=rec['description'],
                        priority=rec['priority']
                    )
        else:
            print("[!] No MITRE techniques identified - cannot generate AI predictions")


def main():
    """Example usage"""
    print("ZIWIZ Unified Report Generator\n")

    # Create unified report generator
    unified = UnifiedReportGenerator()

    # Load test data from Phase 3
    phase3_file = Path(__file__).parent.parent.parent / 'Phase3-PathReconstruction' / 'test_samples' / 'mft_timeline.json'

    if phase3_file.exists():
        print(f"[*] Loading Phase 3 test data: {phase3_file}")
        unified.load_phase3_results(str(phase3_file))

        # Create mock Phase 1 data
        unified.phase1_data = {
            'yara_matches': [
                {
                    'rule': 'Ransomware_Generic',
                    'description': 'Generic ransomware indicators detected'
                }
            ],
            'pe_analysis': {
                'packed': True,
                'suspicious_imports': ['CreateRemoteThread', 'VirtualAllocEx', 'WriteProcessMemory']
            }
        }

        # Create mock Phase 2 data
        unified.phase2_data = {
            'zone_identifier': {
                'ZoneId': '3',
                'ReferrerUrl': 'https://google.com/',
                'HostUrl': 'https://malicious-site.example.com/malware.exe'
            }
        }

        # Generate unified report
        unified.generate_unified_report(
            case_number="CASE-2024-001",
            case_name="Ransomware Investigation",
            examiner="ZIWIZ Analyst",
            organization="ZIWIZ Forensics Lab",
            output_formats=['html', 'pdf', 'md', 'json']
        )

    else:
        print(f"[!] Phase 3 test data not found: {phase3_file}")
        print("[*] Please run Phase 3 tests first to generate test data")


if __name__ == '__main__':
    main()
