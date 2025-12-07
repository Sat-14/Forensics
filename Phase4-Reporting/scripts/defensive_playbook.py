"""
Automated Defensive Playbook Generator
Generates time-synced defensive action plans based on attack timeline predictions
"""

from typing import List, Dict
from datetime import datetime, timedelta


class DefensivePlaybookGenerator:
    """Generate automated defensive playbooks from attack predictions"""

    def __init__(self):
        """Initialize playbook generator"""
        self.technique_defenses = self._load_defense_mappings()

    def _load_defense_mappings(self) -> Dict:
        """Load technique → defensive action mappings"""
        return {
            # Credential Access
            'T1003': {
                'immediate': [
                    'Enable LSASS protection (RunAsPPL registry key)',
                    'Enable Credential Guard on all endpoints',
                    'Monitor LSASS process access events (Event ID 10)'
                ],
                'short_term': [
                    'Force password reset for privileged accounts',
                    'Enable MFA on all admin accounts',
                    'Restrict debug privileges (SeDebugPrivilege)'
                ],
                'long_term': [
                    'Deploy additional EDR sensors',
                    'Implement tiered admin model',
                    'Review and reduce admin account count'
                ]
            },
            'T1003.001': {  # LSASS Memory
                'immediate': [
                    'Enable LSASS protection immediately',
                    'Monitor for mimikatz signatures',
                    'Alert on LSASS memory access'
                ]
            },
            'T1056': {  # Input Capture
                'immediate': [
                    'Scan for keylogger processes',
                    'Monitor keyboard driver loads',
                    'Check for suspicious DLL injections'
                ],
                'short_term': [
                    'Deploy anti-keylogger software',
                    'Enable application whitelisting',
                    'Review installed keyboard/input drivers'
                ]
            },

            # Lateral Movement
            'T1021': {
                'immediate': [
                    'Monitor RDP/SMB connections',
                    'Enable network segmentation',
                    'Restrict lateral movement paths'
                ],
                'short_term': [
                    'Disable unnecessary file sharing',
                    'Implement least privilege access',
                    'Deploy honeypots on critical segments'
                ]
            },
            'T1021.002': {  # SMB/Windows Admin Shares
                'immediate': [
                    'Disable Admin$ share on non-DC systems',
                    'Monitor SMB traffic for anomalies',
                    'Enable SMB signing enforcement'
                ]
            },

            # Defense Evasion
            'T1027': {  # Obfuscation
                'immediate': [
                    'Enable script block logging',
                    'Monitor for Base64 encoded commands',
                    'Scan for packed executables'
                ],
                'short_term': [
                    'Deploy AMSI for script inspection',
                    'Enable PowerShell constrained language mode',
                    'Update AV/EDR signatures'
                ]
            },
            'T1070': {  # Indicator Removal
                'immediate': [
                    'Forward logs to SIEM immediately',
                    'Enable log write protection',
                    'Monitor for wevtutil/Clear-EventLog commands'
                ],
                'short_term': [
                    'Implement log retention policies',
                    'Deploy tamper-proof logging',
                    'Restrict access to event logs'
                ]
            },
            'T1562': {  # Impair Defenses
                'immediate': [
                    'Enable tamper protection on AV/EDR',
                    'Monitor security tool processes',
                    'Alert on service stop commands'
                ],
                'short_term': [
                    'Implement service recovery policies',
                    'Restrict admin rights',
                    'Deploy secondary detection layer'
                ]
            },

            # Impact
            'T1486': {  # Ransomware
                'immediate': [
                    'ISOLATE affected systems from network NOW',
                    'Disable network adapters on infected hosts',
                    'Block file server access from affected systems'
                ],
                'short_term': [
                    'Take offline backups of critical data',
                    'Enable Volume Shadow Copy protection',
                    'Deploy anti-ransomware policies (ASR rules)'
                ],
                'long_term': [
                    'Implement application whitelisting',
                    'Deploy File Integrity Monitoring (FIM)',
                    'Create air-gapped backup strategy'
                ]
            },
            'T1490': {  # Inhibit System Recovery
                'immediate': [
                    'Protect Volume Shadow Copies',
                    'Monitor vssadmin/bcdedit commands',
                    'Enable versioning on critical shares'
                ]
            },

            # Execution
            'T1059': {  # Command and Scripting Interpreter
                'immediate': [
                    'Enable PowerShell logging (module, script block)',
                    'Monitor cmd.exe/powershell.exe executions',
                    'Deploy constrained language mode'
                ],
                'short_term': [
                    'Implement AppLocker/WDAC policies',
                    'Restrict script execution policies',
                    'Deploy AMSI for script inspection'
                ]
            },
            'T1059.001': {  # PowerShell
                'immediate': [
                    'Enable PowerShell v5+ only (disable v2)',
                    'Enable script block logging',
                    'Monitor for download cradles'
                ]
            },

            # Discovery
            'T1082': {  # System Information Discovery
                'immediate': [
                    'Monitor for rapid systeminfo commands',
                    'Deploy honeytokens for detection',
                    'Alert on enumeration activity'
                ],
                'short_term': [
                    'Restrict information disclosure',
                    'Deploy deception technology',
                    'Monitor for reconnaissance patterns'
                ]
            },
            'T1083': {  # File Discovery
                'immediate': [
                    'Monitor for bulk file enumeration',
                    'Deploy canary files',
                    'Alert on directory traversal'
                ]
            },

            # Persistence
            'T1053': {  # Scheduled Task
                'immediate': [
                    'Audit all scheduled tasks',
                    'Monitor schtasks.exe usage',
                    'Review startup items'
                ],
                'short_term': [
                    'Implement task scheduler hardening',
                    'Restrict task creation permissions',
                    'Deploy task monitoring'
                ]
            },

            # Initial Access
            'T1566': {  # Phishing
                'immediate': [
                    'Block sender domain/email',
                    'Search for similar emails in mailboxes',
                    'Alert users to phishing attempt'
                ],
                'short_term': [
                    'Enhance email filtering rules',
                    'Deploy email authentication (DMARC/SPF/DKIM)',
                    'Conduct phishing awareness training'
                ]
            },

            # Tool Transfer
            'T1105': {  # Ingress Tool Transfer
                'immediate': [
                    'Monitor outbound file downloads',
                    'Block known tool hashes',
                    'Restrict execution from temp directories'
                ],
                'short_term': [
                    'Implement application control',
                    'Deploy web content filtering',
                    'Monitor for LOLBins usage'
                ]
            }
        }

    def generate_playbook(self, timeline: List[Dict], threat_level: str = 'HIGH',
                         threat_actor: str = None, incident_id: str = None) -> Dict:
        """Generate defensive playbook from attack timeline

        Args:
            timeline: Attack timeline from predict_attack_timeline()
            threat_level: CRITICAL, HIGH, MEDIUM, LOW
            threat_actor: Optional identified threat actor
            incident_id: Optional incident identifier

        Returns:
            Structured playbook dictionary
        """
        if not incident_id:
            incident_id = f"INC-{datetime.now().strftime('%Y%m%d-%H%M%S')}"

        playbook = {
            'incident_id': incident_id,
            'generated_at': datetime.now().isoformat(),
            'threat_level': threat_level,
            'threat_actor': threat_actor,
            'timeline_horizon': '24 hours',
            'total_predicted_techniques': len(timeline),
            'phases': {
                'immediate': [],      # 0-15 minutes
                'short_term': [],     # 15 min - 4 hours
                'long_term': []       # 4+ hours
            },
            'critical_actions': [],
            'monitoring_requirements': [],
            'resource_requirements': []
        }

        # Categorize timeline events by urgency
        for event in timeline:
            tech_id = event['technique_id']
            time_hours = event['time_from_start_hours']
            probability = event['probability']
            phase = event['phase']

            # Get defenses for this technique
            defenses = self._get_defenses_for_technique(tech_id)

            # Categorize by time window
            if time_hours < 0.25:  # < 15 minutes
                window = 'immediate'
            elif time_hours < 4:  # 15 min - 4 hours
                window = 'short_term'
            else:
                window = 'long_term'

            # Add actions to appropriate phase
            for action in defenses.get(window, []):
                action_item = {
                    'action': action,
                    'technique': tech_id,
                    'technique_name': event['name'],
                    'predicted_time': time_hours,
                    'probability': probability,
                    'kill_chain_phase': phase,
                    'completed': False
                }
                playbook['phases'][window].append(action_item)

            # Flag critical actions
            if probability > 0.8 and phase in ['credential-access', 'lateral-movement', 'impact']:
                playbook['critical_actions'].append({
                    'technique': event['name'],
                    'action': f"CRITICAL: Prepare for {event['name']} in {time_hours:.1f} hours",
                    'time_window': f"{time_hours:.1f} hours",
                    'priority': 'CRITICAL'
                })

        # Add general monitoring requirements
        playbook['monitoring_requirements'] = self._generate_monitoring_requirements(timeline)

        # Add resource requirements
        playbook['resource_requirements'] = self._generate_resource_requirements(
            threat_level,
            len(timeline)
        )

        return playbook

    def _get_defenses_for_technique(self, technique_id: str) -> Dict:
        """Get defensive actions for a technique

        Args:
            technique_id: MITRE ATT&CK technique ID

        Returns:
            Dictionary with immediate/short_term/long_term actions
        """
        # Check for exact match
        if technique_id in self.technique_defenses:
            return self.technique_defenses[technique_id]

        # Check for parent technique (e.g., T1003.001 -> T1003)
        parent_id = technique_id.split('.')[0]
        if parent_id in self.technique_defenses:
            return self.technique_defenses[parent_id]

        # Generic fallback
        return {
            'immediate': [f'Review MITRE ATT&CK guidance for {technique_id}'],
            'short_term': [f'Implement detections for {technique_id}'],
            'long_term': [f'Test defensive controls for {technique_id}']
        }

    def _generate_monitoring_requirements(self, timeline: List[Dict]) -> List[str]:
        """Generate monitoring requirements based on predicted techniques"""
        requirements = set()

        phases = set(event['phase'] for event in timeline)

        if 'credential-access' in phases:
            requirements.add('Monitor LSASS process access (Event ID 10)')
            requirements.add('Enable authentication logging (Event ID 4624, 4625)')
            requirements.add('Monitor for suspicious credential access tools')

        if 'lateral-movement' in phases:
            requirements.add('Monitor RDP/SMB connections')
            requirements.add('Enable network traffic analysis')
            requirements.add('Track privileged account usage')

        if 'defense-evasion' in phases:
            requirements.add('Monitor for log clearing (Event ID 1102)')
            requirements.add('Track security tool modifications')
            requirements.add('Enable script block logging')

        if 'impact' in phases:
            requirements.add('Monitor file encryption activity')
            requirements.add('Track Volume Shadow Copy deletion')
            requirements.add('Enable FIM on critical files')

        return list(requirements)

    def _generate_resource_requirements(self, threat_level: str, technique_count: int) -> List[str]:
        """Generate resource requirements based on threat level"""
        resources = []

        if threat_level == 'CRITICAL':
            resources.append('Page on-call SOC analyst IMMEDIATELY')
            resources.append('Notify CISO and security leadership')
            resources.append('Activate incident response team')
            resources.append('Prepare communication plan for stakeholders')

        if threat_level in ['CRITICAL', 'HIGH']:
            resources.append('Engage forensics team for investigation')
            resources.append('Legal team on standby for potential breach notification')

        if technique_count > 10:
            resources.append('Consider engaging external IR firm')

        resources.append('Document all actions taken')
        resources.append('Preserve evidence for analysis')

        return resources

    def format_playbook(self, playbook: Dict) -> str:
        """Format playbook as human-readable text

        Args:
            playbook: Playbook dictionary from generate_playbook()

        Returns:
            Formatted playbook string
        """
        lines = []
        lines.append("=" * 80)
        lines.append(f"DEFENSIVE PLAYBOOK: {playbook['incident_id']}")
        lines.append("=" * 80)
        lines.append("")
        lines.append(f"Generated: {playbook['generated_at']}")
        lines.append(f"Threat Level: {playbook['threat_level']}")
        if playbook['threat_actor']:
            lines.append(f"Identified Threat Actor: {playbook['threat_actor']}")
        lines.append(f"Timeline Horizon: {playbook['timeline_horizon']}")
        lines.append(f"Predicted Techniques: {playbook['total_predicted_techniques']}")
        lines.append("")

        # Critical Actions
        if playbook['critical_actions']:
            lines.append("=" * 80)
            lines.append("[!] CRITICAL ACTIONS REQUIRED")
            lines.append("=" * 80)
            for i, action in enumerate(playbook['critical_actions'], 1):
                lines.append(f"\n{i}. {action['action']}")
                lines.append(f"   Technique: {action['technique']}")
                lines.append(f"   Priority: {action['priority']}")
            lines.append("")

        # Immediate Actions
        if playbook['phases']['immediate']:
            lines.append("=" * 80)
            lines.append("[IMMEDIATE] T+0 to T+15 MINUTES")
            lines.append("=" * 80)
            lines.append("")
            for i, action in enumerate(playbook['phases']['immediate'], 1):
                checkbox = "[X]" if action['completed'] else "[ ]"
                lines.append(f"{i}. {checkbox} {action['action']}")
                lines.append(f"   Related to: {action['technique_name']} ({action['technique']})")
                lines.append(f"   Predicted in: {action['predicted_time']:.1f} hours ({action['probability']:.0%} confidence)")
                lines.append("")

        # Short-term Actions
        if playbook['phases']['short_term']:
            lines.append("=" * 80)
            lines.append("[SHORT-TERM] T+15 MINUTES to T+4 HOURS")
            lines.append("=" * 80)
            lines.append("")
            for i, action in enumerate(playbook['phases']['short_term'], 1):
                checkbox = "[X]" if action['completed'] else "[ ]"
                lines.append(f"{i}. {checkbox} {action['action']}")
                lines.append(f"   Related to: {action['technique_name']} ({action['technique']})")
                lines.append(f"   Predicted in: {action['predicted_time']:.1f} hours ({action['probability']:.0%} confidence)")
                lines.append("")

        # Long-term Actions
        if playbook['phases']['long_term']:
            lines.append("=" * 80)
            lines.append("[LONG-TERM] T+4+ HOURS")
            lines.append("=" * 80)
            lines.append("")
            for i, action in enumerate(playbook['phases']['long_term'], 1):
                checkbox = "[X]" if action['completed'] else "[ ]"
                lines.append(f"{i}. {checkbox} {action['action']}")
                lines.append(f"   Related to: {action['technique_name']} ({action['technique']})")
                lines.append("")

        # Monitoring Requirements
        if playbook['monitoring_requirements']:
            lines.append("=" * 80)
            lines.append("MONITORING REQUIREMENTS")
            lines.append("=" * 80)
            for req in playbook['monitoring_requirements']:
                lines.append(f"  - {req}")
            lines.append("")

        # Resource Requirements
        if playbook['resource_requirements']:
            lines.append("=" * 80)
            lines.append("RESOURCE REQUIREMENTS")
            lines.append("=" * 80)
            for req in playbook['resource_requirements']:
                lines.append(f"  - {req}")
            lines.append("")

        lines.append("=" * 80)
        lines.append("END OF PLAYBOOK")
        lines.append("=" * 80)

        return "\n".join(lines)


def test_playbook_generator():
    """Test the defensive playbook generator"""
    print("\n" + "="*80)
    print("Testing Defensive Playbook Generator")
    print("="*80 + "\n")

    generator = DefensivePlaybookGenerator()

    # Create a sample timeline
    sample_timeline = [
        {
            'time_from_start_minutes': 15,
            'time_from_start_hours': 0.25,
            'technique_id': 'T1059.001',
            'name': 'PowerShell',
            'probability': 0.92,
            'phase': 'execution'
        },
        {
            'time_from_start_minutes': 45,
            'time_from_start_hours': 0.75,
            'technique_id': 'T1003.001',
            'name': 'LSASS Memory',
            'probability': 0.88,
            'phase': 'credential-access'
        },
        {
            'time_from_start_minutes': 120,
            'time_from_start_hours': 2.0,
            'technique_id': 'T1021.002',
            'name': 'SMB/Windows Admin Shares',
            'probability': 0.82,
            'phase': 'lateral-movement'
        },
        {
            'time_from_start_minutes': 240,
            'time_from_start_hours': 4.0,
            'technique_id': 'T1486',
            'name': 'Data Encrypted for Impact',
            'probability': 0.95,
            'phase': 'impact'
        }
    ]

    print("[*] Generating defensive playbook...")
    playbook = generator.generate_playbook(
        timeline=sample_timeline,
        threat_level='CRITICAL',
        threat_actor='APT41',
        incident_id='TEST-2024-001'
    )

    print("\n" + generator.format_playbook(playbook))

    print("\n[*] Playbook generated successfully!")
    print(f"    Total Actions: {len(playbook['phases']['immediate']) + len(playbook['phases']['short_term']) + len(playbook['phases']['long_term'])}")
    print(f"    Critical Actions: {len(playbook['critical_actions'])}")
    print(f"    Monitoring Requirements: {len(playbook['monitoring_requirements'])}")


if __name__ == "__main__":
    test_playbook_generator()
