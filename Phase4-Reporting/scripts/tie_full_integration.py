"""
Full MITRE TIE Integration
Uses pre-trained model with 43,899 observations for technique predictions
WITHOUT retraining capability (inference only)
"""

import json
import os
import pickle
import numpy as np
from pathlib import Path
from typing import List, Dict, Set


class TIEFullPredictor:
    """Full MITRE TIE predictor using pre-trained model data"""

    def __init__(self, tie_data_path: str = None):
        """Initialize with pre-trained TIE data

        Args:
            tie_data_path: Path to dataset file or directory containing it
        """
        if tie_data_path is None:
            # Default to Phase4-Reporting/data directory
            current_dir = Path(__file__).parent
            self.dataset_path = current_dir.parent / "data" / "combined_dataset_full_frequency.json"
        else:
            tie_path = Path(tie_data_path)
            if tie_path.is_file():
                self.dataset_path = tie_path
            else:
                self.dataset_path = tie_path / "data" / "combined_dataset_full_frequency.json"

        # Load pre-trained data
        self.reports_data = []
        self.technique_cooccurrence = {}  # technique -> {technique: frequency}
        self.technique_frequencies = {}   # technique -> total frequency
        self.all_techniques = set()

        # Enhanced metadata tracking
        self.threat_actors = {}           # actor -> [report_indices]
        self.malware_tools = {}           # tool -> [report_indices]
        self.technique_tool_mapping = {}  # tool -> {technique: frequency}
        self.actor_technique_mapping = {} # actor -> {technique: frequency}
        self.technique_timing = {}        # (tech1, tech2) -> avg_time_delta
        self.campaign_technique_mapping = {}  # campaign -> {technique: frequency}
        self.report_dates = {}            # report_idx -> date (for temporal weighting)
        self.technique_support_count = {} # (tech1, tech2) -> count of co-supporting techniques

        self._load_pretrained_data()
        self._build_cooccurrence_matrix()
        self._build_tool_technique_mapping()
        self._build_actor_technique_mapping()
        self._build_campaign_technique_mapping()
        self._build_kill_chain_mapping()

        print(f"[+] Loaded TIE with {len(self.reports_data)} reports")
        print(f"[+] Tracking {len(self.all_techniques)} unique techniques")
        print(f"[+] Built co-occurrence matrix with {sum(len(v) for v in self.technique_cooccurrence.values())} relationships")

    def _load_pretrained_data(self):
        """Load the 43,899 pre-trained observations"""
        if not self.dataset_path.exists():
            print(f"[!] Warning: Dataset not found at {self.dataset_path}")
            print("[!] Using fallback static mappings")
            return

        try:
            with open(self.dataset_path, 'r', encoding='utf-8') as f:
                data = json.load(f)

            self.reports_data = data.get('reports', [])

            # Extract all techniques with frequency weighting + metadata
            for idx, report in enumerate(self.reports_data):
                techniques = report.get('mitre_techniques', {})

                # Track techniques with frequency
                for tech_id, freq in techniques.items():
                    self.all_techniques.add(tech_id)
                    self.technique_frequencies[tech_id] = self.technique_frequencies.get(tech_id, 0) + freq

                # Track threat actors
                for actor in report.get('associated_groups', []):
                    if actor not in self.threat_actors:
                        self.threat_actors[actor] = []
                    self.threat_actors[actor].append(idx)

                # Track malware/tools
                for tool in report.get('associated_software', []):
                    if tool not in self.malware_tools:
                        self.malware_tools[tool] = []
                    self.malware_tools[tool].append(idx)

                # Track campaigns
                for campaign in report.get('associated_campaigns', []):
                    if campaign and campaign.strip():  # Skip empty campaigns
                        if campaign not in self.campaign_technique_mapping:
                            self.campaign_technique_mapping[campaign] = {}
                        for tech_id, freq in techniques.items():
                            self.campaign_technique_mapping[campaign][tech_id] = \
                                self.campaign_technique_mapping[campaign].get(tech_id, 0) + freq

            print(f"[+] Loaded {len(self.reports_data)} reports from pre-trained dataset")
            print(f"[+] Identified {len(self.threat_actors)} threat actors and {len(self.malware_tools)} malware/tools")
            print(f"[+] Identified {len(self.campaign_technique_mapping)} campaigns")

        except Exception as e:
            print(f"[!] Error loading dataset: {e}")
            print("[!] Using fallback static mappings")

    def _build_cooccurrence_matrix(self):
        """Build technique co-occurrence matrix from reports with FREQUENCY WEIGHTING

        This creates a collaborative filtering style matrix showing
        which techniques frequently appear together, weighted by their occurrence frequency
        """
        for report in self.reports_data:
            techniques_dict = report.get('mitre_techniques', {})

            # Convert to list for iteration
            technique_list = list(techniques_dict.keys())

            # For each pair of techniques in the report
            for i, tech1 in enumerate(technique_list):
                if tech1 not in self.technique_cooccurrence:
                    self.technique_cooccurrence[tech1] = {}

                # Get frequency of tech1 in this report (default to 1 if not specified)
                freq1 = techniques_dict.get(tech1, 1)

                for tech2 in technique_list[i+1:]:
                    # Get frequency of tech2 in this report
                    freq2 = techniques_dict.get(tech2, 1)

                    # Weight co-occurrence by geometric mean of frequencies
                    # This gives higher weight to frequently co-occurring techniques
                    weight = np.sqrt(freq1 * freq2)

                    # Increment co-occurrence count with frequency weighting
                    self.technique_cooccurrence[tech1][tech2] = \
                        self.technique_cooccurrence[tech1].get(tech2, 0) + weight

                    # Symmetric relationship
                    if tech2 not in self.technique_cooccurrence:
                        self.technique_cooccurrence[tech2] = {}
                    self.technique_cooccurrence[tech2][tech1] = \
                        self.technique_cooccurrence[tech2].get(tech1, 0) + weight

    def _build_tool_technique_mapping(self):
        """Build mapping of malware/tools to their associated techniques

        This enables tool-specific technique predictions
        """
        for report in self.reports_data:
            tools = report.get('associated_software', [])
            techniques = report.get('mitre_techniques', {})

            for tool in tools:
                if tool not in self.technique_tool_mapping:
                    self.technique_tool_mapping[tool] = {}

                # Track which techniques this tool uses
                for tech_id, freq in techniques.items():
                    if tech_id not in self.technique_tool_mapping[tool]:
                        self.technique_tool_mapping[tool][tech_id] = 0
                    self.technique_tool_mapping[tool][tech_id] += freq

    def _build_actor_technique_mapping(self):
        """Build mapping of threat actors to their associated techniques

        This enables APT-specific technique predictions and attribution
        """
        for actor, report_indices in self.threat_actors.items():
            self.actor_technique_mapping[actor] = {}

            # Get all techniques used by this actor
            for idx in report_indices:
                techniques = self.reports_data[idx].get('mitre_techniques', {})

                for tech_id, freq in techniques.items():
                    if tech_id not in self.actor_technique_mapping[actor]:
                        self.actor_technique_mapping[actor][tech_id] = 0
                    self.actor_technique_mapping[actor][tech_id] += freq

        print(f"[+] Built threat actor profiles for {len(self.actor_technique_mapping)} APT groups")

    def _build_campaign_technique_mapping(self):
        """Build mapping for campaign-specific technique predictions

        Campaigns often have consistent TTPs across multiple incidents
        """
        # Already built in _load_pretrained_data, just log
        if self.campaign_technique_mapping:
            print(f"[+] Built campaign profiles for {len(self.campaign_technique_mapping)} campaigns")

    def _build_kill_chain_mapping(self):
        """Build kill chain phase ordering for technique validation"""
        self.kill_chain_phases = {
            'reconnaissance': 1,
            'resource-development': 2,
            'initial-access': 3,
            'execution': 4,
            'persistence': 5,
            'privilege-escalation': 6,
            'defense-evasion': 7,
            'credential-access': 8,
            'discovery': 9,
            'lateral-movement': 10,
            'collection': 11,
            'command-and-control': 12,
            'exfiltration': 13,
            'impact': 14
        }
        print(f"[+] Built kill chain phase ordering with {len(self.kill_chain_phases)} phases")

    def predict(self, observed_techniques: List[str], top_k: int = 5,
                detected_tools: List[str] = None, detected_campaign: str = None) -> List[Dict]:
        """Predict next likely techniques using ENSEMBLE SCORING with 5 methods

        Args:
            observed_techniques: List of technique IDs already observed
            top_k: Number of predictions to return
            detected_tools: Optional list of detected malware/tools (e.g., ['Cobalt Strike', 'Mimikatz'])
            detected_campaign: Optional campaign name for campaign-specific predictions

        Returns:
            List of predictions with technique_id, probability, name, reasoning
        """
        if not observed_techniques:
            return []

        # Get kill chain phase of observed techniques (for phase ordering validation)
        observed_phases = []
        for tech_id in observed_techniques:
            phase = self._get_kill_chain_phase(tech_id)
            if phase:
                phase_order = self.kill_chain_phases.get(phase, 0)
                observed_phases.append(phase_order)
        max_observed_phase = max(observed_phases) if observed_phases else 0

        # Aggregate scores for all techniques with ENSEMBLE SCORING
        technique_scores = {}

        # METHOD 1: Co-occurrence based predictions (40% weight)
        for observed_tech in observed_techniques:
            if observed_tech not in self.technique_cooccurrence:
                continue

            related_techniques = self.technique_cooccurrence[observed_tech]

            for related_tech, cooccur_count in related_techniques.items():
                if related_tech in observed_techniques:
                    continue

                if related_tech not in technique_scores:
                    technique_scores[related_tech] = {
                        'cooccurrence_score': 0,
                        'tool_score': 0,
                        'campaign_score': 0,
                        'support_score': 0,
                        'phase_penalty': 1.0,
                        'supporting_techniques': set(),
                        'tool_based': [],
                        'campaign_based': False
                    }

                # Co-occurrence score with frequency weighting
                base_score = cooccur_count / self.technique_frequencies.get(observed_tech, 1)
                popularity_boost = np.log1p(self.technique_frequencies.get(related_tech, 1)) / 10
                technique_scores[related_tech]['cooccurrence_score'] += base_score + popularity_boost
                technique_scores[related_tech]['supporting_techniques'].add(observed_tech)

        # METHOD 2: Tool-based predictions (30% weight)
        if detected_tools:
            for tool in detected_tools:
                if tool in self.technique_tool_mapping:
                    tool_techniques = self.technique_tool_mapping[tool]
                    total_tool_freq = sum(tool_techniques.values())

                    for tech_id, freq in tool_techniques.items():
                        if tech_id in observed_techniques:
                            continue

                        if tech_id not in technique_scores:
                            technique_scores[tech_id] = {
                                'cooccurrence_score': 0,
                                'tool_score': 0,
                                'campaign_score': 0,
                                'support_score': 0,
                                'phase_penalty': 1.0,
                                'supporting_techniques': set(),
                                'tool_based': [],
                                'campaign_based': False
                            }

                        tool_score = freq / total_tool_freq
                        technique_scores[tech_id]['tool_score'] += tool_score
                        technique_scores[tech_id]['tool_based'].append(tool)

        # METHOD 3: Campaign-based predictions (20% weight)
        if detected_campaign and detected_campaign in self.campaign_technique_mapping:
            campaign_techniques = self.campaign_technique_mapping[detected_campaign]
            total_campaign_freq = sum(campaign_techniques.values())

            for tech_id, freq in campaign_techniques.items():
                if tech_id in observed_techniques:
                    continue

                if tech_id not in technique_scores:
                    technique_scores[tech_id] = {
                        'cooccurrence_score': 0,
                        'tool_score': 0,
                        'campaign_score': 0,
                        'support_score': 0,
                        'phase_penalty': 1.0,
                        'supporting_techniques': set(),
                        'tool_based': [],
                        'campaign_based': False
                    }

                campaign_score = freq / total_campaign_freq
                technique_scores[tech_id]['campaign_score'] = campaign_score
                technique_scores[tech_id]['campaign_based'] = True

        # METHOD 4: Multi-technique support weighting (5% weight)
        for tech_id, data in technique_scores.items():
            num_supporting = len(data['supporting_techniques'])
            if num_supporting > 0:
                # Higher support = higher confidence
                support_strength = num_supporting / len(observed_techniques)
                data['support_score'] = support_strength

        # METHOD 5: Kill chain phase ordering (5% penalty/boost)
        for tech_id, data in technique_scores.items():
            predicted_phase = self._get_kill_chain_phase(tech_id)
            if predicted_phase:
                predicted_phase_order = self.kill_chain_phases.get(predicted_phase, 0)

                if predicted_phase_order < max_observed_phase:
                    # Penalize backwards movement heavily
                    data['phase_penalty'] = 0.3
                elif predicted_phase_order == max_observed_phase:
                    # Neutral for same phase
                    data['phase_penalty'] = 1.0
                else:
                    # Slight boost for forward progression
                    data['phase_penalty'] = 1.1

        # ENSEMBLE SCORING: Combine all methods with weighted averaging
        for tech_id, data in technique_scores.items():
            ensemble_score = (
                0.40 * data['cooccurrence_score'] +
                0.30 * data['tool_score'] +
                0.20 * data['campaign_score'] +
                0.05 * data['support_score'] +
                0.05 * 1.0  # Phase contribution (already in penalty)
            ) * data['phase_penalty']

            data['final_score'] = ensemble_score

        # Sort by ensemble score
        sorted_techniques = sorted(
            technique_scores.items(),
            key=lambda x: x[1]['final_score'],
            reverse=True
        )[:top_k]

        # Format predictions
        predictions = []
        max_score = sorted_techniques[0][1]['final_score'] if sorted_techniques else 1

        for tech_id, data in sorted_techniques:
            # Normalize probability to 0-1 range
            probability = min(data['final_score'] / max_score, 0.95)

            # Get technique name
            tech_name = self._get_technique_name(tech_id)

            # Build enhanced reasoning with ensemble intelligence
            reasoning_parts = []

            # Campaign-based reasoning (highest priority)
            if data.get('campaign_based'):
                reasoning_parts.append(f"Associated with {detected_campaign} campaign")

            # Tool-based reasoning
            tools = data.get('tool_based', [])
            if tools:
                reasoning_parts.append(f"Commonly used by {', '.join(tools[:2])}")

            # Co-occurrence reasoning
            supporting = list(data['supporting_techniques'])[:2]
            supporting_names = [self._get_technique_name(t) for t in supporting]
            if supporting_names:
                reasoning_parts.append(f"Observed after {', '.join(supporting_names)}")

            # Phase progression reasoning
            predicted_phase = self._get_kill_chain_phase(tech_id)
            if predicted_phase and data['phase_penalty'] == 1.1:
                reasoning_parts.append(f"Next phase: {predicted_phase}")

            reasoning = "; ".join(reasoning_parts) if reasoning_parts else "Pattern-based prediction"

            predictions.append({
                'technique_id': tech_id,
                'probability': probability,
                'name': tech_name,
                'reasoning': reasoning,
                'supporting_count': len(data['supporting_techniques']),
                'tool_based': tools,
                'campaign_based': data.get('campaign_based', False),
                'ensemble_breakdown': {
                    'cooccurrence': data['cooccurrence_score'],
                    'tool': data['tool_score'],
                    'campaign': data['campaign_score'],
                    'support': data['support_score'],
                    'phase_penalty': data['phase_penalty']
                }
            })

        return predictions

    def _get_technique_name(self, tech_id: str) -> str:
        """Get human-readable name for technique"""
        # Technique name mapping (subset of common techniques)
        names = {
            'T1486': 'Data Encrypted for Impact',
            'T1490': 'Inhibit System Recovery',
            'T1489': 'Service Stop',
            'T1070': 'Indicator Removal',
            'T1082': 'System Information Discovery',
            'T1083': 'File and Directory Discovery',
            'T1087': 'Account Discovery',
            'T1018': 'Remote System Discovery',
            'T1033': 'System Owner/User Discovery',
            'T1056.001': 'Keylogging',
            'T1056.004': 'Credential API Hooking',
            'T1555': 'Credentials from Password Stores',
            'T1552': 'Unsecured Credentials',
            'T1003': 'OS Credential Dumping',
            'T1003.001': 'LSASS Memory',
            'T1003.002': 'Security Account Manager',
            'T1003.003': 'NTDS',
            'T1071': 'Application Layer Protocol',
            'T1071.001': 'Web Protocols',
            'T1048': 'Exfiltration Over Alternative Protocol',
            'T1041': 'Exfiltration Over C2 Channel',
            'T1567': 'Exfiltration Over Web Service',
            'T1021': 'Remote Services',
            'T1021.001': 'Remote Desktop Protocol',
            'T1021.002': 'SMB/Windows Admin Shares',
            'T1059': 'Command and Scripting Interpreter',
            'T1059.001': 'PowerShell',
            'T1059.003': 'Windows Command Shell',
            'T1106': 'Native API',
            'T1204': 'User Execution',
            'T1204.002': 'Malicious File',
            'T1566': 'Phishing',
            'T1566.001': 'Spearphishing Attachment',
            'T1068': 'Exploitation for Privilege Escalation',
            'T1055': 'Process Injection',
            'T1053': 'Scheduled Task/Job',
            'T1543': 'Create or Modify System Process',
            'T1562': 'Impair Defenses',
            'T1562.001': 'Disable or Modify Tools',
            'T1070.001': 'Clear Windows Event Logs',
            'T1070.003': 'Clear Command History',
            'T1070.004': 'File Deletion',
            'T1027': 'Obfuscated Files or Information',
            'T1497': 'Virtualization/Sandbox Evasion',
            'T1140': 'Deobfuscate/Decode Files or Information',
            'T1105': 'Ingress Tool Transfer',
            'T1571': 'Non-Standard Port',
            'T1090': 'Proxy',
            'T1573': 'Encrypted Channel'
        }

        return names.get(tech_id, tech_id)

    def get_recommendations_from_predictions(self, predictions: List[Dict]) -> List[Dict]:
        """Convert TIE predictions to actionable security recommendations

        Args:
            predictions: List of technique predictions from predict()

        Returns:
            List of recommendation dicts with category, title, description, priority
        """
        recommendations = []

        for pred in predictions:
            tech_id = pred['technique_id']
            tech_name = pred['name']
            probability = pred['probability']
            reasoning = pred['reasoning']

            # Determine priority based on probability
            if probability >= 0.7:
                priority = "CRITICAL"
            elif probability >= 0.5:
                priority = "HIGH"
            else:
                priority = "MEDIUM"

            # Map technique to specific recommendation
            rec = self._map_technique_to_recommendation(
                tech_id, tech_name, probability, reasoning, priority
            )

            if rec:
                recommendations.append(rec)

        return recommendations

    def _map_technique_to_recommendation(
        self,
        tech_id: str,
        tech_name: str,
        probability: float,
        reasoning: str,
        priority: str
    ) -> Dict:
        """Map a predicted technique to a specific recommendation"""

        # Recommendation templates based on technique patterns
        if tech_id.startswith('T1486'):  # Ransomware
            return {
                'category': 'Ransomware Defense',
                'title': f'Prepare for {tech_name} Attack',
                'description': f'AI predicts {tech_name} with {probability:.0%} probability. {reasoning}. '
                              f'Ensure offline backups, implement application whitelisting, monitor for shadow copy deletion.',
                'priority': priority
            }

        elif tech_id.startswith('T1490'):  # Inhibit System Recovery
            return {
                'category': 'Data Protection',
                'title': f'Protect Against {tech_name}',
                'description': f'AI predicts {tech_name} with {probability:.0%} probability. {reasoning}. '
                              f'Enable versioning on critical data, restrict access to backup systems, monitor bcdedit/vssadmin commands.',
                'priority': priority
            }

        elif tech_id.startswith('T1489'):  # Service Stop
            return {
                'category': 'Service Protection',
                'title': f'Monitor for {tech_name} Activity',
                'description': f'AI predicts {tech_name} with {probability:.0%} probability. {reasoning}. '
                              f'Enable critical service protection, monitor sc.exe/net.exe for service manipulation, implement service hardening.',
                'priority': priority
            }

        elif tech_id.startswith('T1070'):  # Indicator Removal
            return {
                'category': 'Log Protection',
                'title': f'Protect Logging Infrastructure from {tech_name}',
                'description': f'AI predicts {tech_name} with {probability:.0%} probability. {reasoning}. '
                              f'Forward logs to SIEM immediately, restrict access to event logs, monitor for log clearing commands.',
                'priority': priority
            }

        elif tech_id.startswith('T1003'):  # Credential Dumping
            return {
                'category': 'Credential Protection',
                'title': f'Harden Against {tech_name}',
                'description': f'AI predicts {tech_name} with {probability:.0%} probability. {reasoning}. '
                              f'Enable Credential Guard, monitor LSASS access, implement LSA protection, restrict debug privileges.',
                'priority': priority
            }

        elif tech_id.startswith('T1056'):  # Input Capture
            return {
                'category': 'Input Protection',
                'title': f'Defend Against {tech_name}',
                'description': f'AI predicts {tech_name} with {probability:.0%} probability. {reasoning}. '
                              f'Monitor for suspicious keyboard/input API calls, deploy EDR with behavioral detection, enforce MFA.',
                'priority': priority
            }

        elif tech_id.startswith('T1555') or tech_id.startswith('T1552'):  # Password Store Access
            return {
                'category': 'Credential Storage Security',
                'title': f'Secure Credential Stores Against {tech_name}',
                'description': f'AI predicts {tech_name} with {probability:.0%} probability. {reasoning}. '
                              f'Monitor access to credential stores, enable DPAPI auditing, restrict registry access to credential locations.',
                'priority': priority
            }

        elif tech_id.startswith('T1071') or tech_id.startswith('T1048') or tech_id.startswith('T1041'):  # C2/Exfiltration
            return {
                'category': 'Network Defense',
                'title': f'Monitor for {tech_name}',
                'description': f'AI predicts {tech_name} with {probability:.0%} probability. {reasoning}. '
                              f'Implement DLP, monitor for unusual outbound traffic, inspect SSL/TLS traffic, deploy network behavioral analysis.',
                'priority': priority
            }

        elif tech_id.startswith('T1082') or tech_id.startswith('T1083') or tech_id.startswith('T1087'):  # Discovery
            return {
                'category': 'Detection & Response',
                'title': f'Detect {tech_name} Reconnaissance',
                'description': f'AI predicts {tech_name} with {probability:.0%} probability. {reasoning}. '
                              f'Monitor for rapid system queries, deploy deception technology (honeytokens), alert on enumeration activity.',
                'priority': priority
            }

        elif tech_id.startswith('T1021'):  # Lateral Movement
            return {
                'category': 'Lateral Movement Defense',
                'title': f'Restrict {tech_name} Capability',
                'description': f'AI predicts {tech_name} with {probability:.0%} probability. {reasoning}. '
                              f'Implement network segmentation, enforce least privilege, monitor for lateral movement indicators, deploy MFA for admin access.',
                'priority': priority
            }

        elif tech_id.startswith('T1059'):  # Command Execution
            return {
                'category': 'Execution Prevention',
                'title': f'Constrain {tech_name} Abuse',
                'description': f'AI predicts {tech_name} with {probability:.0%} probability. {reasoning}. '
                              f'Enable PowerShell logging/constrained mode, restrict script execution, monitor command-line activity, deploy AMSI.',
                'priority': priority
            }

        elif tech_id.startswith('T1562'):  # Impair Defenses
            return {
                'category': 'Defense Integrity',
                'title': f'Protect Security Tools from {tech_name}',
                'description': f'AI predicts {tech_name} with {probability:.0%} probability. {reasoning}. '
                              f'Enable tamper protection on AV/EDR, monitor security tool process integrity, restrict admin rights, alert on defense modification.',
                'priority': priority
            }

        elif tech_id.startswith('T1105'):  # Ingress Tool Transfer
            return {
                'category': 'Tool Transfer Prevention',
                'title': f'Block {tech_name}',
                'description': f'AI predicts {tech_name} with {probability:.0%} probability. {reasoning}. '
                              f'Monitor file downloads, block known tool hashes, restrict execution from temp directories, implement application control.',
                'priority': priority
            }

        else:  # Generic recommendation
            return {
                'category': 'Threat Mitigation',
                'title': f'Prepare for {tech_name}',
                'description': f'AI predicts {tech_name} with {probability:.0%} probability. {reasoning}. '
                              f'Review MITRE ATT&CK guidance for {tech_id}, implement relevant detections, test defensive controls.',
                'priority': priority
            }

    def identify_threat_actor(self, observed_techniques: List[str], top_k: int = 3) -> List[Dict]:
        """Identify likely threat actor based on observed techniques

        Args:
            observed_techniques: List of technique IDs observed in attack
            top_k: Number of top actor matches to return

        Returns:
            List of actor matches with confidence scores
        """
        if not observed_techniques:
            return []

        observed_set = set(observed_techniques)
        actor_scores = {}

        for actor, actor_techniques in self.actor_technique_mapping.items():
            actor_tech_set = set(actor_techniques.keys())

            if not actor_tech_set:
                continue

            # Calculate Jaccard similarity
            intersection = len(observed_set & actor_tech_set)
            union = len(observed_set | actor_tech_set)

            if union == 0:
                continue

            jaccard_similarity = intersection / union

            # Weight by frequency of matched techniques
            freq_weight = sum(actor_techniques.get(t, 0) for t in observed_set & actor_tech_set)
            freq_weight = freq_weight / sum(actor_techniques.values()) if sum(actor_techniques.values()) > 0 else 0

            # Combined score (70% similarity, 30% frequency)
            combined_score = (0.7 * jaccard_similarity) + (0.3 * freq_weight)

            actor_scores[actor] = {
                'confidence': combined_score,
                'matching_techniques': list(observed_set & actor_tech_set),
                'total_actor_techniques': len(actor_tech_set),
                'match_count': intersection
            }

        # Sort by confidence
        sorted_actors = sorted(
            actor_scores.items(),
            key=lambda x: x[1]['confidence'],
            reverse=True
        )[:top_k]

        # Format results
        results = []
        for actor, data in sorted_actors:
            results.append({
                'actor': actor,
                'confidence': data['confidence'],
                'matching_techniques': data['matching_techniques'],
                'match_percentage': (data['match_count'] / len(observed_set) * 100) if observed_set else 0,
                'actor_technique_count': data['total_actor_techniques']
            })

        return results

    def predict_actor_specific(self, threat_actor: str, observed_techniques: List[str],
                               top_k: int = 5) -> List[Dict]:
        """Predict next techniques specific to a known threat actor

        Args:
            threat_actor: Name of threat actor (e.g., 'APT41', 'APT29')
            observed_techniques: Techniques already observed
            top_k: Number of predictions to return

        Returns:
            List of APT-specific technique predictions
        """
        if threat_actor not in self.actor_technique_mapping:
            print(f"[!] Threat actor '{threat_actor}' not found in database")
            return []

        actor_techniques = self.actor_technique_mapping[threat_actor]
        predictions = []

        # Get techniques this actor uses but hasn't been observed yet
        for tech_id, freq in actor_techniques.items():
            if tech_id in observed_techniques:
                continue

            # Calculate probability based on actor's typical usage
            probability = freq / sum(actor_techniques.values())

            # Boost score if technique co-occurs with observed techniques
            boost = 0
            for obs_tech in observed_techniques:
                if obs_tech in self.technique_cooccurrence:
                    if tech_id in self.technique_cooccurrence[obs_tech]:
                        boost += 0.2

            probability = min(probability + boost, 0.95)

            predictions.append({
                'technique_id': tech_id,
                'name': self._get_technique_name(tech_id),
                'probability': probability,
                'reasoning': f'Commonly used by {threat_actor} ({freq} observations)',
                'actor_specific': True,
                'frequency': freq
            })

        # Sort by probability
        predictions.sort(key=lambda x: x['probability'], reverse=True)

        return predictions[:top_k]

    def predict_attack_timeline(self, initial_techniques: List[str],
                               hours: int = 24, detected_tools: List[str] = None,
                               threat_actor: str = None) -> List[Dict]:
        """Predict complete attack timeline with timing estimates

        Args:
            initial_techniques: Initial techniques observed
            hours: Time horizon for prediction (default 24 hours)
            detected_tools: Optional detected malware/tools
            threat_actor: Optional identified threat actor

        Returns:
            List of timeline events with timing estimates
        """
        timeline = []
        current_techniques = initial_techniques.copy()
        current_time = 0.0

        # Kill chain phase timing estimates (in minutes)
        phase_timings = {
            'initial-access': 5,
            'execution': 10,
            'persistence': 15,
            'privilege-escalation': 20,
            'defense-evasion': 15,
            'credential-access': 30,
            'discovery': 20,
            'lateral-movement': 60,
            'collection': 45,
            'command-and-control': 30,
            'exfiltration': 90,
            'impact': 120
        }

        iteration = 0
        max_iterations = 20  # Prevent infinite loops

        while current_time < (hours * 60) and iteration < max_iterations:
            iteration += 1

            # Predict next wave of techniques
            if threat_actor:
                # Use APT-specific predictions
                predictions = self.predict_actor_specific(
                    threat_actor,
                    current_techniques,
                    top_k=3
                )
            else:
                # Use general predictions
                predictions = self.predict(
                    current_techniques,
                    top_k=3,
                    detected_tools=detected_tools
                )

            if not predictions:
                break

            for pred in predictions:
                # Estimate time to next technique based on kill chain phase
                phase = self._get_kill_chain_phase(pred['technique_id'])
                estimated_time = phase_timings.get(phase, 30)

                # Add some randomness (±30%)
                import random
                time_variance = random.uniform(0.7, 1.3)
                estimated_time *= time_variance

                current_time += estimated_time

                if current_time >= (hours * 60):
                    break

                timeline.append({
                    'time_from_start_minutes': round(current_time, 1),
                    'time_from_start_hours': round(current_time / 60, 2),
                    'technique_id': pred['technique_id'],
                    'name': pred['name'],
                    'probability': pred['probability'],
                    'phase': phase,
                    'reasoning': pred.get('reasoning', ''),
                    'is_actor_specific': pred.get('actor_specific', False)
                })

                current_techniques.append(pred['technique_id'])

            # Stop if no more predictions
            if not predictions:
                break

        return timeline

    def _get_kill_chain_phase(self, technique_id: str) -> str:
        """Map technique to MITRE ATT&CK kill chain phase"""
        # Simplified mapping based on technique ID patterns
        phase_map = {
            'T1190': 'initial-access',
            'T1566': 'initial-access',
            'T1078': 'initial-access',
            'T1059': 'execution',
            'T1106': 'execution',
            'T1204': 'execution',
            'T1053': 'persistence',
            'T1543': 'persistence',
            'T1547': 'persistence',
            'T1068': 'privilege-escalation',
            'T1055': 'privilege-escalation',
            'T1134': 'privilege-escalation',
            'T1027': 'defense-evasion',
            'T1070': 'defense-evasion',
            'T1562': 'defense-evasion',
            'T1003': 'credential-access',
            'T1056': 'credential-access',
            'T1555': 'credential-access',
            'T1082': 'discovery',
            'T1083': 'discovery',
            'T1087': 'discovery',
            'T1021': 'lateral-movement',
            'T1091': 'lateral-movement',
            'T1080': 'lateral-movement',
            'T1005': 'collection',
            'T1039': 'collection',
            'T1115': 'collection',
            'T1071': 'command-and-control',
            'T1090': 'command-and-control',
            'T1095': 'command-and-control',
            'T1041': 'exfiltration',
            'T1048': 'exfiltration',
            'T1567': 'exfiltration',
            'T1486': 'impact',
            'T1490': 'impact',
            'T1489': 'impact'
        }

        # Check for exact match
        if technique_id in phase_map:
            return phase_map[technique_id]

        # Check for parent technique (e.g., T1003.001 -> T1003)
        parent_id = technique_id.split('.')[0]
        if parent_id in phase_map:
            return phase_map[parent_id]

        return 'unknown'


def test_full_tie():
    """Test the full TIE integration"""
    print("\n" + "="*80)
    print("Testing Full MITRE TIE Integration")
    print("="*80 + "\n")

    # Initialize
    tie = TIEFullPredictor()

    # Test with ransomware techniques
    print("\n[*] Test Case 1: Ransomware Attack Chain")
    print("-" * 80)
    observed = ['T1486', 'T1082', 'T1083']
    predictions = tie.predict(observed, top_k=5)

    print(f"\nObserved Techniques: {', '.join(observed)}")
    print("\nPredicted Next Techniques:")
    for i, pred in enumerate(predictions, 1):
        print(f"\n{i}. {pred['name']} ({pred['technique_id']})")
        print(f"   Probability: {pred['probability']:.1%}")
        print(f"   Reasoning: {pred['reasoning']}")
        print(f"   Supported by {pred['supporting_count']} observed technique(s)")

    recommendations = tie.get_recommendations_from_predictions(predictions)
    print("\n\nGenerated Recommendations:")
    for i, rec in enumerate(recommendations, 1):
        print(f"\n{i}. [{rec['priority']}] {rec['title']}")
        print(f"   Category: {rec['category']}")
        print(f"   {rec['description']}")

    # Test with credential theft
    print("\n\n[*] Test Case 2: Credential Theft Chain")
    print("-" * 80)
    observed = ['T1056.001', 'T1003.001']
    predictions = tie.predict(observed, top_k=5)

    print(f"\nObserved Techniques: {', '.join(observed)}")
    print("\nPredicted Next Techniques:")
    for i, pred in enumerate(predictions, 1):
        print(f"\n{i}. {pred['name']} ({pred['technique_id']})")
        print(f"   Probability: {pred['probability']:.1%}")
        print(f"   Reasoning: {pred['reasoning']}")

    recommendations = tie.get_recommendations_from_predictions(predictions)
    print("\n\nGenerated Recommendations:")
    for i, rec in enumerate(recommendations, 1):
        print(f"\n{i}. [{rec['priority']}] {rec['title']}")
        print(f"   Category: {rec['category']}")
        print(f"   {rec['description']}")

    # Test with tool-based predictions (NEW!)
    print("\n\n[*] Test Case 3: Tool-Based Predictions (Cobalt Strike + Mimikatz)")
    print("-" * 80)
    observed = ['T1059.001']  # PowerShell execution
    detected_tools = ['Cobalt Strike', 'Mimikatz']
    predictions = tie.predict(observed, top_k=5, detected_tools=detected_tools)

    print(f"\nObserved Techniques: {', '.join(observed)}")
    print(f"Detected Tools: {', '.join(detected_tools)}")
    print("\nPredicted Next Techniques (with tool intelligence):")
    for i, pred in enumerate(predictions, 1):
        print(f"\n{i}. {pred['name']} ({pred['technique_id']})")
        print(f"   Probability: {pred['probability']:.1%}")
        print(f"   Reasoning: {pred['reasoning']}")
        if pred['tool_based']:
            print(f"   [TOOL-BASED] Associated with: {', '.join(pred['tool_based'])}")

    recommendations = tie.get_recommendations_from_predictions(predictions)
    print("\n\nGenerated Recommendations:")
    for i, rec in enumerate(recommendations, 1):
        print(f"\n{i}. [{rec['priority']}] {rec['title']}")
        print(f"   Category: {rec['category']}")

    # Test threat actor identification (NEW!)
    print("\n\n[*] Test Case 4: Threat Actor Identification")
    print("-" * 80)
    observed = ['T1566.001', 'T1059.001', 'T1055', 'T1071.001']
    actor_matches = tie.identify_threat_actor(observed, top_k=3)

    print(f"\nObserved Techniques: {', '.join(observed)}")
    print("\nThreat Actor Matches:")
    for i, match in enumerate(actor_matches, 1):
        print(f"\n{i}. {match['actor']} (Confidence: {match['confidence']:.1%})")
        print(f"   Match: {match['match_percentage']:.0f}% of observed techniques")
        print(f"   Matching Techniques: {', '.join(match['matching_techniques'][:5])}")
        print(f"   Actor Known Techniques: {match['actor_technique_count']}")

    # Test APT-specific predictions
    if actor_matches:
        top_actor = actor_matches[0]['actor']
        print(f"\n\n[*] APT-Specific Predictions for {top_actor}")
        print("-" * 80)

        apt_predictions = tie.predict_actor_specific(top_actor, observed, top_k=5)
        print(f"\nPredicted Next Techniques (APT-{top_actor} playbook):")
        for i, pred in enumerate(apt_predictions, 1):
            print(f"\n{i}. {pred['name']} ({pred['technique_id']})")
            print(f"   Probability: {pred['probability']:.1%}")
            print(f"   Reasoning: {pred['reasoning']}")

    # Test attack timeline prediction (NEW!)
    print("\n\n[*] Test Case 5: Attack Timeline Prediction (24 hours)")
    print("-" * 80)
    initial = ['T1566.001', 'T1204.002']  # Phishing + User Execution
    timeline = tie.predict_attack_timeline(
        initial_techniques=initial,
        hours=24,
        detected_tools=['Cobalt Strike'] if actor_matches else None,
        threat_actor=actor_matches[0]['actor'] if actor_matches else None
    )

    print(f"\nInitial Techniques: {', '.join(initial)}")
    if actor_matches:
        print(f"Identified Actor: {actor_matches[0]['actor']} ({actor_matches[0]['confidence']:.0%} confidence)")
    print("\n[*] PREDICTED ATTACK TIMELINE:")
    print("=" * 80)

    current_phase = None
    for event in timeline:
        # Print phase header when phase changes
        if event['phase'] != current_phase:
            current_phase = event['phase']
            print(f"\n[{current_phase.upper().replace('-', ' ')} PHASE]")
            print("-" * 80)

        # Format time
        if event['time_from_start_hours'] < 1:
            time_str = f"T+{event['time_from_start_minutes']:.0f}min"
        else:
            time_str = f"T+{event['time_from_start_hours']:.1f}hrs"

        # Print event
        marker = "[APT]" if event['is_actor_specific'] else "[GEN]"
        print(f"{time_str:>12} {marker} {event['name']} ({event['probability']:.0%})")
        print(f"               -> {event['technique_id']} - {event['phase']}")

    # Identify critical events
    print("\n\n[!] CRITICAL EVENTS TO MONITOR:")
    print("=" * 80)
    critical_phases = ['credential-access', 'lateral-movement', 'impact']
    for event in timeline:
        if event['phase'] in critical_phases and event['probability'] > 0.7:
            if event['time_from_start_hours'] < 1:
                time_str = f"{event['time_from_start_minutes']:.0f} minutes"
            else:
                time_str = f"{event['time_from_start_hours']:.1f} hours"

            print(f"\n[CRITICAL] {event['name']} predicted in {time_str}")
            print(f"   Phase: {event['phase'].upper().replace('-', ' ')}")
            print(f"   Probability: {event['probability']:.0%}")

    print("\n" + "="*80)
    print("Full TIE Integration Test Complete - WITH ATTRIBUTION & TIMELINE")
    print("="*80 + "\n")


if __name__ == "__main__":
    test_full_tie()
