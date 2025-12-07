#!/usr/bin/env python3
"""
GenDFIR - LLM-based Timeline Analysis
Uses LLM with RAG to explain attack scenarios and reconstruct timelines
Reference: "Advancing Cyber Incident Timeline Analysis"
"""

import json
import logging
from typing import List, Dict, Optional, Tuple
from datetime import datetime

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class LLMAnalyzer:
    """
    LLM-based analyzer for incident timeline reconstruction
    Uses RAG (Retrieval Augmented Generation) with vector database
    """

    def __init__(
        self,
        vector_db: Optional['VectorDatabase'] = None,
        model_name: str = "mock",
        max_context_logs: int = 20
    ):
        """
        Initialize LLM analyzer

        Args:
            vector_db: VectorDatabase instance for RAG
            model_name: LLM model name (currently mock)
            max_context_logs: Maximum logs to include in context
        """
        self.vector_db = vector_db
        self.model_name = model_name
        self.max_context_logs = max_context_logs

        # Mock mode (for demonstration without actual LLM API)
        self.mock_mode = True

        logger.info(f"Initialized LLM Analyzer (mode: {'mock' if self.mock_mode else 'real'})")

    def analyze_anomaly(
        self,
        anomaly_graph: 'ProvenanceGraph',
        anomaly_score: float,
        affected_entities: List[str]
    ) -> Dict:
        """
        Analyze anomalous provenance graph and generate explanation

        Args:
            anomaly_graph: Anomalous provenance graph
            anomaly_score: Anomaly score from MirGuard
            affected_entities: List of affected node IDs

        Returns:
            Analysis result dictionary
        """
        logger.info(f"Analyzing anomaly (score: {anomaly_score:.2f})...")

        # Step 1: Extract relevant logs from graph
        relevant_logs = self._extract_logs_from_graph(anomaly_graph, affected_entities)

        # Step 2: Retrieve similar historical incidents (RAG)
        similar_incidents = []
        if self.vector_db:
            for log in relevant_logs[:3]:  # Query with top anomalous logs
                results = self.vector_db.search(log, top_k=3)
                similar_incidents.extend(results)

        # Step 3: Build timeline
        timeline = self._build_timeline(relevant_logs)

        # Step 4: Generate LLM explanation
        explanation = self._generate_explanation(
            relevant_logs,
            similar_incidents,
            timeline,
            anomaly_score
        )

        # Step 5: Identify attack techniques
        techniques = self._identify_techniques(relevant_logs)

        # Step 6: Generate recommendations
        recommendations = self._generate_recommendations(techniques)

        return {
            'explanation': explanation,
            'timeline': timeline,
            'techniques': techniques,
            'recommendations': recommendations,
            'similar_incidents': len(similar_incidents),
            'confidence': min(anomaly_score / 3.0, 1.0)  # Normalize to 0-1
        }

    def _extract_logs_from_graph(
        self,
        graph: 'ProvenanceGraph',
        affected_entities: List[str]
    ) -> List[Dict]:
        """Extract log-like entries from provenance graph"""
        logs = []

        # Convert nodes to log format
        for node_id in affected_entities:
            if node_id in graph.nodes:
                node = graph.nodes[node_id]
                log_entry = {
                    'node_id': node_id,
                    'node_type': node.node_type.value,
                    'timestamp': str(node.timestamp) if node.timestamp else 'unknown',
                    **node.attributes
                }
                logs.append(log_entry)

        # Convert edges to log format
        for edge in graph.edges:
            if edge.source in affected_entities or edge.target in affected_entities:
                log_entry = {
                    'operation': edge.edge_type.value,
                    'source': edge.source,
                    'target': edge.target,
                    'timestamp': str(edge.timestamp),
                    **edge.attributes
                }
                logs.append(log_entry)

        return logs

    def _build_timeline(self, logs: List[Dict]) -> List[Dict]:
        """Build chronological timeline from logs"""
        # Sort logs by timestamp
        timestamped_logs = []

        for log in logs:
            timestamp_str = log.get('timestamp', 'unknown')
            try:
                if timestamp_str != 'unknown':
                    timestamp = datetime.fromisoformat(timestamp_str.replace('Z', '+00:00'))
                else:
                    timestamp = None
            except:
                timestamp = None

            timestamped_logs.append((timestamp, log))

        # Sort
        timestamped_logs.sort(key=lambda x: x[0] if x[0] else datetime.min)

        # Create timeline events
        timeline = []
        for i, (timestamp, log) in enumerate(timestamped_logs):
            event = {
                'sequence': i + 1,
                'timestamp': str(timestamp) if timestamp else 'unknown',
                'description': self._generate_event_description(log),
                'severity': self._assess_severity(log),
                'log': log
            }
            timeline.append(event)

        return timeline

    def _generate_event_description(self, log: Dict) -> str:
        """Generate human-readable description of log event"""
        # Extract key information
        if 'operation' in log:
            op = log['operation']
            src = log.get('source', 'unknown')
            tgt = log.get('target', 'unknown')
            return f"Operation: {op} from {src} to {tgt}"

        elif 'node_type' in log:
            node_type = log['node_type']
            if node_type == 'process':
                return f"Process: {log.get('name', 'unknown')} (PID: {log.get('pid', '?')})"
            elif node_type == 'file':
                return f"File: {log.get('path', 'unknown')}"
            elif node_type == 'socket':
                return f"Network: {log.get('dest_ip', 'unknown')}:{log.get('dest_port', '?')}"
            elif node_type == 'registry':
                return f"Registry: {log.get('path', 'unknown')}"

        return "Unknown event"

    def _assess_severity(self, log: Dict) -> str:
        """Assess severity of log event"""
        # Simple heuristic-based severity assessment
        suspicious_keywords = [
            'powershell', 'cmd', 'wscript', 'encoded', 'bypass',
            'invoke', 'downloadstring', 'hidden'
        ]

        log_str = json.dumps(log).lower()

        for keyword in suspicious_keywords:
            if keyword in log_str:
                return 'HIGH'

        if log.get('operation') in ['execute', 'write', 'create']:
            return 'MEDIUM'

        return 'LOW'

    def _generate_explanation(
        self,
        logs: List[Dict],
        similar_incidents: List[Tuple],
        timeline: List[Dict],
        anomaly_score: float
    ) -> str:
        """Generate LLM explanation (mock implementation)"""
        if self.mock_mode:
            return self._mock_generate_explanation(logs, timeline, anomaly_score)

        # Real LLM implementation would go here
        # This would call OpenAI/Anthropic/etc API with prompt
        return "Real LLM not configured"

    def _mock_generate_explanation(
        self,
        logs: List[Dict],
        timeline: List[Dict],
        anomaly_score: float
    ) -> str:
        """Mock explanation generation"""
        num_events = len(timeline)
        high_severity = sum(1 for event in timeline if event['severity'] == 'HIGH')

        explanation = f"""
ATTACK SCENARIO RECONSTRUCTION:

Anomaly Score: {anomaly_score:.2f}/3.0 ({"HIGH" if anomaly_score > 2.0 else "MEDIUM" if anomaly_score > 1.0 else "LOW"} risk)

Timeline Analysis:
- Total events: {num_events}
- High severity events: {high_severity}
- Duration: {timeline[0]['timestamp']} to {timeline[-1]['timestamp']}

Attack Narrative:
The detected anomaly shows suspicious system behavior indicative of potential malicious activity.
"""

        # Add key events
        if high_severity > 0:
            explanation += "\nKey Suspicious Events:\n"
            for event in timeline:
                if event['severity'] == 'HIGH':
                    explanation += f"  [{event['timestamp']}] {event['description']}\n"

        # Add assessment
        if anomaly_score > 2.0:
            explanation += "\nAssessment: HIGH confidence malicious activity detected. Immediate investigation recommended.\n"
        elif anomaly_score > 1.0:
            explanation += "\nAssessment: MEDIUM confidence suspicious activity. Further analysis recommended.\n"
        else:
            explanation += "\nAssessment: LOW confidence anomaly. May be benign unusual behavior.\n"

        return explanation.strip()

    def _identify_techniques(self, logs: List[Dict]) -> List[Dict]:
        """Identify MITRE ATT&CK techniques from logs"""
        techniques = []

        # Simple pattern matching (real implementation would use ML)
        technique_patterns = {
            'T1059': ['powershell', 'cmd', 'bash', 'script'],
            'T1055': ['inject', 'process injection'],
            'T1071': ['http', 'https', 'connect'],
            'T1547': ['registry', 'run', 'startup'],
            'T1204': ['execute', 'user execution']
        }

        detected = set()

        for log in logs:
            log_str = json.dumps(log).lower()

            for technique_id, patterns in technique_patterns.items():
                if any(pattern in log_str for pattern in patterns):
                    if technique_id not in detected:
                        detected.add(technique_id)
                        techniques.append({
                            'id': technique_id,
                            'name': self._get_technique_name(technique_id),
                            'confidence': 0.7
                        })

        return techniques

    def _get_technique_name(self, technique_id: str) -> str:
        """Get MITRE technique name"""
        technique_names = {
            'T1059': 'Command and Scripting Interpreter',
            'T1055': 'Process Injection',
            'T1071': 'Application Layer Protocol',
            'T1547': 'Boot or Logon Autostart Execution',
            'T1204': 'User Execution'
        }
        return technique_names.get(technique_id, 'Unknown Technique')

    def _generate_recommendations(self, techniques: List[Dict]) -> List[str]:
        """Generate security recommendations"""
        recommendations = [
            "Isolate affected systems from network immediately",
            "Collect memory dump and disk image for forensic analysis",
            "Review all user accounts for unauthorized access",
            "Check for persistence mechanisms (registry, scheduled tasks)"
        ]

        # Add technique-specific recommendations
        technique_ids = [t['id'] for t in techniques]

        if 'T1059' in technique_ids:
            recommendations.append("Enable PowerShell logging and script block logging")

        if 'T1055' in technique_ids:
            recommendations.append("Scan for injected code in running processes")

        if 'T1071' in technique_ids:
            recommendations.append("Analyze network traffic for C2 communication")

        return recommendations

    def generate_report(self, analysis_result: Dict) -> str:
        """Generate formatted incident report"""
        report = f"""
{'='*80}
INCIDENT ANALYSIS REPORT
{'='*80}

EXECUTIVE SUMMARY:
{analysis_result['explanation']}

ATTACK TIMELINE:
{'='*80}
"""

        for event in analysis_result['timeline']:
            severity_marker = {
                'HIGH': '[!!!]',
                'MEDIUM': '[ ! ]',
                'LOW': '[ - ]'
            }.get(event['severity'], '[ ? ]')

            report += f"{severity_marker} {event['timestamp']}: {event['description']}\n"

        report += f"\n{'='*80}\nMITRE ATT&CK TECHNIQUES:\n{'='*80}\n"

        if analysis_result['techniques']:
            for tech in analysis_result['techniques']:
                report += f"  - {tech['id']}: {tech['name']} (confidence: {tech['confidence']:.0%})\n"
        else:
            report += "  No specific techniques identified\n"

        report += f"\n{'='*80}\nRECOMMENDATIONS:\n{'='*80}\n"

        for i, rec in enumerate(analysis_result['recommendations'], 1):
            report += f"{i}. {rec}\n"

        report += f"\n{'='*80}\n"

        return report


if __name__ == '__main__':
    # Example usage
    print("Testing LLM Analyzer...")

    # Mock scenario
    from HybridDetection.mirguard.provenance_graph import LogParser

    sample_logs = [
        {
            'EventID': 1,
            'ProcessId': 1234,
            'Image': 'C:\\Windows\\System32\\powershell.exe',
            'CommandLine': 'powershell -enc SUVYKE......',
            'TimeCreated': '2024-11-19T18:00:00Z'
        }
    ]

    parser = LogParser()
    graph = parser.parse_logs(sample_logs)

    # Initialize analyzer
    analyzer = LLMAnalyzer()

    # Analyze anomaly
    result = analyzer.analyze_anomaly(
        anomaly_graph=graph,
        anomaly_score=2.5,
        affected_entities=list(graph.nodes.keys())
    )

    # Generate report
    report = analyzer.generate_report(result)
    print(report)
