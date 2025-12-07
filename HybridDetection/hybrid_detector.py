#!/usr/bin/env python3
"""
Hybrid Threat Detector - Main Integration Class
Combines MirGuard (graph-based detection) + GenDFIR (LLM-based analysis)
"""

import json
import logging
from typing import List, Dict, Optional
from pathlib import Path

# MirGuard imports
from HybridDetection.mirguard.provenance_graph import LogParser, ProvenanceGraph
from HybridDetection.mirguard.augmentation import GraphAugmentor
from HybridDetection.mirguard.anomaly_detector import MirGuardDetector

# GenDFIR imports
from HybridDetection.gendfir.rule_based_filter import RuleBasedFilter
from HybridDetection.gendfir.vector_database import VectorDatabase
from HybridDetection.gendfir.llm_analyzer import LLMAnalyzer

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class HybridThreatDetector:
    """
    Hybrid Advanced Detection System

    Pipeline:
    1. Parse logs -> Provenance Graph (MirGuard)
    2. Detect anomalies using GAT + K-Means (MirGuard)
    3. If anomaly detected -> Filter logs (GenDFIR)
    4. Retrieve similar incidents from vector DB (GenDFIR RAG)
    5. Generate explanation using LLM (GenDFIR)
    """

    def __init__(
        self,
        mirguard_model_path: Optional[str] = None,
        mirguard_detector_path: Optional[str] = None,
        filter_config_path: Optional[str] = None,
        vector_db_path: Optional[str] = None,
        anomaly_threshold: float = 2.0
    ):
        """
        Initialize Hybrid Threat Detector

        Args:
            mirguard_model_path: Path to pre-trained GAT encoder
            mirguard_detector_path: Path to trained anomaly detector
            filter_config_path: Path to filter configuration
            vector_db_path: Path to vector database
            anomaly_threshold: Anomaly detection threshold
        """
        logger.info("Initializing Hybrid Threat Detector...")

        # Initialize MirGuard components
        self.log_parser = LogParser()
        self.mirguard = MirGuardDetector(
            model_path=mirguard_model_path,
            detector_path=mirguard_detector_path,
            anomaly_threshold=anomaly_threshold
        )

        # Initialize GenDFIR components
        self.filter = RuleBasedFilter(config_path=filter_config_path)
        self.vector_db = VectorDatabase(embedding_dim=384)

        # Load vector DB if available
        if vector_db_path and Path(vector_db_path + '.pkl').exists():
            self.vector_db.load(vector_db_path)

        self.llm_analyzer = LLMAnalyzer(vector_db=self.vector_db)

        logger.info("Hybrid Threat Detector initialized successfully")

    def detect(self, logs: List[Dict]) -> Dict:
        """
        Main detection pipeline

        Args:
            logs: List of system audit logs (JSON format)

        Returns:
            Detection result dictionary
        """
        logger.info(f"Starting hybrid detection on {len(logs)} logs...")

        result = {
            'is_threat': False,
            'anomaly_score': 0.0,
            'affected_entities': [],
            'llm_explanation': '',
            'timeline': [],
            'techniques': [],
            'recommendations': [],
            'graph_stats': {},
            'confidence': 0.0
        }

        # Step 1: Build provenance graph using MirGuard
        logger.info("[MirGuard] Building provenance graph...")
        graph = self.log_parser.parse_logs(logs)
        result['graph_stats'] = graph.get_statistics()

        if result['graph_stats']['num_nodes'] == 0:
            logger.warning("Empty graph - no nodes found in logs")
            return result

        # Step 2: Detect anomalies using MirGuard
        logger.info("[MirGuard] Detecting anomalies...")
        detection_result = self.mirguard.detect_anomaly(graph)

        result['is_threat'] = detection_result['is_anomaly']
        result['anomaly_score'] = detection_result['anomaly_score']
        result['confidence'] = detection_result['confidence']

        logger.info(f"Anomaly detected: {result['is_threat']} (score: {result['anomaly_score']:.2f})")

        # Step 3: If anomaly detected, trigger GenDFIR analysis
        if result['is_threat']:
            logger.info("[GenDFIR] Anomaly detected - triggering deep analysis...")

            # Step 3a: Filter logs to remove noise
            logger.info("[GenDFIR] Filtering logs...")
            filtered_logs = self.filter.filter_logs(logs)

            # Step 3b: Identify affected entities
            result['affected_entities'] = self._identify_affected_entities(
                graph,
                detection_result
            )

            # Step 3c: Add filtered logs to vector DB for future reference
            self.vector_db.add_logs(
                filtered_logs[:100],  # Limit to top 100 logs
                metadata=[{'anomaly_score': result['anomaly_score']}] * len(filtered_logs[:100])
            )

            # Step 3d: Generate LLM explanation
            logger.info("[GenDFIR] Generating LLM explanation...")
            analysis = self.llm_analyzer.analyze_anomaly(
                anomaly_graph=graph,
                anomaly_score=result['anomaly_score'],
                affected_entities=result['affected_entities']
            )

            result['llm_explanation'] = analysis['explanation']
            result['timeline'] = analysis['timeline']
            result['techniques'] = analysis['techniques']
            result['recommendations'] = analysis['recommendations']

            logger.info(f"Analysis complete - {len(result['timeline'])} timeline events, "
                       f"{len(result['techniques'])} techniques identified")

        else:
            logger.info("No anomaly detected - skipping GenDFIR analysis")

        return result

    def _identify_affected_entities(
        self,
        graph: ProvenanceGraph,
        detection_result: Dict
    ) -> List[str]:
        """
        Identify nodes most affected by the anomaly

        Args:
            graph: Provenance graph
            detection_result: MirGuard detection result

        Returns:
            List of affected node IDs
        """
        # Simple heuristic: return all nodes (can be improved with graph analysis)
        affected = list(graph.nodes.keys())

        # Limit to top 50 nodes
        return affected[:50]

    def generate_report(self, result: Dict) -> str:
        """
        Generate human-readable report

        Args:
            result: Detection result from detect()

        Returns:
            Formatted report string
        """
        if result['is_threat']:
            return self.llm_analyzer.generate_report(result)
        else:
            return f"""
{'='*80}
THREAT DETECTION REPORT
{'='*80}

Status: NO THREAT DETECTED

Anomaly Score: {result['anomaly_score']:.2f}
Confidence: {result['confidence']:.0%}

Graph Statistics:
  - Nodes: {result['graph_stats'].get('num_nodes', 0)}
  - Edges: {result['graph_stats'].get('num_edges', 0)}
  - Density: {result['graph_stats'].get('density', 0):.4f}

Assessment: System behavior appears normal. No suspicious activity detected.

{'='*80}
"""

    def train_on_benign_data(
        self,
        benign_logs_list: List[List[Dict]]
    ) -> None:
        """
        Train MirGuard detector on benign data

        Args:
            benign_logs_list: List of benign log batches
        """
        logger.info(f"Training on {len(benign_logs_list)} benign log batches...")

        # Build graphs from benign logs
        benign_graphs = []
        for logs in benign_logs_list:
            graph = self.log_parser.parse_logs(logs)
            if graph.get_statistics()['num_nodes'] > 0:
                benign_graphs.append(graph)

        # Train MirGuard
        self.mirguard.train_detector(benign_graphs)

        # Add benign logs to vector DB
        all_benign_logs = [log for logs in benign_logs_list for log in logs]
        self.vector_db.add_logs(all_benign_logs[:1000])  # Limit to 1000 logs

        logger.info("Training complete")

    def save_models(
        self,
        mirguard_encoder_path: str,
        mirguard_detector_path: str,
        vector_db_path: str
    ) -> None:
        """Save trained models"""
        self.mirguard.save_models(mirguard_encoder_path, mirguard_detector_path)
        self.vector_db.save(vector_db_path)
        logger.info("All models saved")


def main():
    """Example usage"""
    print("Hybrid Threat Detector - Example")
    print("="*80)

    # Sample malicious logs (Sysmon format)
    malicious_logs = [
        {
            'EventID': 1,
            'ProcessId': 1234,
            'ParentProcessId': 1000,
            'Image': 'C:\\Windows\\System32\\powershell.exe',
            'CommandLine': 'powershell.exe -enc SUVYKE......',  # Encoded command
            'User': 'DOMAIN\\user',
            'TimeCreated': '2024-11-19T18:00:00Z'
        },
        {
            'EventID': 11,
            'ProcessId': 1234,
            'TargetFilename': 'C:\\Users\\Public\\payload.exe',
            'TimeCreated': '2024-11-19T18:00:01Z'
        },
        {
            'EventID': 3,
            'ProcessId': 1234,
            'DestinationIp': '192.168.1.100',
            'DestinationPort': 4444,
            'Protocol': 'tcp',
            'TimeCreated': '2024-11-19T18:00:02Z'
        },
        {
            'EventID': 1,
            'ProcessId': 5678,
            'ParentProcessId': 1234,
            'Image': 'C:\\Users\\Public\\payload.exe',
            'TimeCreated': '2024-11-19T18:00:03Z'
        }
    ]

    # Initialize detector
    detector = HybridThreatDetector()

    # Run detection
    print("\n[*] Running detection...")
    result = detector.detect(malicious_logs)

    # Generate report
    print("\n" + detector.generate_report(result))

    # Print JSON result
    print("\n[*] JSON Result:")
    print(json.dumps({
        'is_threat': result['is_threat'],
        'anomaly_score': result['anomaly_score'],
        'confidence': result['confidence'],
        'affected_entities': len(result['affected_entities']),
        'timeline_events': len(result['timeline']),
        'techniques': [t['id'] for t in result['techniques']]
    }, indent=2))


if __name__ == '__main__':
    main()
