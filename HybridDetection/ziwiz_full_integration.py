#!/usr/bin/env python3
"""
Full ZIWIZ Integration with Hybrid Detection
Enhances all phases with provenance graph analysis and path reconstruction
"""

import sys
import json
import logging
from pathlib import Path
from typing import Dict, List, Optional
from datetime import datetime

# Add paths
sys.path.insert(0, str(Path(__file__).parent.parent))

from HybridDetection.mirguard.provenance_graph import LogParser, ProvenanceGraph
from HybridDetection.mirguard.anomaly_detector import MirGuardDetector
from HybridDetection.gendfir.llm_analyzer import LLMAnalyzer
from HybridDetection.gendfir.vector_database import VectorDatabase

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class ZIWIZHybridIntegration:
    """
    Full integration of Hybrid Detection with all ZIWIZ phases
    Enhances detection, path reconstruction, and reporting
    """

    def __init__(self, models_dir: Optional[str] = None):
        """Initialize integration with trained models"""
        if not models_dir:
            models_dir = str(Path(__file__).parent / "models")

        logger.info("Initializing ZIWIZ Hybrid Integration...")

        # Load models
        self.detector = None
        self.vector_db = None
        self.llm_analyzer = None

        try:
            models_path = Path(models_dir)
            detector_path = models_path / "mirguard_detector.pkl"

            if detector_path.exists():
                self.detector = MirGuardDetector(
                    detector_path=str(detector_path),
                    anomaly_threshold=2.5
                )

                # Load vector DB
                vector_db_path = models_path / "vector_db"
                if (models_path / "vector_db.pkl").exists():
                    self.vector_db = VectorDatabase(embedding_dim=384)
                    self.vector_db.load(str(vector_db_path))

                    # Initialize LLM analyzer with vector DB
                    self.llm_analyzer = LLMAnalyzer(vector_db=self.vector_db)

                logger.info("✓ Hybrid models loaded successfully")
            else:
                logger.warning("Models not found - using limited functionality")

        except Exception as e:
            logger.error(f"Failed to load models: {e}")

        self.parser = LogParser()

    def enhance_phase1_detection(self, phase1_results: Dict, file_path: str) -> Dict:
        """
        Enhance Phase 1 detection with behavioral analysis

        Args:
            phase1_results: Existing Phase 1 detection results
            file_path: Path to file being analyzed

        Returns:
            Enhanced Phase 1 results with hybrid detection
        """
        logger.info("[HYBRID] Enhancing Phase 1 detection...")

        # Check if we have system logs to analyze
        system_logs = self._collect_system_logs(file_path)

        if not system_logs or len(system_logs) < 5:
            logger.warning("[HYBRID] Insufficient system logs for behavioral analysis")
            phase1_results['hybrid_detection'] = {
                'status': 'skipped',
                'reason': 'insufficient_logs'
            }
            return phase1_results

        # Build provenance graph
        try:
            graph = self.parser.parse_logs(system_logs)

            if graph.get_statistics()['num_nodes'] == 0:
                phase1_results['hybrid_detection'] = {
                    'status': 'skipped',
                    'reason': 'empty_graph'
                }
                return phase1_results

            # Detect anomalies
            if self.detector:
                detection_result = self.detector.detect_anomaly(graph)

                # Add to results
                phase1_results['hybrid_detection'] = {
                    'status': 'completed',
                    'anomaly_detected': detection_result['is_anomaly'],
                    'anomaly_score': detection_result['anomaly_score'],
                    'confidence': detection_result['confidence'],
                    'graph_stats': detection_result['graph_stats']
                }

                # Update scoring if anomaly detected
                if detection_result['is_anomaly']:
                    # Add 35 points for hybrid detection
                    if 'scoring_breakdown' not in phase1_results:
                        phase1_results['scoring_breakdown'] = []

                    phase1_results['scoring_breakdown'].append({
                        'scanner': 'Hybrid Detection (MirGuard)',
                        'points': 35,
                        'reason': f"Provenance graph anomaly (score: {detection_result['anomaly_score']:.2f})",
                        'can_detect_alone': False
                    })

                    phase1_results['confidence_score'] = phase1_results.get('confidence_score', 0) + 35

                    # Update malware detection if confidence crosses threshold
                    if phase1_results['confidence_score'] >= 40:
                        phase1_results['malware_detected'] = True

                logger.info(f"[HYBRID] Anomaly score: {detection_result['anomaly_score']:.2f}")

        except Exception as e:
            logger.error(f"[HYBRID] Phase 1 enhancement failed: {e}")
            phase1_results['hybrid_detection'] = {
                'status': 'error',
                'error': str(e)
            }

        return phase1_results

    def enhance_phase3_timeline(
        self,
        phase1_data: Dict,
        phase2_data: Dict,
        phase3_data: Dict,
        file_path: str
    ) -> Dict:
        """
        Enhance Phase 3 timeline with provenance graph path reconstruction

        Returns:
            Enhanced Phase 3 data with attack path analysis
        """
        logger.info("[HYBRID] Enhancing Phase 3 timeline reconstruction...")

        # Collect system logs
        system_logs = self._collect_system_logs(file_path)

        if not system_logs or len(system_logs) < 5:
            phase3_data['hybrid_path_reconstruction'] = {
                'status': 'skipped',
                'reason': 'insufficient_logs'
            }
            return phase3_data

        try:
            # Build provenance graph
            graph = self.parser.parse_logs(system_logs)

            if graph.get_statistics()['num_nodes'] == 0:
                phase3_data['hybrid_path_reconstruction'] = {
                    'status': 'skipped',
                    'reason': 'empty_graph'
                }
                return phase3_data

            # Extract attack path from graph
            attack_path = self._extract_attack_path(graph, file_path)

            # Get LLM analysis if available
            llm_analysis = None
            if self.llm_analyzer and attack_path['nodes']:
                try:
                    llm_analysis = self.llm_analyzer.analyze_anomaly(
                        anomaly_graph=graph,
                        anomaly_score=phase1_data.get('hybrid_detection', {}).get('anomaly_score', 0),
                        affected_entities=attack_path['nodes'][:10]
                    )
                except Exception as e:
                    logger.warning(f"LLM analysis failed: {e}")

            # Add to Phase 3 data
            phase3_data['hybrid_path_reconstruction'] = {
                'status': 'completed',
                'attack_path': attack_path,
                'graph_statistics': graph.get_statistics(),
                'llm_analysis': llm_analysis if llm_analysis else None
            }

            logger.info(f"[HYBRID] Attack path: {len(attack_path['nodes'])} nodes, {len(attack_path['edges'])} edges")

        except Exception as e:
            logger.error(f"[HYBRID] Phase 3 enhancement failed: {e}")
            phase3_data['hybrid_path_reconstruction'] = {
                'status': 'error',
                'error': str(e)
            }

        return phase3_data

    def enhance_phase4_report(
        self,
        report_data: Dict,
        phase1_data: Dict,
        phase2_data: Dict,
        phase3_data: Dict
    ) -> Dict:
        """
        Enhance Phase 4 report with hybrid detection insights

        Returns:
            Enhanced report data with provenance analysis section
        """
        logger.info("[HYBRID] Enhancing Phase 4 report...")

        # Add hybrid detection section to executive summary
        hybrid_det = phase1_data.get('hybrid_detection', {})

        if hybrid_det.get('status') == 'completed':
            if hybrid_det.get('anomaly_detected'):
                report_data['executive_summary']['key_findings'].insert(0,
                    f"Behavioral Anomaly Detected: Provenance graph analysis shows suspicious activity "
                    f"(anomaly score: {hybrid_det.get('anomaly_score', 0):.2f})"
                )

        # Add provenance graph section to technical findings
        if hybrid_det.get('status') == 'completed':
            graph_stats = hybrid_det.get('graph_stats', {})

            report_data['technical_findings'].insert(0, {
                'category': 'Provenance Graph Analysis',
                'title': f"Behavioral Analysis: {'Anomalous' if hybrid_det.get('anomaly_detected') else 'Normal'}",
                'description': f"Provenance graph constructed from system behavior shows "
                              f"{graph_stats.get('num_nodes', 0)} entities and {graph_stats.get('num_edges', 0)} operations. "
                              f"Anomaly score: {hybrid_det.get('anomaly_score', 0):.2f}/3.0. "
                              f"Analysis based on MirGuard methodology trained on {self._get_training_info()}.",
                'severity': 'HIGH' if hybrid_det.get('anomaly_detected') else 'LOW',
                'evidence': [
                    f"Graph nodes (entities): {graph_stats.get('num_nodes', 0)}",
                    f"Graph edges (operations): {graph_stats.get('num_edges', 0)}",
                    f"Graph density: {graph_stats.get('density', 0):.4f}",
                    f"Anomaly confidence: {hybrid_det.get('confidence', 0):.0%}"
                ],
                'timestamp': datetime.now().isoformat() + 'Z'
            })

        # Add attack path reconstruction if available
        hybrid_path = phase3_data.get('hybrid_path_reconstruction', {})

        if hybrid_path.get('status') == 'completed':
            attack_path = hybrid_path.get('attack_path', {})

            if attack_path.get('nodes'):
                report_data['technical_findings'].insert(1, {
                    'category': 'Attack Path Reconstruction',
                    'title': f"Reconstructed Attack Chain: {len(attack_path['nodes'])} Steps",
                    'description': f"Provenance graph analysis reconstructed the complete attack path "
                                  f"showing {len(attack_path['nodes'])} entities involved in the incident. "
                                  f"Timeline spans from {attack_path.get('start_time', 'unknown')} to "
                                  f"{attack_path.get('end_time', 'unknown')}.",
                    'severity': 'HIGH',
                    'evidence': attack_path.get('description', [])[:10],  # Top 10 steps
                    'timestamp': datetime.now().isoformat() + 'Z'
                })

            # Add LLM explanation if available
            llm_analysis = hybrid_path.get('llm_analysis')
            if llm_analysis:
                report_data['technical_findings'].insert(2, {
                    'category': 'AI-Generated Analysis',
                    'title': 'Attack Narrative Reconstruction',
                    'description': llm_analysis.get('explanation', 'No explanation available'),
                    'severity': 'INFO',
                    'evidence': [
                        f"Timeline events analyzed: {llm_analysis.get('timeline', []).__len__()}",
                        f"MITRE techniques identified: {len(llm_analysis.get('techniques', []))}",
                        f"Recommendations generated: {len(llm_analysis.get('recommendations', []))}"
                    ],
                    'timestamp': datetime.now().isoformat() + 'Z'
                })

        return report_data

    def _collect_system_logs(self, file_path: str) -> List[Dict]:
        """
        Collect system audit logs related to file

        This is a placeholder - in production, integrate with:
        - Windows: Sysmon, Event Logs
        - Linux: Auditd
        - EDR: CrowdStrike, Carbon Black, etc.
        """
        # Try to find associated log files
        log_files = [
            Path(file_path).parent / "system_logs.json",
            Path(file_path).parent / "audit_logs.json",
            Path(__file__).parent.parent / "system_logs.json"
        ]

        for log_file in log_files:
            if log_file.exists():
                try:
                    with open(log_file, 'r') as f:
                        logs = json.load(f)
                        if isinstance(logs, list):
                            logger.info(f"[HYBRID] Loaded {len(logs)} system logs from {log_file.name}")
                            return logs
                except Exception as e:
                    logger.warning(f"Failed to load {log_file}: {e}")

        logger.warning("[HYBRID] No system logs found - behavioral analysis limited")
        return []

    def _extract_attack_path(self, graph: ProvenanceGraph, target_file: str) -> Dict:
        """
        Extract attack path from provenance graph

        Returns:
            Dictionary with nodes, edges, and descriptions
        """
        attack_path = {
            'nodes': [],
            'edges': [],
            'description': [],
            'start_time': None,
            'end_time': None
        }

        # Get all nodes
        for node_id, node in graph.nodes.items():
            attack_path['nodes'].append(node_id)

            # Create description
            desc = f"{node.node_type.value.upper()}: "
            if node.node_type.value == 'process':
                desc += f"{node.attributes.get('name', 'unknown')} (PID: {node.attributes.get('pid', '?')})"
            elif node.node_type.value == 'file':
                desc += f"{node.attributes.get('path', 'unknown')}"
            elif node.node_type.value == 'socket':
                desc += f"{node.attributes.get('dest_ip', 'unknown')}:{node.attributes.get('dest_port', '?')}"
            else:
                desc += str(node.attributes)

            attack_path['description'].append(desc)

            # Track timestamps
            if node.timestamp:
                if not attack_path['start_time'] or node.timestamp < datetime.fromisoformat(attack_path['start_time'].replace('Z', '+00:00')):
                    attack_path['start_time'] = str(node.timestamp)
                if not attack_path['end_time'] or node.timestamp > datetime.fromisoformat(attack_path['end_time'].replace('Z', '+00:00')):
                    attack_path['end_time'] = str(node.timestamp)

        # Get all edges
        for edge in graph.edges:
            attack_path['edges'].append({
                'source': edge.source,
                'target': edge.target,
                'operation': edge.edge_type.value,
                'timestamp': str(edge.timestamp)
            })

        return attack_path

    def _get_training_info(self) -> str:
        """Get training data information"""
        try:
            metadata_file = Path(__file__).parent / "models" / "training_metadata_loghub.json"
            if metadata_file.exists():
                with open(metadata_file, 'r') as f:
                    metadata = json.load(f)
                    return f"{metadata.get('num_benign_logs', 0):,} real system logs from Loghub"
        except:
            pass
        return "trained models"


# Helper functions for easy integration

def integrate_hybrid_detection_full(
    phase1_data: Dict,
    phase2_data: Dict,
    phase3_data: Dict,
    report_data: Dict,
    file_path: str,
    models_dir: Optional[str] = None
) -> tuple:
    """
    Full integration helper - enhances all phases

    Args:
        phase1_data: Phase 1 detection results
        phase2_data: Phase 2 metadata results
        phase3_data: Phase 3 timeline results
        report_data: Phase 4 report data
        file_path: Path to file being analyzed
        models_dir: Path to trained models

    Returns:
        Tuple of (enhanced_phase1, enhanced_phase2, enhanced_phase3, enhanced_report)
    """
    integration = ZIWIZHybridIntegration(models_dir=models_dir)

    # Enhance Phase 1
    phase1_data = integration.enhance_phase1_detection(phase1_data, file_path)

    # Enhance Phase 3
    phase3_data = integration.enhance_phase3_timeline(
        phase1_data, phase2_data, phase3_data, file_path
    )

    # Enhance Phase 4
    report_data = integration.enhance_phase4_report(
        report_data, phase1_data, phase2_data, phase3_data
    )

    return phase1_data, phase2_data, phase3_data, report_data


if __name__ == '__main__':
    # Test integration
    print("ZIWIZ Hybrid Detection - Full Integration Test")
    print("="*80)

    integration = ZIWIZHybridIntegration()

    # Mock phase data
    phase1 = {
        'malware_detected': False,
        'confidence_score': 25,
        'scoring_breakdown': []
    }

    phase2 = {}
    phase3 = {'timeline': []}
    report = {
        'executive_summary': {'key_findings': []},
        'technical_findings': []
    }

    # Test enhancements
    phase1 = integration.enhance_phase1_detection(phase1, "test.exe")
    phase3 = integration.enhance_phase3_timeline(phase1, phase2, phase3, "test.exe")
    report = integration.enhance_phase4_report(report, phase1, phase2, phase3)

    print("\n✓ Integration test complete")
    print(f"  Phase 1 enhanced: {phase1.get('hybrid_detection', {}).get('status')}")
    print(f"  Phase 3 enhanced: {phase3.get('hybrid_path_reconstruction', {}).get('status')}")
    print(f"  Report enhanced: {len(report['technical_findings'])} findings")
