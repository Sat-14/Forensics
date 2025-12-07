#!/usr/bin/env python3
"""
ZIWIZ Integration - API Wrapper for Hybrid Detection
Provides simple interface to integrate with existing ZIWIZ pipeline
"""

import json
import logging
from typing import Dict, List, Optional
from pathlib import Path

from HybridDetection.hybrid_detector import HybridThreatDetector

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class ZIWIZHybridDetector:
    """
    Simplified API wrapper for ZIWIZ integration
    Non-intrusive design - can be called from existing pipeline
    """

    def __init__(self, models_dir: Optional[str] = None):
        """
        Initialize ZIWIZ Hybrid Detector

        Args:
            models_dir: Directory containing pre-trained models
        """
        if models_dir:
            models_path = Path(models_dir)
            mirguard_model = str(models_path / "mirguard_encoder.pt") if (models_path / "mirguard_encoder.pt").exists() else None
            mirguard_detector = str(models_path / "mirguard_detector.pkl") if (models_path / "mirguard_detector.pkl").exists() else None
            vector_db = str(models_path / "vector_db") if (models_path / "vector_db.pkl").exists() else None
            filter_config = str(models_path / "filter_config.json") if (models_path / "filter_config.json").exists() else None
        else:
            mirguard_model = None
            mirguard_detector = None
            vector_db = None
            filter_config = None

        self.detector = HybridThreatDetector(
            mirguard_model_path=mirguard_model,
            mirguard_detector_path=mirguard_detector,
            vector_db_path=vector_db,
            filter_config_path=filter_config
        )

        logger.info("ZIWIZ Hybrid Detector initialized")

    def analyze_logs(self, logs: List[Dict]) -> Dict:
        """
        Analyze audit logs for threats

        Args:
            logs: List of audit log entries (Sysmon, Auditd, or generic JSON)

        Returns:
            Analysis result with standardized format for ZIWIZ
        """
        try:
            result = self.detector.detect(logs)

            # Convert to ZIWIZ-compatible format
            return {
                'status': 'completed',
                'malware_detected': result['is_threat'],
                'suspicious_score': int(result['anomaly_score'] * 33.33),  # Scale to 0-100
                'confidence': result['confidence'],
                'risk_level': self._get_risk_level(result['anomaly_score']),
                'analysis': {
                    'explanation': result['llm_explanation'],
                    'timeline_events': len(result['timeline']),
                    'techniques': result['techniques'],
                    'recommendations': result['recommendations'],
                    'affected_entities': len(result['affected_entities'])
                },
                'graph_statistics': result['graph_stats'],
                'detailed_timeline': result['timeline']
            }

        except Exception as e:
            logger.error(f"Analysis failed: {e}")
            return {
                'status': 'error',
                'error': str(e),
                'malware_detected': False,
                'suspicious_score': 0
            }

    def _get_risk_level(self, anomaly_score: float) -> str:
        """Convert anomaly score to risk level"""
        if anomaly_score >= 2.5:
            return 'HIGH'
        elif anomaly_score >= 1.5:
            return 'MEDIUM'
        else:
            return 'LOW'

    def generate_report(self, analysis_result: Dict) -> str:
        """Generate formatted report"""
        if analysis_result.get('status') == 'error':
            return f"Analysis Error: {analysis_result.get('error')}"

        # Build original result format for report generator
        result = {
            'is_threat': analysis_result['malware_detected'],
            'anomaly_score': analysis_result['suspicious_score'] / 33.33,
            'confidence': analysis_result['confidence'],
            'llm_explanation': analysis_result['analysis']['explanation'],
            'timeline': analysis_result.get('detailed_timeline', []),
            'techniques': analysis_result['analysis']['techniques'],
            'recommendations': analysis_result['analysis']['recommendations'],
            'graph_stats': analysis_result['graph_statistics'],
            'affected_entities': []
        }

        return self.detector.generate_report(result)


def analyze_file_behavior(file_path: str, system_logs: Optional[List[Dict]] = None) -> Dict:
    """
    Standalone function to analyze file behavior
    Can be called from existing ZIWIZ scan pipeline

    Args:
        file_path: Path to file being analyzed
        system_logs: Optional system audit logs related to the file

    Returns:
        Analysis result
    """
    detector = ZIWIZHybridDetector()

    if system_logs:
        return detector.analyze_logs(system_logs)
    else:
        # If no logs provided, return basic response
        logger.warning("No system logs provided - limited analysis")
        return {
            'status': 'completed',
            'malware_detected': False,
            'suspicious_score': 0,
            'note': 'No audit logs provided for behavioral analysis'
        }


# Example integration with existing enhanced_detector.py
def integrate_with_enhanced_detector(results: Dict, audit_logs: List[Dict]) -> Dict:
    """
    Integration function to be called from enhanced_detector.py

    Args:
        results: Existing detection results from enhanced_detector
        audit_logs: System audit logs (if available)

    Returns:
        Enhanced results with hybrid detection
    """
    if not audit_logs:
        # No logs available - skip hybrid detection
        return results

    try:
        detector = ZIWIZHybridDetector()
        hybrid_result = detector.analyze_logs(audit_logs)

        # Merge results
        results['hybrid_detection'] = hybrid_result

        # Update overall verdict if hybrid detection found threat
        if hybrid_result['malware_detected']:
            results['malware_detected'] = True
            results['threat_indicators'].append(
                f"Behavioral analysis detected suspicious provenance graph patterns "
                f"(score: {hybrid_result['suspicious_score']}/100)"
            )

            # Add to scoring breakdown
            if 'scoring_breakdown' not in results:
                results['scoring_breakdown'] = []

            results['scoring_breakdown'].append({
                'scanner': 'Hybrid Detection (MirGuard+GenDFIR)',
                'points': 35,  # Assign points for hybrid detection
                'reason': f"Provenance graph anomaly score: {hybrid_result['suspicious_score']}/100",
                'can_detect_alone': False
            })

            # Update confidence score
            results['confidence_score'] = results.get('confidence_score', 0) + 35

    except Exception as e:
        logger.error(f"Hybrid detection integration failed: {e}")
        # Don't fail the entire scan if hybrid detection fails
        results['hybrid_detection'] = {
            'status': 'error',
            'error': str(e)
        }

    return results


if __name__ == '__main__':
    # Example usage
    print("ZIWIZ Hybrid Detection - Integration Example")
    print("="*80)

    # Sample logs
    sample_logs = [
        {
            'EventID': 1,
            'ProcessId': 1234,
            'Image': 'C:\\Windows\\System32\\powershell.exe',
            'CommandLine': 'powershell -enc malicious_payload',
            'TimeCreated': '2024-11-19T18:00:00Z'
        },
        {
            'EventID': 3,
            'ProcessId': 1234,
            'DestinationIp': '192.168.1.100',
            'DestinationPort': 4444,
            'TimeCreated': '2024-11-19T18:00:01Z'
        }
    ]

    # Initialize detector
    detector = ZIWIZHybridDetector()

    # Analyze
    result = detector.analyze_logs(sample_logs)

    # Print result
    print("\nAnalysis Result:")
    print(json.dumps({
        'status': result['status'],
        'malware_detected': result['malware_detected'],
        'suspicious_score': result['suspicious_score'],
        'risk_level': result['risk_level'],
        'timeline_events': result['analysis']['timeline_events'],
        'techniques': len(result['analysis']['techniques'])
    }, indent=2))

    # Generate report
    print("\n" + detector.generate_report(result))
