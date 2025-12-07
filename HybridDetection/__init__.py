"""
Hybrid Detection Module
Combines MirGuard (graph-based) + GenDFIR (LLM-based) for advanced threat detection
"""

from .hybrid_detector import HybridThreatDetector
from .ziwiz_integration import ZIWIZHybridDetector, analyze_file_behavior, integrate_with_enhanced_detector

__version__ = "1.0.0"
__all__ = [
    'HybridThreatDetector',
    'ZIWIZHybridDetector',
    'analyze_file_behavior',
    'integrate_with_enhanced_detector'
]
