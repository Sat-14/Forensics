"""
Hybrid Advanced Detection Module
Integrates MirGuard (Graph-based) and GenDFIR (LLM-based) methodologies
"""

from .mirguard_engine import MirGuardEngine
from .gendfir_engine import GenDFIREngine
from .hybrid_detector import HybridThreatDetector

__all__ = ['MirGuardEngine', 'GenDFIREngine', 'HybridThreatDetector']
