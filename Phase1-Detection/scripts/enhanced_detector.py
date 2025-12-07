#!/usr/bin/env python3
"""
Enhanced Malware Detector - Phase 1
Fixes false positives and adds support for multiple file formats:
- PE/EXE/DLL/SYS files
- APK files
- ISO/IMG files
- PDF files
- Office documents
- Archives (ZIP, RAR, etc.)
"""

import os
import sys
import json
import hashlib
import argparse
import logging
import zipfile
import struct
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Optional, Tuple

# Import research-backed detection methods
try:
    from statistical_features import StatisticalFeatureExtractor
    STATISTICAL_AVAILABLE = True
except ImportError:
    STATISTICAL_AVAILABLE = False

try:
    from android_doc2vec import AndroidDoc2VecExtractor
    DOC2VEC_AVAILABLE = True
except ImportError:
    DOC2VEC_AVAILABLE = False

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


class EnhancedDetector:
    """Enhanced malware detection with multi-format support and reduced false positives"""

    # File type signatures
    FILE_SIGNATURES = {
        'PE': b'MZ',
        'ELF': b'\x7fELF',
        'PDF': b'%PDF',
        'ZIP': b'PK\x03\x04',
        'RAR': b'Rar!\x1a\x07',
        'ISO': None,  # Special handling
        'GZIP': b'\x1f\x8b',
        'OFFICE_DOC': b'\xd0\xcf\x11\xe0',  # OLE2
        'OFFICE_XML': b'PK\x03\x04',  # DOCX/XLSX are ZIP
    }

    def __init__(self, config_path: str = "config.json"):
        """Initialize enhanced detector"""
        self.config = self.load_config(config_path)
        self.base_dir = Path(__file__).parent.parent
        self.downloads_dir = self.base_dir / "downloads"
        self.yara_dir = self.base_dir / "yara-rules" / "yara-rules-repo"

        # Load detection scoring configuration
        self.scoring_config = self.load_scoring_config()

        # Initialize research-backed detectors
        self.statistical_extractor = StatisticalFeatureExtractor() if STATISTICAL_AVAILABLE else None
        self.android_extractor = AndroidDoc2VecExtractor() if DOC2VEC_AVAILABLE else None

        # Load pre-trained models if available
        models_dir = self.base_dir / "models"
        if STATISTICAL_AVAILABLE and (models_dir / "statistical_classifier.pkl").exists():
            try:
                import pickle
                with open(models_dir / "statistical_classifier.pkl", 'rb') as f:
                    self.statistical_classifier = pickle.load(f)
            except Exception as e:
                logger.warning(f"Failed to load statistical classifier: {e}")
                self.statistical_classifier = None
        else:
            self.statistical_classifier = None

    def load_config(self, config_path: str) -> dict:
        """Load configuration"""
        try:
            config_file = Path(__file__).parent.parent / config_path
            logger.info(f"Loading config from: {config_file}")
            logger.info(f"Config file exists: {config_file.exists()}")
            with open(config_file, 'r') as f:
                cfg = json.load(f)['phase1_config']
                logger.info(f"Config loaded successfully. Keys: {list(cfg.keys())}")
                return cfg
        except Exception as e:
            logger.error(f"Failed to load config: {e}")
            import traceback
            logger.error(traceback.format_exc())
            return {}

    def load_scoring_config(self) -> dict:
        """Load detection scoring configuration"""
        scoring_config_path = self.base_dir / "detection_scoring_config.json"
        try:
            with open(scoring_config_path, 'r') as f:
                config = json.load(f)
                logger.info(f"Loaded scoring config v{config.get('version', 'unknown')}")
                return config
        except Exception as e:
            logger.warning(f"Failed to load scoring config: {e}, using defaults")
            # Return default scoring rules
            return {
                "scoring_rules": {
                    "yara": {"points_per_match": 40},
                    "virustotal": {"detection_threshold_percent": 10, "points_if_above_threshold": 40},
                    "pe_analyzer": {"thresholds": {"high": {"score_threshold": 70, "points": 30}, "moderate": {"score_threshold": 50, "points": 15}}},
                    "apk_analyzer": {"thresholds": {"high": {"score_threshold": 70, "points": 30}}},
                    "statistical_analysis": {"thresholds": {"high": {"score_threshold": 70, "points": 25}, "moderate": {"points": 15}}},
                    "android_doc2vec": {"thresholds": {"high": {"score_threshold": 70, "points": 30}, "moderate": {"points": 20}}}
                },
                "detection_thresholds": {
                    "malware_threshold": {"points": 40},
                    "risk_levels": {"high": {"points_threshold": 70}, "medium": {"points_threshold": 40}}
                }
            }

    def detect_file_type(self, file_path: str) -> Tuple[str, Dict]:
        """Detect file type and extract basic metadata"""
        file_info = {
            'type': 'unknown',
            'subtype': None,
            'architecture': None,
            'metadata': {}
        }

        try:
            with open(file_path, 'rb') as f:
                header = f.read(512)

            # PE file
            if header.startswith(b'MZ'):
                file_info['type'] = 'PE'
                # Check for PE signature
                if len(header) >= 64:
                    pe_offset = struct.unpack('<I', header[0x3c:0x40])[0]
                    f = open(file_path, 'rb')
                    f.seek(pe_offset)
                    pe_sig = f.read(4)
                    f.close()
                    if pe_sig == b'PE\x00\x00':
                        file_info['metadata']['valid_pe'] = True

            # ELF file
            elif header.startswith(b'\x7fELF'):
                file_info['type'] = 'ELF'

            # PDF
            elif header.startswith(b'%PDF'):
                file_info['type'] = 'PDF'

            # ZIP-based (APK, DOCX, XLSX, JAR)
            elif header.startswith(b'PK\x03\x04'):
                file_info['type'] = 'ZIP'
                # Check if it's an APK
                if file_path.lower().endswith('.apk'):
                    file_info['subtype'] = 'APK'
                elif file_path.lower().endswith(('.docx', '.xlsx', '.pptx')):
                    file_info['subtype'] = 'OFFICE_XML'
                elif file_path.lower().endswith('.jar'):
                    file_info['subtype'] = 'JAR'

            # RAR
            elif header.startswith(b'Rar!\x1a\x07'):
                file_info['type'] = 'RAR'

            # OLE2 (old Office docs)
            elif header.startswith(b'\xd0\xcf\x11\xe0'):
                file_info['type'] = 'OLE2'
                if file_path.lower().endswith(('.doc', '.xls', '.ppt')):
                    file_info['subtype'] = 'OFFICE_LEGACY'

            # ISO
            elif len(header) >= 32768:
                # ISO 9660 has signature at offset 32769
                with open(file_path, 'rb') as f:
                    f.seek(32769)
                    iso_sig = f.read(5)
                    if iso_sig == b'CD001':
                        file_info['type'] = 'ISO'

            # Python script
            elif header.startswith(b'#!') and b'python' in header[:50]:
                file_info['type'] = 'SCRIPT'
                file_info['subtype'] = 'PYTHON'

            # Shell script
            elif header.startswith(b'#!/bin/bash') or header.startswith(b'#!/bin/sh'):
                file_info['type'] = 'SCRIPT'
                file_info['subtype'] = 'SHELL'

            logger.info(f"Detected file type: {file_info['type']}" +
                       (f" ({file_info['subtype']})" if file_info['subtype'] else ""))

        except Exception as e:
            logger.error(f"File type detection failed: {e}")

        return file_info['type'], file_info

    def calculate_hashes(self, file_path: str) -> Dict[str, str]:
        """Calculate multiple hashes"""
        hashes = {}
        algorithms = ['md5', 'sha1', 'sha256']

        try:
            abs_path = str(Path(file_path).resolve())
            with open(abs_path, 'rb') as f:
                data = f.read()

            for algo in algorithms:
                hash_obj = hashlib.new(algo)
                hash_obj.update(data)
                hashes[algo] = hash_obj.hexdigest()

            logger.info(f"Calculated hashes for {Path(file_path).name}")
            return hashes

        except Exception as e:
            logger.error(f"Hash calculation failed: {e}")
            return {}

    def scan_with_yara_advanced(self, file_path: str, file_type: str) -> Dict[str, any]:
        """Scan with YARA rules - context-aware based on file type"""
        result = {
            'scanner': 'yara_advanced',
            'status': 'not_available',
            'matches': [],
            'malware_detected': False,
            'categories_matched': []
        }

        if not self.yara_dir.exists():
            logger.warning(f"YARA rules not found at: {self.yara_dir}")
            result['status'] = 'rules_not_downloaded'
            result['message'] = 'Run setup_phase1_tools.py first'
            return result

        try:
            import yara

            abs_file_path = str(Path(file_path).resolve())

            # Select categories based on file type to reduce false positives
            if file_type == 'PE':
                categories = ['malware', 'antidebug_antivm', 'packer']
            elif file_type == 'APK':
                # Look for Android-specific malware
                categories = ['malware']
            elif file_type == 'PDF':
                categories = ['malware', 'exploit_kit']
            elif file_type in ['SCRIPT', 'SHELL']:
                categories = ['webshell', 'malware']
            else:
                categories = ['malware']

            all_matches = []

            for category in categories:
                category_dir = self.yara_dir / category
                if not category_dir.exists():
                    continue

                all_rule_files = list(category_dir.glob("*.yar"))

                # Prioritize certain rules
                priority_rules = [f for f in all_rule_files if any(x in f.name.lower() for x in ['eicar', 'common', 'generic'])]
                other_rules = [f for f in all_rule_files if f not in priority_rules]

                # Load priority rules first, then up to 15 others
                rule_files = priority_rules + other_rules[:15]

                for rule_file in rule_files:
                    try:
                        rules = yara.compile(str(rule_file))
                        matches = rules.match(abs_file_path)

                        if matches:
                            for match in matches:
                                all_matches.append({
                                    'rule': match.rule,
                                    'category': category,
                                    'file': rule_file.name,
                                    'tags': list(match.tags) if match.tags else []
                                })
                    except Exception as e:
                        logger.debug(f"Error with rule {rule_file.name}: {e}")

            result['matches'] = all_matches
            result['malware_detected'] = len(all_matches) > 0
            result['status'] = 'completed'
            result['categories_matched'] = list(set([m['category'] for m in all_matches]))
            result['total_rules_checked'] = sum(len(list((self.yara_dir / cat).glob("*.yar")))
                                               for cat in categories if (self.yara_dir / cat).exists())

            logger.info(f"YARA scan completed: {len(all_matches)} matches found")

        except ImportError:
            logger.warning("YARA Python module not installed")
            result['status'] = 'not_installed'
            result['message'] = 'Install with: pip install yara-python'
        except Exception as e:
            logger.error(f"YARA scan failed: {e}")
            result['status'] = 'error'
            result['error'] = str(e)

        return result

    def analyze_pe_advanced(self, file_path: str) -> Dict[str, any]:
        """Advanced PE analysis with reduced false positives"""
        result = {
            'scanner': 'pefile_advanced',
            'status': 'not_available',
            'is_pe': False,
            'suspicious_score': 0,
            'threats': []
        }

        try:
            import pefile

            abs_file_path = str(Path(file_path).resolve())

            # Check if PE file
            with open(abs_file_path, 'rb') as f:
                header = f.read(2)

            if header != b'MZ':
                result['status'] = 'not_pe_file'
                return result

            pe = pefile.PE(abs_file_path)
            result['is_pe'] = True
            result['status'] = 'analyzed'

            threats = []
            score = 0

            # Check 1: Suspicious section names and entropy
            suspicious_sections = []
            for section in pe.sections:
                name = section.Name.decode('utf-8', errors='ignore').rstrip('\x00')
                entropy = section.get_entropy() if hasattr(section, 'get_entropy') else 0

                # ADJUSTED: Only flag very high entropy (>7.5 instead of 7.0)
                # to reduce false positives from legitimate compressed sections
                if entropy > 7.5:
                    suspicious_sections.append({
                        'name': name,
                        'entropy': round(entropy, 2),
                        'reason': 'Very high entropy (likely packed/encrypted)'
                    })
                    score += 25  # Increased from 20

            if suspicious_sections:
                threats.append({
                    'type': 'Suspicious Sections',
                    'severity': 'medium',
                    'details': suspicious_sections
                })

            # Check 2: Dangerous API combinations (not just presence)
            # FIXED: Only flag when multiple dangerous APIs are present
            dangerous_apis = {
                'memory_manipulation': ['VirtualAlloc', 'VirtualProtect', 'WriteProcessMemory'],
                'process_injection': ['CreateRemoteThread', 'NtCreateThreadEx', 'RtlCreateUserThread'],
                'dynamic_loading': ['LoadLibrary', 'GetProcAddress'],
                'execution': ['WinExec', 'ShellExecute', 'CreateProcess'],
                'network': ['URLDownloadToFile', 'InternetOpen', 'InternetOpenUrl', 'HttpSendRequest']
            }

            api_categories_found = {}
            if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
                for entry in pe.DIRECTORY_ENTRY_IMPORT:
                    dll = entry.dll.decode('utf-8', errors='ignore')
                    for imp in entry.imports:
                        if imp.name:
                            func = imp.name.decode('utf-8', errors='ignore')
                            for category, apis in dangerous_apis.items():
                                if func in apis:
                                    if category not in api_categories_found:
                                        api_categories_found[category] = []
                                    api_categories_found[category].append(f"{dll}!{func}")

            # FIXED: Only flag if multiple dangerous categories are present
            dangerous_combinations = 0
            if len(api_categories_found) >= 3:  # 3+ categories = suspicious
                dangerous_combinations = len(api_categories_found)
                score += dangerous_combinations * 15

                all_dangerous_apis = []
                for apis in api_categories_found.values():
                    all_dangerous_apis.extend(apis)

                threats.append({
                    'type': 'Dangerous API Combinations',
                    'severity': 'high' if dangerous_combinations >= 4 else 'medium',
                    'categories': list(api_categories_found.keys()),
                    'count': len(all_dangerous_apis),
                    'apis': all_dangerous_apis[:10]
                })

            # Check 3: No imports (packed/obfuscated)
            import_count = 0
            if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
                import_count = sum(len(entry.imports) for entry in pe.DIRECTORY_ENTRY_IMPORT)

            if import_count == 0:
                threats.append({
                    'type': 'No Imports Found',
                    'severity': 'high',
                    'details': 'PE file with no imports - likely packed or malicious'
                })
                score += 40  # High score for no imports

            # Check 4: Security features
            # FIXED: Missing security features is common in older/legitimate software
            # Reduce score penalty
            security_features = {
                'ASLR': bool(pe.OPTIONAL_HEADER.DllCharacteristics & 0x0040),
                'DEP': bool(pe.OPTIONAL_HEADER.DllCharacteristics & 0x0100),
                'SEH': not bool(pe.OPTIONAL_HEADER.DllCharacteristics & 0x0400)
            }

            missing_features = [k for k, v in security_features.items() if not v]
            # FIXED: Only flag if ALL security features are missing
            if len(missing_features) == 3:
                threats.append({
                    'type': 'All Security Features Disabled',
                    'severity': 'low',
                    'missing': missing_features
                })
                score += 10  # Reduced from 15

            # Check 5: Suspicious characteristics
            # Check for very small or very large files
            file_size = Path(abs_file_path).stat().st_size
            if file_size < 1024:  # < 1KB
                threats.append({
                    'type': 'Unusually Small PE File',
                    'severity': 'low',
                    'size': file_size
                })
                score += 5
            elif file_size > 50 * 1024 * 1024:  # > 50MB
                threats.append({
                    'type': 'Unusually Large PE File',
                    'severity': 'low',
                    'size': file_size
                })
                score += 5

            result['suspicious_score'] = min(score, 100)
            result['threats'] = threats
            result['security_features'] = security_features
            result['threat_level'] = 'high' if score >= 60 else 'medium' if score >= 30 else 'low'

            pe.close()

            logger.info(f"PE analysis completed: Score={score}, Threats={len(threats)}")

        except ImportError:
            result['status'] = 'pefile_not_installed'
        except Exception as e:
            logger.error(f"PE analysis failed: {e}")
            result['status'] = 'error'
            result['error'] = str(e)

        return result

    def analyze_statistical(self, file_path: str) -> Dict[str, any]:
        """
        Statistical byte-level analysis using 13 features across 1-4 grams
        Based on: Tabish et al., "Malware Detection using Statistical Analysis of Byte-Level File Content"
        """
        result = {
            'scanner': 'statistical_analysis',
            'status': 'not_available',
            'malware_detected': False,
            'suspicious_score': 0,
            'block_analysis': {}
        }

        if not STATISTICAL_AVAILABLE or not self.statistical_extractor:
            result['status'] = 'not_installed'
            result['message'] = 'Statistical feature extractor not available'
            return result

        try:
            abs_file_path = str(Path(file_path).resolve())

            # Extract features from all 1KB blocks
            logger.info("Running statistical byte-level analysis...")
            block_features, total_blocks = self.statistical_extractor.extract_file_features(abs_file_path)

            if total_blocks == 0:
                result['status'] = 'error'
                result['error'] = 'No blocks extracted'
                return result

            # Classify each block as malicious or benign
            malicious_blocks = 0
            benign_blocks = 0
            block_scores = []

            for block_idx, features in enumerate(block_features):
                # Use heuristic scoring based on entropy and statistical features
                # Features: [Simpson, Canberra, Minkowski, Manhattan, Chebyshev, BrayCurtis, Angular, Correlation, Entropy, KL, JS, IS, TV] x 4 n-grams
                entropy_1gram = features[8]   # Entropy for 1-gram
                entropy_2gram = features[21]  # Entropy for 2-gram
                simpson_1gram = features[0]   # Simpson's index for 1-gram

                # High entropy + low Simpson's diversity = potential malware
                score = 0
                if entropy_1gram > 7.0:  # High randomness
                    score += 30
                if entropy_2gram > 6.5:
                    score += 20
                if simpson_1gram < 0.01:  # Low diversity (concentrated bytes)
                    score += 20

                # Check other distance metrics for anomalies
                manhattan_dist = features[3]
                if manhattan_dist > 1.5:
                    score += 15

                kl_divergence = features[9]
                if kl_divergence > 2.0:
                    score += 15

                block_scores.append(score)

                if score >= 50:  # Threshold for malicious block
                    malicious_blocks += 1
                else:
                    benign_blocks += 1

            # Calculate overall malicious ratio
            malicious_ratio = malicious_blocks / total_blocks if total_blocks > 0 else 0

            # File-level verdict: if >50% blocks are malicious
            is_malicious = malicious_ratio >= 0.5

            result['status'] = 'completed'
            result['malware_detected'] = is_malicious
            result['suspicious_score'] = int(malicious_ratio * 100)
            result['block_analysis'] = {
                'total_blocks': total_blocks,
                'malicious_blocks': malicious_blocks,
                'benign_blocks': benign_blocks,
                'malicious_ratio': round(malicious_ratio, 3),
                'average_block_score': round(sum(block_scores) / len(block_scores), 2) if block_scores else 0,
                'max_block_score': max(block_scores) if block_scores else 0
            }

            logger.info(f"Statistical analysis: {malicious_blocks}/{total_blocks} malicious blocks ({malicious_ratio:.1%})")

        except Exception as e:
            logger.error(f"Statistical analysis failed: {e}")
            result['status'] = 'error'
            result['error'] = str(e)

        return result

    def analyze_android_doc2vec(self, file_path: str) -> Dict[str, any]:
        """
        Android APK analysis using Doc2Vec vectorization
        Based on: Raghav, "Static Analysis for Android Malware detection using document vectors"
        """
        result = {
            'scanner': 'android_doc2vec',
            'status': 'not_available',
            'malware_detected': False,
            'suspicious_score': 0,
            'vector_analysis': {}
        }

        if not DOC2VEC_AVAILABLE or not self.android_extractor:
            result['status'] = 'not_installed'
            result['message'] = 'Android Doc2Vec extractor not available'
            return result

        try:
            abs_file_path = str(Path(file_path).resolve())

            # Check if file is APK
            if not abs_file_path.lower().endswith('.apk'):
                result['status'] = 'not_applicable'
                result['message'] = 'Not an APK file'
                return result

            logger.info("Running Android Doc2Vec analysis...")

            # Extract 400-dimensional feature vector (200 from Manifest + 200 from Dex)
            feature_vector = self.android_extractor.extract_apk_features(abs_file_path)

            if feature_vector is None or len(feature_vector) == 0:
                result['status'] = 'error'
                result['error'] = 'Failed to extract feature vector'
                return result

            # Analyze vector statistics
            import numpy as np
            vector_mean = np.mean(np.abs(feature_vector))
            vector_std = np.std(feature_vector)
            vector_max = np.max(np.abs(feature_vector))
            zero_count = np.sum(feature_vector == 0)

            # Heuristic scoring (replace with trained CNN/SVM in production)
            score = 0

            # Check if vectors are mostly zero (failed extraction)
            if zero_count > 350:  # >87.5% zeros
                score = 0  # Likely benign or failed extraction
            else:
                # High variance and non-zero vectors indicate complex code
                if vector_std > 0.5:
                    score += 30
                if vector_mean > 0.1:
                    score += 25
                if vector_max > 2.0:
                    score += 20

                # Check for anomalous patterns
                manifest_vector = feature_vector[:200]
                dex_vector = feature_vector[200:]

                manifest_mean = np.mean(np.abs(manifest_vector))
                dex_mean = np.mean(np.abs(dex_vector))

                # If Dex has significantly higher complexity than Manifest
                if dex_mean > manifest_mean * 2:
                    score += 25

            is_malicious = score >= 50

            result['status'] = 'completed'
            result['malware_detected'] = is_malicious
            result['suspicious_score'] = min(score, 100)
            result['vector_analysis'] = {
                'vector_size': len(feature_vector),
                'mean_value': round(float(vector_mean), 4),
                'std_deviation': round(float(vector_std), 4),
                'max_value': round(float(vector_max), 4),
                'zero_count': int(zero_count),
                'manifest_complexity': round(float(np.mean(np.abs(feature_vector[:200]))), 4),
                'dex_complexity': round(float(np.mean(np.abs(feature_vector[200:]))), 4)
            }

            logger.info(f"Doc2Vec analysis: Score={score}, Malicious={is_malicious}")

        except Exception as e:
            logger.error(f"Android Doc2Vec analysis failed: {e}")
            result['status'] = 'error'
            result['error'] = str(e)

        return result

    def analyze_apk(self, file_path: str) -> Dict[str, any]:
        """Analyze APK files"""
        result = {
            'scanner': 'apk_analyzer',
            'status': 'not_available',
            'suspicious_score': 0,
            'threats': []
        }

        try:
            score = 0
            threats = []

            # Basic ZIP structure check
            with zipfile.ZipFile(file_path, 'r') as apk:
                namelist = apk.namelist()

                # Check for required APK components
                has_manifest = 'AndroidManifest.xml' in namelist
                has_dex = any(f.endswith('.dex') for f in namelist)
                has_resources = 'resources.arsc' in namelist

                if not has_manifest:
                    threats.append({
                        'type': 'Missing AndroidManifest.xml',
                        'severity': 'high',
                        'details': 'Not a valid APK file'
                    })
                    score += 50

                if not has_dex:
                    threats.append({
                        'type': 'No DEX files found',
                        'severity': 'high',
                        'details': 'APK has no executable code'
                    })
                    score += 40

                # Check for suspicious files
                suspicious_files = [f for f in namelist if any(x in f.lower() for x in
                                   ['payload', 'exploit', 'root', 'su', 'busybox'])]
                if suspicious_files:
                    threats.append({
                        'type': 'Suspicious File Names',
                        'severity': 'medium',
                        'files': suspicious_files[:5]
                    })
                    score += 20

                # Check for multiple DEX files (could be multidex or malicious)
                dex_files = [f for f in namelist if f.endswith('.dex')]
                if len(dex_files) > 5:
                    threats.append({
                        'type': 'Excessive DEX Files',
                        'severity': 'low',
                        'count': len(dex_files)
                    })
                    score += 10

            result['suspicious_score'] = min(score, 100)
            result['threats'] = threats
            result['status'] = 'analyzed'
            result['threat_level'] = 'high' if score >= 60 else 'medium' if score >= 30 else 'low'

            logger.info(f"APK analysis completed: Score={score}, Threats={len(threats)}")

        except zipfile.BadZipFile:
            result['status'] = 'invalid_apk'
            result['error'] = 'Not a valid ZIP/APK file'
        except Exception as e:
            logger.error(f"APK analysis failed: {e}")
            result['status'] = 'error'
            result['error'] = str(e)

        return result

    def analyze_archive(self, file_path: str, file_type: str) -> Dict[str, any]:
        """Analyze ZIP/RAR/archive files"""
        result = {
            'scanner': 'archive_analyzer',
            'status': 'not_available',
            'suspicious_score': 0,
            'threats': []
        }

        try:
            score = 0
            threats = []

            if file_type in ['ZIP', 'APK', 'OFFICE_XML']:
                with zipfile.ZipFile(file_path, 'r') as archive:
                    namelist = archive.namelist()

                    # Check for executable files in archive
                    executables = [f for f in namelist if f.lower().endswith(('.exe', '.dll', '.scr', '.bat', '.cmd', '.vbs', '.js'))]
                    if executables and file_type == 'ZIP':
                        threats.append({
                            'type': 'Executable Files in Archive',
                            'severity': 'medium',
                            'count': len(executables),
                            'files': executables[:5]
                        })
                        score += 20

                    # Check for very large number of files
                    if len(namelist) > 10000:
                        threats.append({
                            'type': 'Excessive File Count',
                            'severity': 'low',
                            'count': len(namelist)
                        })
                        score += 10

            result['suspicious_score'] = min(score, 100)
            result['threats'] = threats
            result['status'] = 'analyzed'
            result['threat_level'] = 'high' if score >= 60 else 'medium' if score >= 30 else 'low'

        except Exception as e:
            logger.error(f"Archive analysis failed: {e}")
            result['status'] = 'error'
            result['error'] = str(e)

        return result

    def check_virustotal(self, hashes: Dict[str, str]) -> Dict[str, any]:
        """Check file reputation via VirusTotal"""
        result = {
            'scanner': 'virustotal',
            'status': 'not_available',
            'malicious': 0,
            'total': 0
        }

        api_key = self.config.get('virustotal', {}).get('api_key')
        if not api_key or api_key == 'YOUR_API_KEY_HERE':
            result['status'] = 'no_api_key'
            result['message'] = 'Configure VirusTotal API key in config.json'
            return result

        try:
            import vt

            client = vt.Client(api_key)

            file_id = hashes.get('sha256')
            if not file_id:
                result['status'] = 'no_hash'
                return result

            file_report = client.get_object(f"/files/{file_id}")

            result['status'] = 'checked'
            result['malicious'] = file_report.last_analysis_stats['malicious']
            result['suspicious'] = file_report.last_analysis_stats['suspicious']
            result['total'] = sum(file_report.last_analysis_stats.values())
            result['detection_rate'] = f"{result['malicious']}/{result['total']}"

            client.close()

            logger.info(f"VirusTotal: {result['malicious']}/{result['total']} detections")

        except ImportError:
            result['status'] = 'vt_not_installed'
            result['message'] = 'Install with: pip install vt-py'
        except Exception as e:
            logger.debug(f"VirusTotal check failed: {e}")
            result['status'] = 'not_found'
            result['message'] = 'File not found in VirusTotal database'

        return result

    def check_hybrid_analysis(self, file_path: str, hashes: Dict[str, str]) -> Dict[str, any]:
        """Check file via Hybrid Analysis cloud sandbox"""
        logger.info("=" * 60)
        logger.info("HYBRID ANALYSIS CHECK STARTED")
        logger.info(f"File: {file_path}")
        logger.info(f"SHA256: {hashes.get('sha256', 'N/A')}")
        logger.info("=" * 60)

        result = {
            'scanner': 'hybrid_analysis',
            'status': 'not_available',
            'verdict': 'unknown',
            'threat_score': 0,
            'av_detect': 0
        }

        # Check for API key in config
        logger.info(f"Config keys: {list(self.config.keys())}")
        ha_config = self.config.get('hybrid_analysis', {})
        logger.info(f"HA config found: {bool(ha_config)}")
        api_key = ha_config.get('api_key')
        logger.info(f"API key found: {bool(api_key)}, length: {len(api_key) if api_key else 0}")
        logger.info(f"API key configured: {bool(api_key and api_key != 'YOUR_API_KEY_HERE')}")
        if not api_key or api_key == 'YOUR_API_KEY_HERE':
            result['status'] = 'no_api_key'
            result['message'] = 'Configure Hybrid Analysis API key in config.json'
            logger.error(f"No valid API key. api_key={api_key}")
            return result

        try:
            from hybrid_analysis_client import HybridAnalysisClient

            client = HybridAnalysisClient(api_key)

            # First check if report already exists by hash
            sha256 = hashes.get('sha256')
            if sha256:
                logger.info(f"Checking Hybrid Analysis for existing report...")
                existing = client.search_hash(sha256)

                if existing and len(existing) > 0:
                    logger.info("Found existing Hybrid Analysis report")
                    report = existing[0]
                    parsed = client.parse_report_for_ziwiz(report)

                    result['status'] = 'existing_report'
                    result['verdict'] = parsed.get('verdict', 'unknown')
                    result['threat_score'] = parsed.get('threat_score', 0)
                    result['threat_level'] = parsed.get('threat_level', 0)
                    result['av_detect'] = parsed.get('av_detect', 0)
                    result['vx_family'] = parsed.get('vx_family', '')
                    result['classification_tags'] = parsed.get('classification_tags', [])
                    result['mitre_techniques'] = parsed.get('mitre_techniques', [])
                    result['signatures'] = parsed.get('signatures', [])
                    result['network'] = parsed.get('network', {})
                    result['report_url'] = parsed.get('report_url', '')
                    result['job_id'] = parsed.get('job_id', '')

                    logger.info(f"Hybrid Analysis: {result['verdict']} (score: {result['threat_score']}/100)")
                    return result

            # Check file size limit (100MB for Hybrid Analysis)
            file_size = Path(file_path).stat().st_size
            if file_size > 100 * 1024 * 1024:
                result['status'] = 'file_too_large'
                result['message'] = f'File too large: {file_size / 1024 / 1024:.2f}MB (max 100MB)'
                logger.warning(result['message'])
                return result

            # Submit for new analysis (with timeout - don't wait too long)
            logger.info("Submitting to Hybrid Analysis cloud sandbox...")
            logger.info("Note: Analysis may take 5-10 minutes. Checking for quick result...")

            # Try to get result with 2-minute timeout (don't block too long)
            report = client.analyze_file(
                file_path,
                check_existing=False,  # Already checked above
                wait_for_result=True,
                max_wait=120  # 2 minutes max
            )

            if report and 'state' in report and report['state'] == 'SUBMITTED':
                # Analysis queued but not complete
                result['status'] = 'submitted'
                result['job_id'] = report.get('job_id', '')
                result['message'] = 'Analysis submitted. Check later at https://www.hybrid-analysis.com'
                logger.info(f"Analysis submitted (Job ID: {result['job_id']})")
                return result

            elif report:
                # Got complete report
                parsed = client.parse_report_for_ziwiz(report)

                result['status'] = 'completed'
                result['verdict'] = parsed.get('verdict', 'unknown')
                result['threat_score'] = parsed.get('threat_score', 0)
                result['threat_level'] = parsed.get('threat_level', 0)
                result['av_detect'] = parsed.get('av_detect', 0)
                result['vx_family'] = parsed.get('vx_family', '')
                result['classification_tags'] = parsed.get('classification_tags', [])
                result['mitre_techniques'] = parsed.get('mitre_techniques', [])
                result['signatures'] = parsed.get('signatures', [])
                result['network'] = parsed.get('network', {})
                result['report_url'] = parsed.get('report_url', '')
                result['job_id'] = parsed.get('job_id', '')

                logger.info(f"Hybrid Analysis: {result['verdict']} (score: {result['threat_score']}/100)")
                logger.info(f"Report: {result['report_url']}")

            else:
                result['status'] = 'analysis_failed'
                result['message'] = 'Analysis could not be completed'

        except ImportError:
            result['status'] = 'client_not_found'
            result['message'] = 'Hybrid Analysis client not available'
        except Exception as e:
            logger.error(f"Hybrid Analysis check failed: {e}")
            import traceback
            logger.error(traceback.format_exc())
            result['status'] = 'error'
            result['message'] = str(e)

        logger.info("=" * 60)
        logger.info(f"HYBRID ANALYSIS CHECK COMPLETE: {result['status']}")
        logger.info(f"Verdict: {result.get('verdict', 'N/A')}, Score: {result.get('threat_score', 0)}")
        logger.info("=" * 60)
        return result

    def scan_file(self, file_path: str) -> Dict[str, any]:
        """Comprehensive scan using all available tools"""
        logger.info(f"=" * 80)
        logger.info(f"Starting enhanced scan: {file_path}")
        logger.info(f"=" * 80)

        file_path_obj = Path(file_path).resolve()

        if not file_path_obj.exists():
            return {'error': f'File not found: {file_path}'}

        # Detect file type
        file_type, file_info = self.detect_file_type(str(file_path_obj))

        # Calculate hashes
        hashes = self.calculate_hashes(str(file_path_obj))

        # Run all scanners
        results = {
            'file_path': str(file_path_obj),
            'file_name': file_path_obj.name,
            'file_size': file_path_obj.stat().st_size,
            'file_type': file_type,
            'file_info': file_info,
            'scan_timestamp': datetime.now().isoformat(),
            'hashes': hashes,
            'scanners': {}
        }

        # YARA scan (all file types)
        logger.info("Running YARA scan...")
        results['scanners']['yara_advanced'] = self.scan_with_yara_advanced(str(file_path_obj), file_type)

        # Type-specific analysis
        if file_type == 'PE':
            logger.info("Running PE analysis...")
            results['scanners']['pe_advanced'] = self.analyze_pe_advanced(str(file_path_obj))
        elif file_type == 'ZIP' and file_info.get('subtype') == 'APK':
            logger.info("Running APK analysis...")
            results['scanners']['apk_analysis'] = self.analyze_apk(str(file_path_obj))

            # Run Android Doc2Vec analysis (Research Method 2)
            logger.info("Running Android Doc2Vec analysis...")
            results['scanners']['android_doc2vec'] = self.analyze_android_doc2vec(str(file_path_obj))
        elif file_type in ['ZIP', 'RAR']:
            logger.info("Running archive analysis...")
            results['scanners']['archive_analysis'] = self.analyze_archive(str(file_path_obj), file_type)

        # Statistical byte-level analysis (Research Method 1 - file-agnostic)
        logger.info("Running statistical byte-level analysis...")
        results['scanners']['statistical_analysis'] = self.analyze_statistical(str(file_path_obj))

        # VirusTotal
        logger.info("Checking VirusTotal...")
        results['scanners']['virustotal'] = self.check_virustotal(hashes)

        # Hybrid Analysis (Cloud Sandbox)
        logger.info("Running Hybrid Analysis cloud sandbox...")
        results['scanners']['hybrid_analysis'] = self.check_hybrid_analysis(str(file_path_obj), hashes)

        # IMPROVED: Overall threat assessment with context
        threat_indicators = []
        confidence_score = 0
        scoring_breakdown = []  # Detailed breakdown for transparency

        # Get scoring rules from config
        scoring_rules = self.scoring_config.get('scoring_rules', {})
        malware_threshold = self.scoring_config.get('detection_thresholds', {}).get('malware_threshold', {}).get('points', 40)

        # YARA detections (high confidence)
        if results['scanners']['yara_advanced'].get('malware_detected'):
            yara_matches = len(results['scanners']['yara_advanced'].get('matches', []))
            yara_points = scoring_rules.get('yara', {}).get('points_per_match', 40)
            threat_indicators.append(f'YARA rules matched ({yara_matches} detections)')
            confidence_score += yara_points
            scoring_breakdown.append({
                'scanner': 'YARA',
                'points': yara_points,
                'reason': f'{yara_matches} rule(s) matched',
                'can_detect_alone': True
            })

        # PE suspicious score (context-aware)
        pe_score = results['scanners'].get('pe_advanced', {}).get('suspicious_score', 0)
        if pe_score >= 70:  # Increased threshold from 60
            threat_indicators.append(f'High PE suspicion score ({pe_score})')
            confidence_score += 30
        elif pe_score >= 50:
            threat_indicators.append(f'Moderate PE suspicion score ({pe_score})')
            confidence_score += 15

        # APK suspicious score
        apk_score = results['scanners'].get('apk_analysis', {}).get('suspicious_score', 0)
        if apk_score >= 70:
            threat_indicators.append(f'High APK suspicion score ({apk_score})')
            confidence_score += 30

        # Statistical analysis detections (Research Method 1)
        stat_results = results['scanners'].get('statistical_analysis', {})
        if stat_results.get('malware_detected'):
            stat_score = stat_results.get('suspicious_score', 0)
            malicious_ratio = stat_results.get('block_analysis', {}).get('malicious_ratio', 0)
            threat_indicators.append(f'Statistical analysis: {malicious_ratio:.1%} malicious blocks')
            confidence_score += 25 if stat_score >= 70 else 15

        # Android Doc2Vec detections (Research Method 2)
        doc2vec_results = results['scanners'].get('android_doc2vec', {})
        if doc2vec_results.get('malware_detected'):
            doc2vec_score = doc2vec_results.get('suspicious_score', 0)
            threat_indicators.append(f'Android Doc2Vec analysis flagged malicious')
            confidence_score += 30 if doc2vec_score >= 70 else 20

        # VirusTotal detections (high confidence if multiple engines)
        vt_malicious = results['scanners']['virustotal'].get('malicious', 0)
        vt_total = results['scanners']['virustotal'].get('total', 0)
        if vt_malicious > 0:
            detection_ratio = vt_malicious / vt_total if vt_total > 0 else 0
            if detection_ratio > 0.1:  # More than 10% of engines
                threat_indicators.append(f'VirusTotal: {vt_malicious}/{vt_total} engines detected')
                confidence_score += 40

        # Hybrid Analysis cloud sandbox (real behavioral analysis)
        ha_results = results['scanners'].get('hybrid_analysis', {})
        ha_status = ha_results.get('status')

        if ha_status in ['existing_report', 'completed']:
            ha_verdict = ha_results.get('verdict', 'unknown')
            ha_threat_score = ha_results.get('threat_score', 0)
            ha_threat_level = ha_results.get('threat_level', 0)

            # Hybrid Analysis provides highly reliable results
            if ha_verdict == 'malicious':
                threat_indicators.append(f'Hybrid Analysis: MALICIOUS (score: {ha_threat_score}/100)')
                # High confidence - cloud sandbox with behavioral analysis
                confidence_score += 50
                scoring_breakdown.append({
                    'scanner': 'Hybrid Analysis',
                    'points': 50,
                    'reason': f'Cloud sandbox verdict: {ha_verdict} (threat_score: {ha_threat_score})',
                    'can_detect_alone': True
                })
            elif ha_verdict == 'suspicious':
                threat_indicators.append(f'Hybrid Analysis: SUSPICIOUS (score: {ha_threat_score}/100)')
                confidence_score += 35
                scoring_breakdown.append({
                    'scanner': 'Hybrid Analysis',
                    'points': 35,
                    'reason': f'Cloud sandbox verdict: {ha_verdict} (threat_score: {ha_threat_score})',
                    'can_detect_alone': False
                })
            elif ha_verdict == 'no specific threat':
                # Clean verdict from sandbox
                logger.info(f"Hybrid Analysis: Clean (score: {ha_threat_score}/100)")

            # Additional indicators from Hybrid Analysis
            if ha_results.get('av_detect', 0) > 0:
                av_count = ha_results['av_detect']
                threat_indicators.append(f'Hybrid Analysis AV engines: {av_count} detections')

            if ha_results.get('vx_family'):
                threat_indicators.append(f'Malware family: {ha_results["vx_family"]}')

            if ha_results.get('classification_tags'):
                tags = ', '.join(ha_results['classification_tags'][:3])
                threat_indicators.append(f'Tags: {tags}')

        # FIXED: Only mark as malware if high confidence (using configurable threshold)
        results['malware_detected'] = confidence_score >= malware_threshold
        results['threat_indicators'] = threat_indicators
        results['confidence_score'] = min(confidence_score, 100)
        results['scoring_breakdown'] = scoring_breakdown  # Add detailed scoring info
        results['malware_threshold'] = malware_threshold  # Show threshold used

        # Risk level based on confidence (using configurable thresholds)
        risk_levels = self.scoring_config.get('detection_thresholds', {}).get('risk_levels', {})
        high_threshold = risk_levels.get('high', {}).get('points_threshold', 70)
        medium_threshold = risk_levels.get('medium', {}).get('points_threshold', 40)

        if confidence_score >= high_threshold:
            results['risk_level'] = 'high'
        elif confidence_score >= medium_threshold:
            results['risk_level'] = 'medium'
        else:
            results['risk_level'] = 'low'

        logger.info(f"=" * 80)
        logger.info(f"Scan complete: {'MALWARE DETECTED' if results['malware_detected'] else 'CLEAN'}")
        logger.info(f"Risk Level: {results['risk_level'].upper()} (Confidence: {confidence_score}%)")
        logger.info(f"=" * 80)

        return results

    def generate_report(self, results: dict, format: str = 'text') -> str:
        """Generate scan report"""
        if format == 'json':
            return json.dumps(results, indent=2)

        # Text report
        report = []
        report.append("=" * 80)
        report.append("ENHANCED MALWARE DETECTION REPORT")
        report.append("=" * 80)
        report.append(f"File: {results['file_name']}")
        report.append(f"Path: {results['file_path']}")
        report.append(f"Type: {results['file_type']}")
        report.append(f"Size: {results['file_size']:,} bytes")
        report.append(f"Scan Time: {results['scan_timestamp']}")
        report.append("")

        report.append("HASHES:")
        for algo, hash_val in results['hashes'].items():
            report.append(f"  {algo.upper():8} {hash_val}")
        report.append("")

        report.append("=" * 80)
        report.append(f"VERDICT: {'[!] MALWARE DETECTED' if results['malware_detected'] else '[OK] CLEAN'}")
        report.append(f"RISK LEVEL: {results['risk_level'].upper()}")
        report.append(f"CONFIDENCE: {results.get('confidence_score', 0)}%")
        report.append("=" * 80)
        report.append("")

        if results['threat_indicators']:
            report.append("THREAT INDICATORS:")
            for indicator in results['threat_indicators']:
                report.append(f"  • {indicator}")
            report.append("")

        # YARA Results
        yara = results['scanners']['yara_advanced']
        report.append("YARA SCAN:")
        report.append(f"  Status: {yara['status']}")
        if yara.get('matches'):
            report.append(f"  Matches: {len(yara['matches'])}")
            report.append(f"  Categories: {', '.join(yara['categories_matched'])}")
            for match in yara['matches'][:5]:
                report.append(f"    - {match['rule']} ({match['category']})")
        else:
            report.append("  No matches found")
        report.append("")

        # Type-specific analysis
        if 'pe_advanced' in results['scanners']:
            pe = results['scanners']['pe_advanced']
            report.append("PE ANALYSIS:")
            report.append(f"  Status: {pe['status']}")
            if pe.get('is_pe'):
                report.append(f"  Suspicious Score: {pe['suspicious_score']}/100")
                report.append(f"  Threat Level: {pe.get('threat_level', 'N/A').upper()}")
                if pe.get('threats'):
                    report.append(f"  Threats Found: {len(pe['threats'])}")
                    for threat in pe['threats']:
                        report.append(f"    [{threat['severity'].upper()}] {threat['type']}")
            report.append("")

        if 'apk_analysis' in results['scanners']:
            apk = results['scanners']['apk_analysis']
            report.append("APK ANALYSIS:")
            report.append(f"  Status: {apk['status']}")
            report.append(f"  Suspicious Score: {apk.get('suspicious_score', 0)}/100")
            if apk.get('threats'):
                report.append(f"  Threats Found: {len(apk['threats'])}")
                for threat in apk['threats']:
                    report.append(f"    [{threat['severity'].upper()}] {threat['type']}")
            report.append("")

        # Statistical Analysis (Research Method 1)
        if 'statistical_analysis' in results['scanners']:
            stat = results['scanners']['statistical_analysis']
            report.append("STATISTICAL BYTE-LEVEL ANALYSIS (Tabish et al.):")
            report.append(f"  Status: {stat['status']}")
            if stat.get('status') == 'completed':
                report.append(f"  Malware Detected: {'YES' if stat.get('malware_detected') else 'NO'}")
                report.append(f"  Suspicious Score: {stat.get('suspicious_score', 0)}/100")
                block_info = stat.get('block_analysis', {})
                if block_info:
                    report.append(f"  Total Blocks: {block_info.get('total_blocks', 0)}")
                    report.append(f"  Malicious Blocks: {block_info.get('malicious_blocks', 0)}")
                    report.append(f"  Malicious Ratio: {block_info.get('malicious_ratio', 0):.1%}")
                    report.append(f"  Avg Block Score: {block_info.get('average_block_score', 0)}")
            report.append("")

        # Android Doc2Vec Analysis (Research Method 2)
        if 'android_doc2vec' in results['scanners']:
            doc2vec = results['scanners']['android_doc2vec']
            report.append("ANDROID DOC2VEC ANALYSIS (Raghav):")
            report.append(f"  Status: {doc2vec['status']}")
            if doc2vec.get('status') == 'completed':
                report.append(f"  Malware Detected: {'YES' if doc2vec.get('malware_detected') else 'NO'}")
                report.append(f"  Suspicious Score: {doc2vec.get('suspicious_score', 0)}/100")
                vector_info = doc2vec.get('vector_analysis', {})
                if vector_info:
                    report.append(f"  Vector Size: {vector_info.get('vector_size', 0)}")
                    report.append(f"  Manifest Complexity: {vector_info.get('manifest_complexity', 0)}")
                    report.append(f"  Dex Complexity: {vector_info.get('dex_complexity', 0)}")
            report.append("")

        # VirusTotal
        vt = results['scanners']['virustotal']
        report.append("VIRUSTOTAL:")
        report.append(f"  Status: {vt['status']}")
        if vt.get('detection_rate'):
            report.append(f"  Detection Rate: {vt['detection_rate']}")
            report.append(f"  Malicious: {vt['malicious']}")
            report.append(f"  Suspicious: {vt.get('suspicious', 0)}")
        report.append("")

        return "\n".join(report)


def main():
    """Main entry point"""
    parser = argparse.ArgumentParser(
        description='Enhanced Malware Detector - Multi-Format Support',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Supported File Formats:
  - PE files (EXE, DLL, SYS)
  - APK files (Android packages)
  - ISO/IMG files
  - Archives (ZIP, RAR)
  - PDF files
  - Office documents (DOC, DOCX, XLS, XLSX)
  - Scripts (Python, Shell)

Examples:
  python enhanced_detector.py --file suspicious.exe
  python enhanced_detector.py --file malware.apk --format json
  python enhanced_detector.py --file document.pdf --output report.txt
        """
    )
    parser.add_argument('--file', required=True, help='File to scan')
    parser.add_argument('--config', default='../config.json', help='Config file')
    parser.add_argument('--format', choices=['text', 'json'], default='text', help='Output format')
    parser.add_argument('--output', help='Output file for report')
    parser.add_argument('--verbose', action='store_true', help='Verbose output')

    args = parser.parse_args()

    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)

    # Initialize detector
    detector = EnhancedDetector(args.config)

    # Scan file
    results = detector.scan_file(args.file)

    # Generate report
    report = detector.generate_report(results, args.format)
    print(report)

    # Save to file if requested
    if args.output:
        with open(args.output, 'w') as f:
            f.write(report)
        logger.info(f"Report saved to: {args.output}")

    # Exit with appropriate code
    sys.exit(1 if results.get('malware_detected', False) else 0)


if __name__ == '__main__':
    main()
