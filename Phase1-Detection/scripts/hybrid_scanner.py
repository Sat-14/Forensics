"""
Hybrid Malware Scanner - Integration of Statistical and Android Doc2Vec Methods
Combines two research-backed methodologies for comprehensive malware detection
"""

import os
import json
import pickle
from typing import Dict, List, Tuple
from datetime import datetime
import numpy as np
from sklearn.ensemble import AdaBoostClassifier
from sklearn.tree import DecisionTreeClassifier
from sklearn.svm import SVC

from statistical_features import StatisticalFeatureExtractor
from android_doc2vec import AndroidDoc2VecExtractor


class HybridScanner:
    """
    Hybrid malware scanner integrating:
    1. Statistical byte-level analysis (Tabish et al.)
    2. Android Doc2Vec analysis (Raghav)
    """

    def __init__(self,
                 statistical_model_path: str = None,
                 android_model_path: str = None,
                 doc2vec_model_path: str = None):
        """
        Args:
            statistical_model_path: Path to trained AdaBoost model for statistical analysis
            android_model_path: Path to trained CNN/SVM model for Android analysis
            doc2vec_model_path: Path to trained Doc2Vec model
        """
        # Initialize feature extractors
        self.stat_extractor = StatisticalFeatureExtractor()
        self.android_extractor = AndroidDoc2VecExtractor(model_path=doc2vec_model_path)

        # Load or initialize classifiers
        self.statistical_classifier = self._load_statistical_model(statistical_model_path)
        self.android_classifier = self._load_android_model(android_model_path)

        # Configuration
        self.malicious_block_threshold = 0.5  # 50% malicious blocks = malicious file

    def _load_statistical_model(self, model_path: str) -> AdaBoostClassifier:
        """Load or create AdaBoost + Decision Tree classifier"""
        if model_path and os.path.exists(model_path):
            with open(model_path, 'rb') as f:
                return pickle.load(f)
        else:
            # Create mock model (replace with trained model in production)
            base_estimator = DecisionTreeClassifier(max_depth=10)
            model = AdaBoostClassifier(
                estimator=base_estimator,
                n_estimators=50,
                learning_rate=1.0
            )
            return model

    def _load_android_model(self, model_path: str) -> SVC:
        """Load or create SVM classifier for Android"""
        if model_path and os.path.exists(model_path):
            with open(model_path, 'rb') as f:
                return pickle.load(f)
        else:
            # Create mock SVM model (replace with CNN or trained model)
            model = SVC(kernel='rbf', probability=True)
            return model

    def legacy_scan(self, file_path: str) -> Dict:
        """
        Mock legacy/existing scanner (signature-based, YARA, etc.)
        Replace with actual existing scanner integration
        """
        return {
            "method": "legacy",
            "status": "scanned",
            "threat_detected": False,
            "signature_matches": []
        }

    def statistical_scan(self, file_path: str) -> Dict:
        """
        Method 1: Statistical byte-level analysis

        Returns:
            Detection results with block-level analysis
        """
        try:
            # Extract features from all blocks
            block_features, total_blocks = self.stat_extractor.extract_file_features(file_path)

            if total_blocks == 0:
                return {
                    "method": "statistical",
                    "status": "error",
                    "error": "No blocks extracted"
                }

            # Classify each block
            malicious_blocks = 0
            block_predictions = []

            for features in block_features:
                try:
                    # Check if model is fitted
                    if hasattr(self.statistical_classifier, 'classes_'):
                        prediction = self.statistical_classifier.predict([features])[0]
                        probability = self.statistical_classifier.predict_proba([features])[0]
                    else:
                        # Mock prediction if model not trained
                        # Use entropy and Simpson's index as heuristic
                        entropy_val = features[8]  # Entropy is 9th feature
                        simpsons_val = features[0]  # Simpson's is 1st feature

                        # High entropy + low Simpson's = potentially malicious
                        if entropy_val > 6.5 and simpsons_val < 0.01:
                            prediction = 1
                            probability = [0.3, 0.7]
                        else:
                            prediction = 0
                            probability = [0.8, 0.2]

                    block_predictions.append(prediction)
                    if prediction == 1:
                        malicious_blocks += 1

                except Exception as e:
                    block_predictions.append(0)

            # Calculate malicious ratio
            malicious_ratio = malicious_blocks / total_blocks

            # Determine if file is malicious
            is_malicious = malicious_ratio >= self.malicious_block_threshold

            return {
                "method": "statistical",
                "status": "completed",
                "threat_detected": is_malicious,
                "total_blocks": total_blocks,
                "malicious_blocks": malicious_blocks,
                "malicious_ratio": float(malicious_ratio),
                "threshold": self.malicious_block_threshold,
                "confidence": float(malicious_ratio) if is_malicious else float(1 - malicious_ratio)
            }

        except Exception as e:
            return {
                "method": "statistical",
                "status": "error",
                "error": str(e)
            }

    def android_scan(self, apk_path: str) -> Dict:
        """
        Method 2: Android Doc2Vec analysis

        Returns:
            Detection results for Android APK
        """
        try:
            # Extract 400-dimensional feature vector
            features = self.android_extractor.extract_apk_features(apk_path)

            if features is None or len(features) == 0:
                return {
                    "method": "android_doc2vec",
                    "status": "error",
                    "error": "Failed to extract APK features"
                }

            # Classify using trained model
            try:
                if hasattr(self.android_classifier, 'classes_'):
                    prediction = self.android_classifier.predict([features])[0]
                    probability = self.android_classifier.predict_proba([features])[0]
                else:
                    # Mock prediction based on vector analysis
                    # Check for zero vectors (failed extraction)
                    if np.all(features == 0):
                        prediction = 0
                        probability = [0.9, 0.1]
                    else:
                        # Use vector statistics as heuristic
                        mean_val = np.mean(np.abs(features))
                        std_val = np.std(features)

                        if std_val > 0.5 and mean_val > 0.1:
                            prediction = 1
                            probability = [0.2, 0.8]
                        else:
                            prediction = 0
                            probability = [0.7, 0.3]

                is_malicious = bool(prediction == 1)
                confidence = float(probability[1] if is_malicious else probability[0])

                return {
                    "method": "android_doc2vec",
                    "status": "completed",
                    "threat_detected": is_malicious,
                    "confidence": confidence,
                    "feature_vector_size": len(features)
                }

            except Exception as e:
                return {
                    "method": "android_doc2vec",
                    "status": "error",
                    "error": f"Classification failed: {str(e)}"
                }

        except Exception as e:
            return {
                "method": "android_doc2vec",
                "status": "error",
                "error": str(e)
            }

    def scan(self, file_path: str) -> Dict:
        """
        Main scanning method - orchestrates all detection methods

        Args:
            file_path: Path to file to scan

        Returns:
            Comprehensive scan results in JSON format
        """
        if not os.path.exists(file_path):
            return {
                "error": "File not found",
                "file_path": file_path
            }

        # Initialize results
        results = {
            "file_path": file_path,
            "file_name": os.path.basename(file_path),
            "file_size": os.path.getsize(file_path),
            "scan_timestamp": datetime.now().isoformat(),
            "scans": {}
        }

        # Step 1: Run legacy scan
        results["scans"]["legacy"] = self.legacy_scan(file_path)

        # Step 2: Check file extension for Android-specific scan
        file_ext = os.path.splitext(file_path)[1].lower()

        if file_ext == '.apk':
            results["scans"]["android_doc2vec"] = self.android_scan(file_path)

        # Step 3: Run statistical scan (file-agnostic fallback/confirmation)
        results["scans"]["statistical"] = self.statistical_scan(file_path)

        # Aggregate results
        results["final_verdict"] = self._aggregate_results(results["scans"])

        return results

    def _aggregate_results(self, scans: Dict) -> Dict:
        """
        Aggregate results from multiple scanning methods

        Returns:
            Final verdict with confidence score
        """
        threat_votes = 0
        total_scans = 0
        max_confidence = 0.0

        for scan_name, scan_result in scans.items():
            if scan_result.get("status") == "completed":
                total_scans += 1
                if scan_result.get("threat_detected"):
                    threat_votes += 1
                    max_confidence = max(max_confidence, scan_result.get("confidence", 0.0))

        if total_scans == 0:
            return {
                "is_malicious": False,
                "confidence": 0.0,
                "reason": "No scans completed successfully"
            }

        # Majority voting
        is_malicious = threat_votes > (total_scans / 2)

        return {
            "is_malicious": is_malicious,
            "threat_votes": threat_votes,
            "total_scans": total_scans,
            "confidence": max_confidence,
            "consensus": "MALICIOUS" if is_malicious else "CLEAN"
        }

    def batch_scan(self, file_paths: List[str]) -> List[Dict]:
        """
        Scan multiple files

        Args:
            file_paths: List of file paths to scan

        Returns:
            List of scan results
        """
        results = []
        for file_path in file_paths:
            result = self.scan(file_path)
            results.append(result)
        return results

    def save_results(self, results: Dict, output_path: str):
        """Save scan results to JSON file"""
        with open(output_path, 'w') as f:
            json.dump(results, f, indent=2)


def main():
    """Example usage"""
    scanner = HybridScanner()

    # Example: Scan a file
    file_path = "sample.apk"  # or any file

    if os.path.exists(file_path):
        results = scanner.scan(file_path)
        print(json.dumps(results, indent=2))

        # Save results
        scanner.save_results(results, "scan_results.json")
    else:
        print(f"File not found: {file_path}")


if __name__ == "__main__":
    main()
