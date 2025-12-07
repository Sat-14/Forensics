"""
Prediction Confidence Tracking System
Tracks prediction accuracy over time and calculates performance metrics
"""

import json
from datetime import datetime
from typing import List, Dict, Set
from pathlib import Path


class PredictionTracker:
    """Track TIE prediction accuracy over time"""

    def __init__(self, storage_path: str = None):
        """Initialize prediction tracker

        Args:
            storage_path: Path to store tracking data
        """
        if storage_path is None:
            self.storage_path = Path(__file__).parent / "prediction_history.json"
        else:
            self.storage_path = Path(storage_path)

        self.predictions = []
        self._load_history()

    def _load_history(self):
        """Load historical predictions from disk"""
        if self.storage_path.exists():
            try:
                with open(self.storage_path, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                    self.predictions = data.get('predictions', [])
                print(f"[+] Loaded {len(self.predictions)} historical predictions")
            except Exception as e:
                print(f"[!] Error loading prediction history: {e}")
                self.predictions = []
        else:
            self.predictions = []

    def _save_history(self):
        """Save predictions to disk"""
        try:
            with open(self.storage_path, 'w', encoding='utf-8') as f:
                json.dump({
                    'predictions': self.predictions,
                    'last_updated': datetime.now().isoformat()
                }, f, indent=2)
        except Exception as e:
            print(f"[!] Error saving prediction history: {e}")

    def log_prediction(self, incident_id: str, predicted_techniques: List[str],
                      probabilities: List[float] = None, threat_actor: str = None,
                      metadata: Dict = None):
        """Log a prediction for later accuracy tracking

        Args:
            incident_id: Unique incident identifier
            predicted_techniques: List of technique IDs predicted
            probabilities: Optional confidence scores for each prediction
            threat_actor: Optional identified threat actor
            metadata: Optional additional context
        """
        prediction = {
            'incident_id': incident_id,
            'timestamp': datetime.now().isoformat(),
            'predicted_techniques': predicted_techniques,
            'probabilities': probabilities or [],
            'threat_actor': threat_actor,
            'metadata': metadata or {},
            'actual_techniques': None,  # Fill in later
            'outcome': None  # 'correct', 'partial', 'incorrect'
        }

        self.predictions.append(prediction)
        self._save_history()

        print(f"[+] Logged prediction for incident {incident_id}")
        print(f"    Predicted: {', '.join(predicted_techniques[:5])}")

    def log_actual(self, incident_id: str, actual_techniques: List[str]):
        """Log actual techniques observed after prediction

        Args:
            incident_id: Incident identifier matching log_prediction
            actual_techniques: Techniques that actually occurred
        """
        for prediction in self.predictions:
            if prediction['incident_id'] == incident_id:
                prediction['actual_techniques'] = actual_techniques
                prediction['actual_timestamp'] = datetime.now().isoformat()

                # Calculate outcome
                predicted_set = set(prediction['predicted_techniques'])
                actual_set = set(actual_techniques)

                if predicted_set == actual_set:
                    prediction['outcome'] = 'correct'
                elif predicted_set & actual_set:  # Some overlap
                    prediction['outcome'] = 'partial'
                else:
                    prediction['outcome'] = 'incorrect'

                self._save_history()
                print(f"[+] Updated incident {incident_id} with actual outcomes")
                print(f"    Outcome: {prediction['outcome'].upper()}")
                return True

        print(f"[!] Incident {incident_id} not found in predictions")
        return False

    def calculate_accuracy(self, days: int = 30) -> Dict:
        """Calculate prediction accuracy metrics

        Args:
            days: Number of days to analyze (default 30)

        Returns:
            Dictionary with accuracy metrics
        """
        # Filter to predictions with actual results
        evaluated = [p for p in self.predictions if p['actual_techniques'] is not None]

        if not evaluated:
            return {
                'total_predictions': 0,
                'overall_accuracy': 0,
                'precision': 0,
                'recall': 0,
                'f1_score': 0
            }

        # Calculate metrics
        total = len(evaluated)
        correct = sum(1 for p in evaluated if p['outcome'] == 'correct')
        partial = sum(1 for p in evaluated if p['outcome'] == 'partial')

        # Calculate precision and recall
        total_precision = 0
        total_recall = 0

        for pred in evaluated:
            predicted_set = set(pred['predicted_techniques'])
            actual_set = set(pred['actual_techniques'])

            if predicted_set:
                precision = len(predicted_set & actual_set) / len(predicted_set)
                total_precision += precision

            if actual_set:
                recall = len(predicted_set & actual_set) / len(actual_set)
                total_recall += recall

        avg_precision = total_precision / total if total > 0 else 0
        avg_recall = total_recall / total if total > 0 else 0

        # F1 score
        if avg_precision + avg_recall > 0:
            f1_score = 2 * (avg_precision * avg_recall) / (avg_precision + avg_recall)
        else:
            f1_score = 0

        return {
            'total_predictions': total,
            'correct_predictions': correct,
            'partial_predictions': partial,
            'incorrect_predictions': total - correct - partial,
            'overall_accuracy': (correct + 0.5 * partial) / total if total > 0 else 0,
            'precision': avg_precision,
            'recall': avg_recall,
            'f1_score': f1_score
        }

    def get_technique_accuracy(self, technique_id: str = None) -> Dict:
        """Get accuracy for specific technique or all techniques

        Args:
            technique_id: Optional specific technique to analyze

        Returns:
            Dictionary with per-technique accuracy
        """
        technique_stats = {}

        evaluated = [p for p in self.predictions if p['actual_techniques'] is not None]

        for pred in evaluated:
            for tech in pred['predicted_techniques']:
                if technique_id and tech != technique_id:
                    continue

                if tech not in technique_stats:
                    technique_stats[tech] = {
                        'predicted_count': 0,
                        'correct_count': 0,
                        'accuracy': 0
                    }

                technique_stats[tech]['predicted_count'] += 1

                if tech in pred['actual_techniques']:
                    technique_stats[tech]['correct_count'] += 1

        # Calculate accuracy for each technique
        for tech, stats in technique_stats.items():
            if stats['predicted_count'] > 0:
                stats['accuracy'] = stats['correct_count'] / stats['predicted_count']

        return technique_stats

    def get_performance_summary(self) -> str:
        """Generate human-readable performance summary

        Returns:
            Formatted summary string
        """
        metrics = self.calculate_accuracy()
        technique_acc = self.get_technique_accuracy()

        # Sort techniques by accuracy
        sorted_techniques = sorted(
            technique_acc.items(),
            key=lambda x: x[1]['accuracy'],
            reverse=True
        )

        summary = []
        summary.append("=" * 80)
        summary.append("TIE MODEL PERFORMANCE SUMMARY")
        summary.append("=" * 80)
        summary.append("")

        summary.append(f"Total Predictions: {metrics['total_predictions']}")
        summary.append(f"Overall Accuracy: {metrics['overall_accuracy']:.1%}")
        summary.append(f"Precision: {metrics['precision']:.1%}")
        summary.append(f"Recall: {metrics['recall']:.1%}")
        summary.append(f"F1 Score: {metrics['f1_score']:.3f}")
        summary.append("")

        summary.append("Breakdown:")
        summary.append(f"  Correct: {metrics['correct_predictions']}")
        summary.append(f"  Partial: {metrics['partial_predictions']}")
        summary.append(f"  Incorrect: {metrics['incorrect_predictions']}")
        summary.append("")

        if sorted_techniques:
            summary.append("Top Performing Predictions:")
            for tech, stats in sorted_techniques[:5]:
                summary.append(f"  {tech}: {stats['accuracy']:.1%} "
                             f"({stats['correct_count']}/{stats['predicted_count']})")
            summary.append("")

            if len(sorted_techniques) > 5:
                summary.append("Needs Improvement:")
                for tech, stats in sorted_techniques[-5:]:
                    summary.append(f"  {tech}: {stats['accuracy']:.1%} "
                                 f"({stats['correct_count']}/{stats['predicted_count']})")

        summary.append("")
        summary.append("=" * 80)

        return "\n".join(summary)


def test_prediction_tracker():
    """Test the prediction tracker"""
    print("\n" + "="*80)
    print("Testing Prediction Tracker")
    print("="*80 + "\n")

    tracker = PredictionTracker()

    # Log some test predictions
    print("[*] Logging test predictions...")

    # Incident 1: Ransomware (correct prediction)
    tracker.log_prediction(
        incident_id='INC-2024-001',
        predicted_techniques=['T1486', 'T1490', 'T1070'],
        probabilities=[0.92, 0.85, 0.78],
        threat_actor='REvil'
    )

    # Incident 2: Credential theft (partial match)
    tracker.log_prediction(
        incident_id='INC-2024-002',
        predicted_techniques=['T1003.001', 'T1055', 'T1071'],
        probabilities=[0.88, 0.75, 0.82]
    )

    # Incident 3: Phishing (incorrect prediction)
    tracker.log_prediction(
        incident_id='INC-2024-003',
        predicted_techniques=['T1059.001', 'T1105', 'T1027'],
        probabilities=[0.85, 0.79, 0.91]
    )

    print("\n[*] Simulating actual outcomes...")

    # Log actual outcomes
    tracker.log_actual('INC-2024-001', ['T1486', 'T1490', 'T1070'])  # Perfect match
    tracker.log_actual('INC-2024-002', ['T1003.001', 'T1021.002'])   # Partial match
    tracker.log_actual('INC-2024-003', ['T1566.001', 'T1204.002'])   # No match

    print("\n[*] Calculating accuracy metrics...")

    # Get performance summary
    print("\n" + tracker.get_performance_summary())

    # Get technique-specific accuracy
    print("\n[*] Technique-Specific Accuracy:")
    tech_acc = tracker.get_technique_accuracy()
    for tech, stats in sorted(tech_acc.items(), key=lambda x: x[1]['accuracy'], reverse=True):
        print(f"  {tech}: {stats['accuracy']:.1%} ({stats['correct_count']}/{stats['predicted_count']})")

    print("\n" + "="*80)
    print("Prediction Tracker Test Complete")
    print("="*80 + "\n")


if __name__ == "__main__":
    test_prediction_tracker()
