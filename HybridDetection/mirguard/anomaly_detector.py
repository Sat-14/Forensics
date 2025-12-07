#!/usr/bin/env python3
"""
MirGuard - Anomaly Detection using K-Means Clustering
Detects anomalies by measuring distance to benign cluster centroids
Reference: MirGuard paper - Section 3.4 "Anomaly Detection"
"""

import numpy as np
import pickle
import logging
from typing import List, Dict, Tuple, Optional
from pathlib import Path
from sklearn.cluster import KMeans
from sklearn.preprocessing import StandardScaler
from scipy.spatial.distance import euclidean, cosine

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class AnomalyDetector:
    """
    K-Means based anomaly detector for provenance graphs
    Clusters benign graph embeddings and detects anomalies based on distance
    """

    def __init__(
        self,
        n_clusters: int = 10,
        anomaly_threshold: float = 2.0,
        distance_metric: str = 'euclidean'
    ):
        """
        Initialize anomaly detector

        Args:
            n_clusters: Number of clusters for K-Means
            anomaly_threshold: Distance threshold for anomaly detection
                               (in standard deviations from nearest centroid)
            distance_metric: 'euclidean' or 'cosine'
        """
        self.n_clusters = n_clusters
        self.anomaly_threshold = anomaly_threshold
        self.distance_metric = distance_metric

        self.kmeans = KMeans(n_clusters=n_clusters, random_state=42, n_init=10)
        self.scaler = StandardScaler()

        self.centroids = None
        self.cluster_stats = None  # Mean and std of distances per cluster
        self.is_trained = False

    def train(self, embeddings: np.ndarray) -> None:
        """
        Train anomaly detector on benign graph embeddings

        Args:
            embeddings: Array of shape (n_samples, embedding_dim)
        """
        logger.info(f"Training anomaly detector on {len(embeddings)} benign samples")

        # Normalize embeddings
        embeddings_scaled = self.scaler.fit_transform(embeddings)

        # Fit K-Means
        self.kmeans.fit(embeddings_scaled)
        self.centroids = self.kmeans.cluster_centers_

        # Compute cluster statistics (distance distributions)
        self.cluster_stats = self._compute_cluster_statistics(embeddings_scaled)

        self.is_trained = True
        logger.info(f"Training complete. Centroids: {self.n_clusters}")

    def _compute_cluster_statistics(self, embeddings: np.ndarray) -> Dict:
        """
        Compute mean and std of distances within each cluster

        Args:
            embeddings: Normalized embeddings

        Returns:
            Dictionary with cluster statistics
        """
        stats = {}
        labels = self.kmeans.labels_

        for cluster_id in range(self.n_clusters):
            # Get embeddings in this cluster
            cluster_mask = labels == cluster_id
            cluster_embeddings = embeddings[cluster_mask]

            if len(cluster_embeddings) == 0:
                stats[cluster_id] = {'mean_dist': 0, 'std_dist': 1}
                continue

            # Compute distances to centroid
            centroid = self.centroids[cluster_id]
            distances = [
                self._compute_distance(emb, centroid)
                for emb in cluster_embeddings
            ]

            stats[cluster_id] = {
                'mean_dist': np.mean(distances),
                'std_dist': np.std(distances) if len(distances) > 1 else 1.0
            }

        return stats

    def predict(self, embedding: np.ndarray) -> Dict:
        """
        Predict if graph embedding is anomalous

        Args:
            embedding: Graph embedding vector (1D or 2D array)

        Returns:
            Dictionary with prediction results
        """
        if not self.is_trained:
            logger.warning("Detector not trained. Using mock predictions.")
            return self._mock_predict()

        # Ensure 2D
        if embedding.ndim == 1:
            embedding = embedding.reshape(1, -1)

        # Normalize
        embedding_scaled = self.scaler.transform(embedding)

        # Find nearest cluster
        nearest_cluster = self.kmeans.predict(embedding_scaled)[0]
        nearest_centroid = self.centroids[nearest_cluster]

        # Compute distance to nearest centroid
        distance = self._compute_distance(embedding_scaled[0], nearest_centroid)

        # Get cluster statistics
        cluster_stat = self.cluster_stats[nearest_cluster]
        mean_dist = cluster_stat['mean_dist']
        std_dist = cluster_stat['std_dist']

        # Compute anomaly score (z-score)
        if std_dist > 0:
            anomaly_score = (distance - mean_dist) / std_dist
        else:
            anomaly_score = distance

        # Determine if anomalous
        is_anomaly = anomaly_score > self.anomaly_threshold

        return {
            'is_anomaly': bool(is_anomaly),
            'anomaly_score': float(anomaly_score),
            'distance_to_centroid': float(distance),
            'nearest_cluster': int(nearest_cluster),
            'threshold': self.anomaly_threshold,
            'confidence': float(min(abs(anomaly_score) / self.anomaly_threshold, 1.0))
        }

    def predict_batch(self, embeddings: np.ndarray) -> List[Dict]:
        """
        Predict anomalies for batch of embeddings

        Args:
            embeddings: Array of shape (n_samples, embedding_dim)

        Returns:
            List of prediction dictionaries
        """
        results = []
        for embedding in embeddings:
            result = self.predict(embedding)
            results.append(result)

        return results

    def _compute_distance(self, vec1: np.ndarray, vec2: np.ndarray) -> float:
        """Compute distance between two vectors"""
        if self.distance_metric == 'euclidean':
            return euclidean(vec1, vec2)
        elif self.distance_metric == 'cosine':
            return cosine(vec1, vec2)
        else:
            return euclidean(vec1, vec2)

    def _mock_predict(self) -> Dict:
        """Mock prediction when model not trained"""
        return {
            'is_anomaly': False,
            'anomaly_score': 0.5,
            'distance_to_centroid': 1.0,
            'nearest_cluster': 0,
            'threshold': self.anomaly_threshold,
            'confidence': 0.5
        }

    def save_model(self, save_path: str) -> None:
        """Save trained model to disk"""
        model_data = {
            'kmeans': self.kmeans,
            'scaler': self.scaler,
            'centroids': self.centroids,
            'cluster_stats': self.cluster_stats,
            'n_clusters': self.n_clusters,
            'anomaly_threshold': self.anomaly_threshold,
            'distance_metric': self.distance_metric,
            'is_trained': self.is_trained
        }

        with open(save_path, 'wb') as f:
            pickle.dump(model_data, f)

        logger.info(f"Model saved to {save_path}")

    def load_model(self, load_path: str) -> None:
        """Load trained model from disk"""
        try:
            with open(load_path, 'rb') as f:
                model_data = pickle.load(f)

            self.kmeans = model_data['kmeans']
            self.scaler = model_data['scaler']
            self.centroids = model_data['centroids']
            self.cluster_stats = model_data['cluster_stats']
            self.n_clusters = model_data['n_clusters']
            self.anomaly_threshold = model_data['anomaly_threshold']
            self.distance_metric = model_data['distance_metric']
            self.is_trained = model_data['is_trained']

            logger.info(f"Model loaded from {load_path}")
        except Exception as e:
            logger.error(f"Failed to load model: {e}")
            raise


class MirGuardDetector:
    """
    Complete MirGuard detection pipeline
    Combines GAT encoder + Anomaly detector
    """

    def __init__(
        self,
        model_path: Optional[str] = None,
        detector_path: Optional[str] = None,
        embedding_dim: int = 256,
        n_clusters: int = 10,
        anomaly_threshold: float = 2.0
    ):
        """
        Initialize MirGuard detector

        Args:
            model_path: Path to pre-trained GAT encoder
            detector_path: Path to pre-trained anomaly detector
            embedding_dim: Embedding dimension
            n_clusters: Number of clusters
            anomaly_threshold: Anomaly detection threshold
        """
        from .gat_encoder import MirGuardModel

        # Initialize encoder
        self.encoder_model = MirGuardModel(
            node_feature_dim=64,
            embedding_dim=embedding_dim
        )

        # Load pre-trained encoder if available
        if model_path and Path(model_path).exists():
            self.encoder_model.load_pretrained(model_path)

        # Initialize anomaly detector
        self.anomaly_detector = AnomalyDetector(
            n_clusters=n_clusters,
            anomaly_threshold=anomaly_threshold
        )

        # Load pre-trained detector if available
        if detector_path and Path(detector_path).exists():
            self.anomaly_detector.load_model(detector_path)

    def detect_anomaly(self, graph: 'ProvenanceGraph') -> Dict:
        """
        Detect if provenance graph is anomalous

        Args:
            graph: ProvenanceGraph object

        Returns:
            Detection result dictionary
        """
        # Step 1: Encode graph
        embedding = self.encoder_model.encode_graph(graph)

        # Step 2: Detect anomaly
        result = self.anomaly_detector.predict(embedding)

        # Add graph statistics
        result['graph_stats'] = graph.get_statistics()

        return result

    def train_detector(
        self,
        benign_graphs: List['ProvenanceGraph']
    ) -> None:
        """
        Train anomaly detector on benign graphs

        Args:
            benign_graphs: List of benign provenance graphs
        """
        logger.info(f"Training detector on {len(benign_graphs)} benign graphs")

        # Encode all graphs
        embeddings = []
        for graph in benign_graphs:
            embedding = self.encoder_model.encode_graph(graph)
            embeddings.append(embedding.flatten())

        embeddings = np.array(embeddings)

        # Train anomaly detector
        self.anomaly_detector.train(embeddings)

        logger.info("Training complete")

    def save_models(self, encoder_path: str, detector_path: str) -> None:
        """Save both encoder and detector"""
        # Save encoder
        try:
            import torch
            torch.save({
                'encoder_state_dict': self.encoder_model.encoder.state_dict()
            }, encoder_path)
        except ImportError:
            logger.warning("PyTorch not available - skipping encoder save")

        # Save detector
        self.anomaly_detector.save_model(detector_path)

        logger.info(f"Models saved to {encoder_path} and {detector_path}")


if __name__ == '__main__':
    # Example usage
    print("Testing Anomaly Detector...")

    # Create mock embeddings
    np.random.seed(42)
    benign_embeddings = np.random.randn(100, 256)  # 100 benign samples

    # Train detector
    detector = AnomalyDetector(n_clusters=5, anomaly_threshold=2.0)
    detector.train(benign_embeddings)

    # Test benign sample
    benign_sample = np.random.randn(256)
    result = detector.predict(benign_sample)
    print(f"\nBenign sample: {result}")

    # Test anomalous sample (far from clusters)
    anomalous_sample = np.random.randn(256) * 5  # Scaled up
    result = detector.predict(anomalous_sample)
    print(f"\nAnomalous sample: {result}")
