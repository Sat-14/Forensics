#!/usr/bin/env python3
"""
GenDFIR - Vector Database for RAG
Stores and retrieves log embeddings for LLM context
Uses FAISS for efficient similarity search
"""

import json
import logging
import numpy as np
import pickle
from typing import List, Dict, Tuple, Optional
from pathlib import Path
from datetime import datetime

try:
    import faiss
    FAISS_AVAILABLE = True
except ImportError:
    FAISS_AVAILABLE = False
    logging.warning("FAISS not installed. Using fallback implementation.")

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class LogEmbedder:
    """
    Embed log entries into vector space
    Simple TF-IDF based embedder (can be replaced with sentence transformers)
    """

    def __init__(self, embedding_dim: int = 384):
        """
        Initialize log embedder

        Args:
            embedding_dim: Dimension of embeddings
        """
        self.embedding_dim = embedding_dim
        self.vocabulary = {}
        self.idf_scores = {}

    def fit(self, logs: List[Dict]) -> None:
        """Build vocabulary from logs"""
        # Extract all text from logs
        texts = [self._log_to_text(log) for log in logs]

        # Build vocabulary
        word_counts = {}
        doc_counts = {}

        for text in texts:
            words = text.lower().split()
            unique_words = set(words)

            for word in words:
                word_counts[word] = word_counts.get(word, 0) + 1

            for word in unique_words:
                doc_counts[word] = doc_counts.get(word, 0) + 1

        # Assign indices to words
        self.vocabulary = {word: idx for idx, word in enumerate(word_counts.keys())}

        # Compute IDF scores
        num_docs = len(texts)
        for word, count in doc_counts.items():
            self.idf_scores[word] = np.log(num_docs / (1 + count))

        logger.info(f"Vocabulary built: {len(self.vocabulary)} words")

    def embed(self, log: Dict) -> np.ndarray:
        """
        Embed single log entry

        Args:
            log: Log dictionary

        Returns:
            Embedding vector
        """
        text = self._log_to_text(log)
        words = text.lower().split()

        # Create TF-IDF vector
        vector = np.zeros(min(len(self.vocabulary), self.embedding_dim))

        for word in words:
            if word in self.vocabulary:
                idx = self.vocabulary[word] % self.embedding_dim
                tf = 1  # Simple term frequency
                idf = self.idf_scores.get(word, 1)
                vector[idx] += tf * idf

        # Normalize
        norm = np.linalg.norm(vector)
        if norm > 0:
            vector = vector / norm

        return vector

    def embed_batch(self, logs: List[Dict]) -> np.ndarray:
        """Embed batch of logs"""
        embeddings = [self.embed(log) for log in logs]
        return np.array(embeddings, dtype=np.float32)

    def _log_to_text(self, log: Dict) -> str:
        """Convert log dictionary to text"""
        # Extract key text fields
        text_parts = []

        text_fields = [
            'CommandLine', 'command_line', 'Image', 'process',
            'TargetFilename', 'path', 'name', 'User', 'user',
            'Description', 'description', 'message'
        ]

        for field in text_fields:
            if field in log and log[field]:
                text_parts.append(str(log[field]))

        # Add all other string values
        for key, value in log.items():
            if isinstance(value, str) and key not in text_fields:
                text_parts.append(value)

        return ' '.join(text_parts)


class VectorDatabase:
    """
    Vector database for storing and retrieving log embeddings
    Uses FAISS for fast similarity search
    """

    def __init__(self, embedding_dim: int = 384):
        """
        Initialize vector database

        Args:
            embedding_dim: Dimension of embeddings
        """
        self.embedding_dim = embedding_dim
        self.embedder = LogEmbedder(embedding_dim=embedding_dim)

        # Initialize FAISS index
        if FAISS_AVAILABLE:
            self.index = faiss.IndexFlatL2(embedding_dim)
            self.use_faiss = True
        else:
            self.index = None
            self.use_faiss = False
            self.fallback_embeddings = []

        self.logs = []  # Store original logs
        self.metadata = []  # Store metadata for each log

    def add_logs(self, logs: List[Dict], metadata: Optional[List[Dict]] = None) -> None:
        """
        Add logs to database

        Args:
            logs: List of log dictionaries
            metadata: Optional metadata for each log
        """
        logger.info(f"Adding {len(logs)} logs to vector database...")

        # Fit embedder if not fitted
        if not self.embedder.vocabulary:
            self.embedder.fit(logs)

        # Embed logs
        embeddings = self.embedder.embed_batch(logs)

        # Add to index
        if self.use_faiss:
            self.index.add(embeddings)
        else:
            self.fallback_embeddings.extend(embeddings.tolist())

        # Store logs and metadata
        self.logs.extend(logs)
        if metadata:
            self.metadata.extend(metadata)
        else:
            self.metadata.extend([{} for _ in logs])

        logger.info(f"Total logs in database: {len(self.logs)}")

    def search(
        self,
        query_log: Dict,
        top_k: int = 5
    ) -> List[Tuple[Dict, float, Dict]]:
        """
        Search for similar logs

        Args:
            query_log: Query log dictionary
            top_k: Number of results to return

        Returns:
            List of (log, distance, metadata) tuples
        """
        # Embed query
        query_embedding = self.embedder.embed(query_log).reshape(1, -1)

        if self.use_faiss:
            # FAISS search
            distances, indices = self.index.search(query_embedding, top_k)
            results = [
                (self.logs[idx], float(dist), self.metadata[idx])
                for dist, idx in zip(distances[0], indices[0])
                if idx < len(self.logs)
            ]
        else:
            # Fallback: compute distances manually
            results = self._fallback_search(query_embedding[0], top_k)

        return results

    def _fallback_search(
        self,
        query_embedding: np.ndarray,
        top_k: int
    ) -> List[Tuple[Dict, float, Dict]]:
        """Fallback search when FAISS not available"""
        if not self.fallback_embeddings:
            return []

        # Compute distances
        distances = []
        for i, emb in enumerate(self.fallback_embeddings):
            dist = np.linalg.norm(query_embedding - np.array(emb))
            distances.append((i, dist))

        # Sort by distance
        distances.sort(key=lambda x: x[1])

        # Return top-k
        results = [
            (self.logs[idx], dist, self.metadata[idx])
            for idx, dist in distances[:top_k]
        ]

        return results

    def search_by_timerange(
        self,
        start_time: datetime,
        end_time: datetime,
        top_k: int = 10
    ) -> List[Dict]:
        """
        Search logs by time range

        Args:
            start_time: Start timestamp
            end_time: End timestamp
            top_k: Maximum number of results

        Returns:
            List of logs in time range
        """
        results = []

        for i, log in enumerate(self.logs):
            # Try to extract timestamp
            timestamp = self._extract_timestamp(log)

            if timestamp and start_time <= timestamp <= end_time:
                results.append(log)

                if len(results) >= top_k:
                    break

        return results

    def _extract_timestamp(self, log: Dict) -> Optional[datetime]:
        """Extract timestamp from log"""
        timestamp_fields = [
            'timestamp', 'TimeCreated', 'time', 'EventTime',
            '@timestamp', 'created_time'
        ]

        for field in timestamp_fields:
            if field in log:
                try:
                    ts = log[field]
                    if isinstance(ts, datetime):
                        return ts
                    elif isinstance(ts, str):
                        return datetime.fromisoformat(ts.replace('Z', '+00:00'))
                except:
                    continue

        return None

    def clear(self) -> None:
        """Clear all data from database"""
        if self.use_faiss:
            self.index.reset()
        else:
            self.fallback_embeddings = []

        self.logs = []
        self.metadata = []

        logger.info("Database cleared")

    def save(self, save_path: str) -> None:
        """Save database to disk"""
        save_dir = Path(save_path).parent
        save_dir.mkdir(parents=True, exist_ok=True)

        # Save FAISS index
        if self.use_faiss:
            faiss.write_index(self.index, f"{save_path}.faiss")

        # Save other data
        data = {
            'logs': self.logs,
            'metadata': self.metadata,
            'embedder_vocab': self.embedder.vocabulary,
            'embedder_idf': self.embedder.idf_scores,
            'embedding_dim': self.embedding_dim,
            'use_faiss': self.use_faiss,
            'fallback_embeddings': self.fallback_embeddings if not self.use_faiss else []
        }

        with open(f"{save_path}.pkl", 'wb') as f:
            pickle.dump(data, f)

        logger.info(f"Database saved to {save_path}")

    def load(self, load_path: str) -> None:
        """Load database from disk"""
        # Load FAISS index
        if self.use_faiss and Path(f"{load_path}.faiss").exists():
            self.index = faiss.read_index(f"{load_path}.faiss")

        # Load other data
        with open(f"{load_path}.pkl", 'rb') as f:
            data = pickle.load(f)

        self.logs = data['logs']
        self.metadata = data['metadata']
        self.embedder.vocabulary = data['embedder_vocab']
        self.embedder.idf_scores = data['embedder_idf']
        self.embedding_dim = data['embedding_dim']

        if not self.use_faiss:
            self.fallback_embeddings = data.get('fallback_embeddings', [])

        logger.info(f"Database loaded from {load_path}")

    def get_stats(self) -> Dict:
        """Get database statistics"""
        return {
            'num_logs': len(self.logs),
            'embedding_dim': self.embedding_dim,
            'vocabulary_size': len(self.embedder.vocabulary),
            'using_faiss': self.use_faiss
        }


if __name__ == '__main__':
    # Example usage
    print("Testing Vector Database...")

    # Sample logs
    sample_logs = [
        {
            'EventID': 1,
            'Image': 'C:\\Windows\\System32\\cmd.exe',
            'CommandLine': 'cmd.exe /c malicious.bat',
            'timestamp': '2024-11-19T18:00:00Z'
        },
        {
            'EventID': 11,
            'TargetFilename': 'C:\\Users\\Public\\malware.exe',
            'timestamp': '2024-11-19T18:00:01Z'
        },
        {
            'EventID': 3,
            'DestinationIp': '192.168.1.100',
            'ProcessName': 'cmd.exe',
            'timestamp': '2024-11-19T18:00:02Z'
        }
    ]

    # Initialize database
    db = VectorDatabase(embedding_dim=128)

    # Add logs
    db.add_logs(sample_logs)

    # Search for similar logs
    query = {'Image': 'cmd.exe', 'CommandLine': 'suspicious command'}
    results = db.search(query, top_k=2)

    print(f"\nSearch results for query:")
    for log, distance, metadata in results:
        print(f"  Distance: {distance:.4f}")
        print(f"  Log: {log}")

    # Get stats
    print(f"\nDatabase stats: {db.get_stats()}")
