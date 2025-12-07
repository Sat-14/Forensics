"""
Statistical Feature Extractor for Malware Detection
Based on: Tabish et al., "Malware Detection using Statistical Analysis of Byte-Level File Content"

Implements 13 statistical features across 1, 2, 3, and 4-grams (52 features per block)
"""

import numpy as np
from scipy.spatial import distance
from scipy.stats import entropy as scipy_entropy
from collections import Counter
from typing import List, Dict, Tuple


class StatisticalFeatureExtractor:
    """
    Extracts 52 statistical features from 1KB file blocks using n-gram analysis
    """

    BLOCK_SIZE = 1024  # 1KB blocks

    def __init__(self):
        # Reference distributions for distance metrics (uniform distribution)
        # Only store feasible-sized references in memory
        self.ref_1gram = np.ones(256) / 256
        self.ref_2gram = np.ones(65536) / 65536  # 256^2
        # For 3-gram and 4-gram, use truncated versions to save memory
        self.max_ngram_size = 10000  # Limit histogram size for 3-gram and 4-gram

    def extract_ngram_histogram(self, data: bytes, n: int) -> np.ndarray:
        """
        Extract n-gram frequency histogram from byte data

        Args:
            data: Binary data block
            n: N-gram size (1, 2, 3, or 4)

        Returns:
            Normalized frequency histogram
        """
        if len(data) < n:
            # Return appropriate size based on n-gram
            if n <= 2:
                return np.zeros(256**n)
            else:
                return np.zeros(self.max_ngram_size)

        ngrams = []
        for i in range(len(data) - n + 1):
            ngram = sum(data[i+j] * (256**(n-1-j)) for j in range(n))
            ngrams.append(ngram)

        # Count frequencies
        counter = Counter(ngrams)

        # For 3-gram and 4-gram, use truncated histogram to save memory
        if n <= 2:
            histogram = np.zeros(256**n)
            for ngram, count in counter.items():
                histogram[ngram] = count
        else:
            # Use sparse representation for large n-grams
            histogram = np.zeros(self.max_ngram_size)
            for ngram, count in counter.items():
                # Map to truncated space
                idx = ngram % self.max_ngram_size
                histogram[idx] += count

        # Normalize
        total = histogram.sum()
        if total > 0:
            histogram = histogram / total

        return histogram

    def simpsons_index(self, hist: np.ndarray) -> float:
        """
        Simpson's Diversity Index: measures concentration/diversity
        D = sum(p_i^2)
        """
        return np.sum(hist ** 2)

    def canberra_distance(self, hist: np.ndarray, ref: np.ndarray) -> float:
        """
        Canberra Distance: weighted distance metric
        """
        return distance.canberra(hist, ref)

    def minkowski_distance(self, hist: np.ndarray, ref: np.ndarray, lambda_param: int = 3) -> float:
        """
        Minkowski Distance with λ=3
        """
        return distance.minkowski(hist, ref, p=lambda_param)

    def manhattan_distance(self, hist: np.ndarray, ref: np.ndarray) -> float:
        """
        Manhattan Distance (L1 norm)
        """
        return distance.cityblock(hist, ref)

    def chebyshev_distance(self, hist: np.ndarray, ref: np.ndarray) -> float:
        """
        Chebyshev Distance (L-infinity norm)
        """
        return distance.chebyshev(hist, ref)

    def bray_curtis_distance(self, hist: np.ndarray, ref: np.ndarray) -> float:
        """
        Bray-Curtis Distance: ecological distance metric
        """
        return distance.braycurtis(hist, ref)

    def angular_separation(self, hist: np.ndarray, ref: np.ndarray) -> float:
        """
        Angular Separation (Cosine Distance)
        """
        return distance.cosine(hist, ref)

    def correlation_coefficient(self, hist: np.ndarray, ref: np.ndarray) -> float:
        """
        Pearson Correlation Coefficient Distance
        """
        # Check for zero variance to avoid division by zero warning
        if np.std(hist) == 0 or np.std(ref) == 0:
            return 0.0

        try:
            with np.errstate(invalid='ignore'):
                result = distance.correlation(hist, ref)
                return 0.0 if np.isnan(result) else result
        except:
            return 0.0

    def entropy(self, hist: np.ndarray) -> float:
        """
        Shannon Entropy: measures randomness
        H = -sum(p_i * log(p_i))
        """
        # Filter out zeros to avoid log(0)
        hist_nonzero = hist[hist > 0]
        return scipy_entropy(hist_nonzero, base=2)

    def kullback_leibler_divergence(self, hist: np.ndarray, ref: np.ndarray) -> float:
        """
        KL Divergence: measures divergence from reference distribution
        """
        # Add small epsilon to avoid division by zero
        epsilon = 1e-10
        hist = hist + epsilon
        ref = ref + epsilon
        return np.sum(hist * np.log(hist / ref))

    def jensen_shannon_divergence(self, hist: np.ndarray, ref: np.ndarray) -> float:
        """
        Jensen-Shannon Divergence: symmetric version of KL divergence
        """
        epsilon = 1e-10
        hist = hist + epsilon
        ref = ref + epsilon
        m = 0.5 * (hist + ref)
        return 0.5 * np.sum(hist * np.log(hist / m)) + 0.5 * np.sum(ref * np.log(ref / m))

    def itakura_saito_divergence(self, hist: np.ndarray, ref: np.ndarray) -> float:
        """
        Itakura-Saito Divergence: perceptually relevant distance
        """
        epsilon = 1e-10
        hist = hist + epsilon
        ref = ref + epsilon
        return np.sum(hist / ref - np.log(hist / ref) - 1)

    def total_variation(self, hist: np.ndarray, ref: np.ndarray) -> float:
        """
        Total Variation Distance
        """
        return 0.5 * np.sum(np.abs(hist - ref))

    def extract_13_features(self, hist: np.ndarray, ref: np.ndarray) -> List[float]:
        """
        Extract all 13 statistical features from a histogram

        Returns:
            List of 13 feature values
        """
        try:
            features = [
                self.simpsons_index(hist),
                self.canberra_distance(hist, ref),
                self.minkowski_distance(hist, ref, lambda_param=3),
                self.manhattan_distance(hist, ref),
                self.chebyshev_distance(hist, ref),
                self.bray_curtis_distance(hist, ref),
                self.angular_separation(hist, ref),
                self.correlation_coefficient(hist, ref),
                self.entropy(hist),
                self.kullback_leibler_divergence(hist, ref),
                self.jensen_shannon_divergence(hist, ref),
                self.itakura_saito_divergence(hist, ref),
                self.total_variation(hist, ref)
            ]

            # Handle NaN/Inf values
            features = [0.0 if np.isnan(f) or np.isinf(f) else f for f in features]
            return features
        except Exception as e:
            # Return zero features if calculation fails
            return [0.0] * 13

    def extract_block_features(self, block: bytes) -> np.ndarray:
        """
        Extract 52 features from a single 1KB block

        Returns:
            52-dimensional feature vector (13 features × 4 n-grams)
        """
        features = []

        # 1-gram features (13 features)
        hist_1 = self.extract_ngram_histogram(block, 1)
        features.extend(self.extract_13_features(hist_1, self.ref_1gram))

        # 2-gram features (13 features)
        hist_2 = self.extract_ngram_histogram(block, 2)
        features.extend(self.extract_13_features(hist_2, self.ref_2gram))

        # 3-gram features (13 features) - using truncated representation
        hist_3 = self.extract_ngram_histogram(block, 3)
        ref_3 = np.ones(self.max_ngram_size) / self.max_ngram_size
        features.extend(self.extract_13_features(hist_3, ref_3))

        # 4-gram features (13 features) - using truncated representation
        hist_4 = self.extract_ngram_histogram(block, 4)
        ref_4 = np.ones(self.max_ngram_size) / self.max_ngram_size
        features.extend(self.extract_13_features(hist_4, ref_4))

        return np.array(features)

    def extract_file_features(self, file_path: str) -> Tuple[List[np.ndarray], int]:
        """
        Extract features from all blocks in a file

        Args:
            file_path: Path to file to analyze

        Returns:
            Tuple of (list of feature vectors, total number of blocks)
        """
        block_features = []

        with open(file_path, 'rb') as f:
            block_num = 0
            while True:
                block = f.read(self.BLOCK_SIZE)
                if not block:
                    break

                # Only process full blocks (or pad last block)
                if len(block) < self.BLOCK_SIZE:
                    block = block + b'\x00' * (self.BLOCK_SIZE - len(block))

                features = self.extract_block_features(block)
                block_features.append(features)
                block_num += 1

        return block_features, block_num
