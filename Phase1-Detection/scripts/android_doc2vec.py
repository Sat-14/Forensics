"""
Android Doc2Vec Malware Detector
Based on: Raghav, "Static Analysis for Android Malware detection using document vectors"

Uses Doc2Vec (PV-DM and PV-DBOW) to vectorize AndroidManifest.xml and classes.dex
"""

import os
import zipfile
import subprocess
import tempfile
from typing import Tuple, Optional
import numpy as np
from gensim.models.doc2vec import Doc2Vec, TaggedDocument


class AndroidDoc2VecExtractor:
    """
    Extracts and vectorizes Android APK components using Doc2Vec
    """

    def __init__(self, model_path: Optional[str] = None, vector_size: int = 200):
        """
        Args:
            model_path: Path to pre-trained Doc2Vec model (if None, uses mock)
            vector_size: Dimensionality of Doc2Vec vectors (default 200)
        """
        self.vector_size = vector_size
        self.model = None

        if model_path and os.path.exists(model_path):
            self.model = Doc2Vec.load(model_path)
        else:
            # Mock model for feature extraction (replace with trained model)
            self.model = self._create_mock_model()

    def _create_mock_model(self) -> Doc2Vec:
        """
        Create a mock Doc2Vec model for demonstration
        In production, this should be replaced with a trained model
        """
        # Create a simple mock model
        documents = [TaggedDocument(words=['mock', 'document'], tags=[0])]
        model = Doc2Vec(documents, vector_size=self.vector_size, window=5,
                       min_count=1, workers=4, epochs=1)
        return model

    def extract_apk_components(self, apk_path: str) -> Tuple[Optional[str], Optional[str]]:
        """
        Extract AndroidManifest.xml and classes.dex from APK

        Args:
            apk_path: Path to APK file

        Returns:
            Tuple of (manifest_content, dex_hex_content)
        """
        manifest_content = None
        dex_hex_content = None

        try:
            with zipfile.ZipFile(apk_path, 'r') as apk_zip:
                # Extract AndroidManifest.xml
                if 'AndroidManifest.xml' in apk_zip.namelist():
                    manifest_data = apk_zip.read('AndroidManifest.xml')
                    # Note: AndroidManifest.xml is binary XML, needs decoding
                    # For simplicity, we use raw bytes as hex string
                    manifest_content = manifest_data.hex()

                # Extract classes.dex
                dex_file = None
                for name in apk_zip.namelist():
                    if name.endswith('.dex'):
                        dex_file = name
                        break

                if dex_file:
                    dex_data = apk_zip.read(dex_file)
                    # Convert to hexadecimal string as per research paper
                    dex_hex_content = dex_data.hex()

        except Exception as e:
            print(f"Error extracting APK components: {e}")

        return manifest_content, dex_hex_content

    def hexdump_to_tokens(self, hex_string: str, chunk_size: int = 8) -> list:
        """
        Convert hexadecimal string to tokens for Doc2Vec processing

        Args:
            hex_string: Hexadecimal string representation
            chunk_size: Size of each token (default 8 chars = 4 bytes)

        Returns:
            List of hex tokens
        """
        if not hex_string:
            return []

        tokens = []
        for i in range(0, len(hex_string), chunk_size):
            token = hex_string[i:i+chunk_size]
            if len(token) == chunk_size:
                tokens.append(token)

        return tokens

    def infer_vector(self, content: str) -> np.ndarray:
        """
        Infer Doc2Vec vector from content

        Args:
            content: Hexadecimal string content

        Returns:
            200-dimensional Doc2Vec vector
        """
        try:
            # Tokenize hex content
            tokens = self.hexdump_to_tokens(content)

            if not tokens:
                return np.zeros(self.vector_size)

            # Infer vector using Doc2Vec model
            vector = self.model.infer_vector(tokens)

            return vector

        except Exception as e:
            print(f"Error inferring vector: {e}")
            return np.zeros(self.vector_size)

    def extract_apk_features(self, apk_path: str) -> np.ndarray:
        """
        Extract complete 400-dimensional feature vector from APK
        (200 from Manifest + 200 from Dex)

        Args:
            apk_path: Path to APK file

        Returns:
            400-dimensional concatenated feature vector
        """
        # Extract components
        manifest_content, dex_content = self.extract_apk_components(apk_path)

        # Vectorize Manifest
        if manifest_content:
            manifest_vector = self.infer_vector(manifest_content)
        else:
            manifest_vector = np.zeros(self.vector_size)

        # Vectorize Dex
        if dex_content:
            dex_vector = self.infer_vector(dex_content)
        else:
            dex_vector = np.zeros(self.vector_size)

        # Concatenate vectors (Manifest + Dex = 400 dimensions)
        combined_vector = np.concatenate([manifest_vector, dex_vector])

        return combined_vector

    def train_doc2vec_model(self, training_apks: list, output_path: str):
        """
        Train Doc2Vec model on APK corpus (for production use)

        Args:
            training_apks: List of paths to training APK files
            output_path: Path to save trained model
        """
        tagged_docs = []

        for idx, apk_path in enumerate(training_apks):
            manifest_content, dex_content = self.extract_apk_components(apk_path)

            # Create tagged documents
            if manifest_content:
                tokens = self.hexdump_to_tokens(manifest_content)
                tagged_docs.append(TaggedDocument(words=tokens, tags=[f'manifest_{idx}']))

            if dex_content:
                tokens = self.hexdump_to_tokens(dex_content)
                tagged_docs.append(TaggedDocument(words=tokens, tags=[f'dex_{idx}']))

        # Train Doc2Vec model (PV-DM and PV-DBOW)
        model = Doc2Vec(
            vector_size=self.vector_size,
            window=5,
            min_count=2,
            workers=4,
            epochs=20,
            dm=1,  # PV-DM
            dbow_words=1  # Also train word vectors
        )

        model.build_vocab(tagged_docs)
        model.train(tagged_docs, total_examples=model.corpus_count, epochs=model.epochs)

        # Save model
        model.save(output_path)
        self.model = model

        print(f"Doc2Vec model trained and saved to {output_path}")
