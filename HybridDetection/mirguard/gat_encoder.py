#!/usr/bin/env python3
"""
MirGuard - Graph Attention Network (GAT) Encoder
Implements GAT for provenance graph embedding generation
Reference: MirGuard paper - Section 3.3 "Graph Encoder"
"""

import torch
import torch.nn as nn
import torch.nn.functional as F
import numpy as np
import logging
from typing import Dict, List, Tuple, Optional

try:
    import torch_geometric
    from torch_geometric.nn import GATConv, global_mean_pool
    from torch_geometric.data import Data, Batch
    TORCH_GEOMETRIC_AVAILABLE = True
except ImportError:
    TORCH_GEOMETRIC_AVAILABLE = False
    logging.warning("torch_geometric not installed. Using mock implementation.")

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class GATEncoder(nn.Module):
    """
    Graph Attention Network encoder for provenance graphs
    Generates graph-level embeddings using attention mechanism
    """

    def __init__(
        self,
        node_feature_dim: int = 64,
        hidden_dim: int = 128,
        embedding_dim: int = 256,
        num_heads: int = 4,
        num_layers: int = 3,
        dropout: float = 0.2
    ):
        """
        Initialize GAT encoder

        Args:
            node_feature_dim: Input node feature dimension
            hidden_dim: Hidden layer dimension
            embedding_dim: Final embedding dimension
            num_heads: Number of attention heads
            num_layers: Number of GAT layers
            dropout: Dropout rate
        """
        super(GATEncoder, self).__init__()

        self.node_feature_dim = node_feature_dim
        self.hidden_dim = hidden_dim
        self.embedding_dim = embedding_dim
        self.num_heads = num_heads
        self.num_layers = num_layers
        self.dropout = dropout

        if not TORCH_GEOMETRIC_AVAILABLE:
            logger.warning("Using mock GAT encoder (torch_geometric not available)")
            self.mock_mode = True
            return

        self.mock_mode = False

        # GAT layers
        self.convs = nn.ModuleList()
        self.convs.append(
            GATConv(node_feature_dim, hidden_dim, heads=num_heads, dropout=dropout)
        )

        for _ in range(num_layers - 2):
            self.convs.append(
                GATConv(hidden_dim * num_heads, hidden_dim, heads=num_heads, dropout=dropout)
            )

        # Last layer outputs single head
        self.convs.append(
            GATConv(hidden_dim * num_heads, embedding_dim, heads=1, dropout=dropout)
        )

        # Batch normalization
        self.batch_norms = nn.ModuleList([
            nn.BatchNorm1d(hidden_dim * num_heads) for _ in range(num_layers - 1)
        ])

    def forward(self, data: 'Data') -> torch.Tensor:
        """
        Forward pass

        Args:
            data: PyTorch Geometric Data object with x (node features) and edge_index

        Returns:
            Graph-level embedding tensor
        """
        if self.mock_mode:
            return self._mock_forward(data)

        x, edge_index, batch = data.x, data.edge_index, data.batch

        # Apply GAT layers
        for i, conv in enumerate(self.convs[:-1]):
            x = conv(x, edge_index)
            x = self.batch_norms[i](x)
            x = F.elu(x)
            x = F.dropout(x, p=self.dropout, training=self.training)

        # Final layer
        x = self.convs[-1](x, edge_index)

        # Global pooling to get graph-level embedding
        graph_embedding = global_mean_pool(x, batch)

        return graph_embedding

    def _mock_forward(self, data) -> torch.Tensor:
        """Mock forward pass when torch_geometric not available"""
        # Return random embedding for compatibility
        batch_size = 1 if not hasattr(data, 'batch') else len(torch.unique(data.batch))
        return torch.randn(batch_size, self.embedding_dim)


class ContrastiveLoss(nn.Module):
    """
    Contrastive loss for MirGuard
    Pulls positive pairs together, pushes negative pairs apart
    Reference: NT-Xent loss (Normalized Temperature-scaled Cross Entropy)
    """

    def __init__(self, temperature: float = 0.5):
        """
        Initialize contrastive loss

        Args:
            temperature: Temperature parameter for softmax
        """
        super(ContrastiveLoss, self).__init__()
        self.temperature = temperature

    def forward(
        self,
        embeddings1: torch.Tensor,
        embeddings2: torch.Tensor
    ) -> torch.Tensor:
        """
        Compute contrastive loss between two sets of embeddings

        Args:
            embeddings1: First set of embeddings [batch_size, embedding_dim]
            embeddings2: Second set of embeddings [batch_size, embedding_dim]

        Returns:
            Scalar loss value
        """
        batch_size = embeddings1.shape[0]

        # Normalize embeddings
        embeddings1 = F.normalize(embeddings1, dim=1)
        embeddings2 = F.normalize(embeddings2, dim=1)

        # Concatenate embeddings
        embeddings = torch.cat([embeddings1, embeddings2], dim=0)  # [2*batch_size, emb_dim]

        # Compute similarity matrix
        similarity_matrix = torch.matmul(embeddings, embeddings.T) / self.temperature

        # Create labels: positive pairs are (i, i+batch_size) and (i+batch_size, i)
        labels = torch.arange(batch_size, device=embeddings.device)
        labels = torch.cat([labels + batch_size, labels], dim=0)

        # Mask out self-similarity
        mask = torch.eye(2 * batch_size, dtype=torch.bool, device=embeddings.device)
        similarity_matrix = similarity_matrix.masked_fill(mask, -float('inf'))

        # Compute cross-entropy loss
        loss = F.cross_entropy(similarity_matrix, labels)

        return loss


class GraphFeatureExtractor:
    """
    Extract node features from provenance graph for GAT input
    """

    def __init__(self, feature_dim: int = 64):
        """
        Initialize feature extractor

        Args:
            feature_dim: Output feature dimension
        """
        self.feature_dim = feature_dim

        # Node type encoding
        self.node_type_encoding = {
            'process': [1, 0, 0, 0, 0],
            'file': [0, 1, 0, 0, 0],
            'socket': [0, 0, 1, 0, 0],
            'registry': [0, 0, 0, 1, 0],
            'pipe': [0, 0, 0, 0, 1]
        }

        # Edge type encoding
        self.edge_type_encoding = {
            'execute': 0, 'read': 1, 'write': 2, 'open': 3, 'close': 4,
            'connect': 5, 'bind': 6, 'send': 7, 'recv': 8,
            'delete': 9, 'rename': 10, 'create': 11
        }

    def extract_features(self, graph: 'ProvenanceGraph') -> Tuple[torch.Tensor, torch.Tensor]:
        """
        Extract node features and edge indices from provenance graph

        Args:
            graph: ProvenanceGraph object

        Returns:
            Tuple of (node_features, edge_index)
        """
        # Map node IDs to indices
        node_id_to_idx = {node_id: idx for idx, node_id in enumerate(graph.nodes.keys())}

        # Extract node features
        node_features = []
        for node_id, node in graph.nodes.items():
            feature = self._extract_node_features(node)
            node_features.append(feature)

        node_features = torch.tensor(node_features, dtype=torch.float32)

        # Pad or truncate to fixed dimension
        if node_features.shape[1] < self.feature_dim:
            padding = torch.zeros(node_features.shape[0], self.feature_dim - node_features.shape[1])
            node_features = torch.cat([node_features, padding], dim=1)
        elif node_features.shape[1] > self.feature_dim:
            node_features = node_features[:, :self.feature_dim]

        # Extract edge indices
        edge_index = []
        for edge in graph.edges:
            if edge.source in node_id_to_idx and edge.target in node_id_to_idx:
                src_idx = node_id_to_idx[edge.source]
                tgt_idx = node_id_to_idx[edge.target]
                edge_index.append([src_idx, tgt_idx])

        if edge_index:
            edge_index = torch.tensor(edge_index, dtype=torch.long).T
        else:
            # Empty graph - create self-loop
            edge_index = torch.zeros((2, 0), dtype=torch.long)

        return node_features, edge_index

    def _extract_node_features(self, node: 'ProvenanceNode') -> List[float]:
        """Extract features from a single node"""
        features = []

        # Node type one-hot encoding
        node_type_feat = self.node_type_encoding.get(node.node_type.value, [0, 0, 0, 0, 0])
        features.extend(node_type_feat)

        # Degree features (will be computed later)
        features.extend([0, 0])  # in_degree, out_degree

        # Temporal features
        if node.timestamp:
            features.append(node.timestamp.hour / 24.0)  # Hour of day
            features.append(node.timestamp.weekday() / 7.0)  # Day of week
        else:
            features.extend([0, 0])

        # Attribute-based features
        attrs = node.attributes
        if 'pid' in attrs:
            features.append(hash(str(attrs['pid'])) % 1000 / 1000.0)
        else:
            features.append(0)

        # Add more features as needed
        features.extend([0] * 10)  # Placeholder for additional features

        return features

    def graph_to_pyg_data(self, graph: 'ProvenanceGraph') -> 'Data':
        """
        Convert ProvenanceGraph to PyTorch Geometric Data object

        Args:
            graph: ProvenanceGraph object

        Returns:
            PyG Data object
        """
        node_features, edge_index = self.extract_features(graph)

        if TORCH_GEOMETRIC_AVAILABLE:
            data = Data(x=node_features, edge_index=edge_index)
        else:
            # Mock Data object
            class MockData:
                def __init__(self, x, edge_index):
                    self.x = x
                    self.edge_index = edge_index
                    self.batch = torch.zeros(x.shape[0], dtype=torch.long)

            data = MockData(node_features, edge_index)

        return data


class MirGuardModel:
    """
    Complete MirGuard model: GAT encoder + Contrastive learning
    """

    def __init__(
        self,
        node_feature_dim: int = 64,
        embedding_dim: int = 256,
        device: str = 'cpu'
    ):
        """
        Initialize MirGuard model

        Args:
            node_feature_dim: Node feature dimension
            embedding_dim: Graph embedding dimension
            device: 'cpu' or 'cuda'
        """
        self.device = torch.device(device)
        self.feature_extractor = GraphFeatureExtractor(feature_dim=node_feature_dim)

        # Initialize encoder
        self.encoder = GATEncoder(
            node_feature_dim=node_feature_dim,
            embedding_dim=embedding_dim
        ).to(self.device)

        # Initialize contrastive loss
        self.contrastive_loss = ContrastiveLoss(temperature=0.5)

        # Flag for pre-trained model
        self.is_trained = False

    def load_pretrained(self, model_path: str) -> None:
        """Load pre-trained model weights"""
        try:
            checkpoint = torch.load(model_path, map_location=self.device)
            self.encoder.load_state_dict(checkpoint['encoder_state_dict'])
            self.is_trained = True
            logger.info(f"Loaded pre-trained model from {model_path}")
        except Exception as e:
            logger.warning(f"Failed to load model: {e}. Using random initialization.")

    def encode_graph(self, graph: 'ProvenanceGraph') -> np.ndarray:
        """
        Encode provenance graph into embedding vector

        Args:
            graph: ProvenanceGraph object

        Returns:
            Embedding vector as numpy array
        """
        self.encoder.eval()

        # Convert graph to PyG Data
        data = self.feature_extractor.graph_to_pyg_data(graph)
        data = data if not hasattr(data, 'to') else data.to(self.device)

        # Generate embedding
        with torch.no_grad():
            embedding = self.encoder(data)

        return embedding.cpu().numpy()

    def compute_contrastive_loss(
        self,
        graph1: 'ProvenanceGraph',
        graph2: 'ProvenanceGraph'
    ) -> float:
        """
        Compute contrastive loss between two graph views

        Args:
            graph1: First graph view
            graph2: Second graph view

        Returns:
            Loss value
        """
        self.encoder.train()

        # Convert graphs to PyG Data
        data1 = self.feature_extractor.graph_to_pyg_data(graph1)
        data2 = self.feature_extractor.graph_to_pyg_data(graph2)

        if TORCH_GEOMETRIC_AVAILABLE:
            data1 = data1.to(self.device)
            data2 = data2.to(self.device)

        # Generate embeddings
        emb1 = self.encoder(data1)
        emb2 = self.encoder(data2)

        # Compute loss
        loss = self.contrastive_loss(emb1, emb2)

        return loss.item()


if __name__ == '__main__':
    # Example usage
    print("Testing GAT Encoder...")

    # Create mock graph
    from HybridDetection.mirguard.provenance_graph import LogParser

    sample_logs = [
        {
            'EventID': 1,
            'ProcessId': 1234,
            'ParentProcessId': 1000,
            'Image': 'C:\\Windows\\System32\\cmd.exe',
            'TimeCreated': '2024-11-19T18:00:00Z'
        }
    ]

    parser = LogParser()
    graph = parser.parse_logs(sample_logs)

    # Initialize model
    model = MirGuardModel(node_feature_dim=64, embedding_dim=256)

    # Encode graph
    embedding = model.encode_graph(graph)
    print(f"\nGraph embedding shape: {embedding.shape}")
    print(f"Embedding sample: {embedding[0][:10]}")
