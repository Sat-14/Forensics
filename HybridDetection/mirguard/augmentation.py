#!/usr/bin/env python3
"""
MirGuard - Logic-Aware Graph Augmentation
Implements semantic-preserving graph perturbations for contrastive learning
Reference: MirGuard paper - Section 3.2 "Logic-Aware Augmentation"
"""

import random
import copy
import logging
from typing import List, Set, Tuple
from .provenance_graph import ProvenanceGraph, ProvenanceNode, ProvenanceEdge, NodeType, EdgeType

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class LogicRules:
    """
    Semantic logic rules for provenance graphs
    Prevents invalid augmentations (e.g., File connecting to Socket directly)
    """

    # Valid edge types between node types (source_type, target_type) -> allowed_edge_types
    VALID_EDGES = {
        (NodeType.PROCESS, NodeType.PROCESS): {EdgeType.EXECUTE},
        (NodeType.PROCESS, NodeType.FILE): {EdgeType.READ, EdgeType.WRITE, EdgeType.OPEN, EdgeType.CLOSE, EdgeType.CREATE, EdgeType.DELETE, EdgeType.RENAME},
        (NodeType.PROCESS, NodeType.SOCKET): {EdgeType.CONNECT, EdgeType.BIND, EdgeType.SEND, EdgeType.RECV},
        (NodeType.PROCESS, NodeType.REGISTRY): {EdgeType.READ, EdgeType.WRITE, EdgeType.CREATE, EdgeType.DELETE},
        (NodeType.PROCESS, NodeType.PIPE): {EdgeType.READ, EdgeType.WRITE, EdgeType.OPEN, EdgeType.CLOSE},
        (NodeType.FILE, NodeType.PROCESS): set(),  # Files cannot initiate operations
        (NodeType.SOCKET, NodeType.PROCESS): set(),  # Sockets cannot initiate operations
        (NodeType.REGISTRY, NodeType.PROCESS): set(),  # Registry cannot initiate operations
    }

    @classmethod
    def is_valid_edge(cls, source_type: NodeType, target_type: NodeType, edge_type: EdgeType) -> bool:
        """Check if edge is semantically valid"""
        key = (source_type, target_type)
        if key not in cls.VALID_EDGES:
            return False
        return edge_type in cls.VALID_EDGES[key]

    @classmethod
    def can_nodes_connect(cls, source_type: NodeType, target_type: NodeType) -> bool:
        """Check if two node types can have any connection"""
        key = (source_type, target_type)
        return key in cls.VALID_EDGES and len(cls.VALID_EDGES[key]) > 0


class GraphAugmentor:
    """
    Logic-aware graph augmentation for MirGuard
    Generates semantically-valid perturbed views of provenance graphs
    """

    def __init__(
        self,
        edge_add_prob: float = 0.1,
        edge_remove_prob: float = 0.1,
        node_add_prob: float = 0.05,
        node_remove_prob: float = 0.05,
        enforce_logic: bool = True
    ):
        """
        Initialize augmentor

        Args:
            edge_add_prob: Probability of adding edges
            edge_remove_prob: Probability of removing edges
            node_add_prob: Probability of adding nodes
            node_remove_prob: Probability of removing nodes
            enforce_logic: Whether to enforce semantic logic rules
        """
        self.edge_add_prob = edge_add_prob
        self.edge_remove_prob = edge_remove_prob
        self.node_add_prob = node_add_prob
        self.node_remove_prob = node_remove_prob
        self.enforce_logic = enforce_logic

    def augment(self, graph: ProvenanceGraph, num_views: int = 2) -> List[ProvenanceGraph]:
        """
        Generate augmented views of the graph

        Args:
            graph: Original provenance graph
            num_views: Number of augmented views to generate

        Returns:
            List of augmented graphs
        """
        augmented_graphs = []

        for i in range(num_views):
            aug_graph = self._augment_single(graph)
            augmented_graphs.append(aug_graph)
            logger.debug(f"Generated augmented view {i+1}/{num_views}")

        return augmented_graphs

    def _augment_single(self, graph: ProvenanceGraph) -> ProvenanceGraph:
        """Generate single augmented view"""
        # Deep copy original graph
        aug_graph = copy.deepcopy(graph)

        # Apply augmentations in sequence
        aug_graph = self._remove_edges(aug_graph)
        aug_graph = self._add_edges(aug_graph)
        aug_graph = self._remove_nodes(aug_graph)
        aug_graph = self._add_nodes(aug_graph)

        return aug_graph

    def _remove_edges(self, graph: ProvenanceGraph) -> ProvenanceGraph:
        """Remove edges with probability"""
        edges_to_remove = []

        for edge in graph.edges:
            if random.random() < self.edge_remove_prob:
                edges_to_remove.append(edge)

        # Remove selected edges
        for edge in edges_to_remove:
            if edge in graph.edges:
                graph.edges.remove(edge)
                # Also remove from networkx graph
                try:
                    graph.graph.remove_edge(edge.source, edge.target)
                except:
                    pass

        if edges_to_remove:
            logger.debug(f"Removed {len(edges_to_remove)} edges")

        return graph

    def _add_edges(self, graph: ProvenanceGraph) -> ProvenanceGraph:
        """Add new edges with probability (logic-aware)"""
        node_ids = list(graph.nodes.keys())
        if len(node_ids) < 2:
            return graph

        num_edges_to_add = int(len(graph.edges) * self.edge_add_prob)

        for _ in range(num_edges_to_add):
            # Randomly select source and target nodes
            source_id = random.choice(node_ids)
            target_id = random.choice(node_ids)

            if source_id == target_id:
                continue

            source_node = graph.nodes[source_id]
            target_node = graph.nodes[target_id]

            # Check logic rules
            if self.enforce_logic:
                if not LogicRules.can_nodes_connect(source_node.node_type, target_node.node_type):
                    continue

                # Get valid edge types
                valid_edge_types = list(LogicRules.VALID_EDGES.get(
                    (source_node.node_type, target_node.node_type),
                    set()
                ))

                if not valid_edge_types:
                    continue

                edge_type = random.choice(valid_edge_types)
            else:
                # Without logic enforcement, use random edge type
                edge_type = random.choice(list(EdgeType))

            # Create new edge
            new_edge = ProvenanceEdge(
                source=source_id,
                target=target_id,
                edge_type=edge_type,
                timestamp=source_node.timestamp,
                attributes={'augmented': True}
            )

            graph.add_edge(new_edge)

        logger.debug(f"Added {num_edges_to_add} logic-aware edges")

        return graph

    def _remove_nodes(self, graph: ProvenanceGraph) -> ProvenanceGraph:
        """Remove nodes with probability"""
        nodes_to_remove = []

        for node_id, node in graph.nodes.items():
            if random.random() < self.node_remove_prob:
                nodes_to_remove.append(node_id)

        # Remove selected nodes and their edges
        for node_id in nodes_to_remove:
            # Remove all edges connected to this node
            graph.edges = [e for e in graph.edges if e.source != node_id and e.target != node_id]

            # Remove node
            if node_id in graph.nodes:
                del graph.nodes[node_id]

            # Remove from networkx graph
            if graph.graph.has_node(node_id):
                graph.graph.remove_node(node_id)

        if nodes_to_remove:
            logger.debug(f"Removed {len(nodes_to_remove)} nodes")

        return graph

    def _add_nodes(self, graph: ProvenanceGraph) -> ProvenanceGraph:
        """Add new nodes with probability"""
        num_nodes_to_add = int(len(graph.nodes) * self.node_add_prob)

        for i in range(num_nodes_to_add):
            # Random node type
            node_type = random.choice(list(NodeType))

            # Create synthetic node
            node_id = f"aug_{node_type.value}_{random.randint(10000, 99999)}"

            new_node = ProvenanceNode(
                node_id=node_id,
                node_type=node_type,
                attributes={'augmented': True, 'synthetic': True},
                timestamp=None
            )

            graph.add_node(new_node)

        if num_nodes_to_add > 0:
            logger.debug(f"Added {num_nodes_to_add} synthetic nodes")

        return graph

    def generate_contrastive_pairs(
        self,
        graph: ProvenanceGraph
    ) -> Tuple[ProvenanceGraph, ProvenanceGraph]:
        """
        Generate a pair of augmented views for contrastive learning

        Args:
            graph: Original graph

        Returns:
            Tuple of (view1, view2) - two augmented versions of the same graph
        """
        views = self.augment(graph, num_views=2)
        return views[0], views[1]


class AttackSimulator:
    """
    Simulate graph manipulation attacks (for testing robustness)
    Reference: MirGuard paper - Section 2.2 "Graph Manipulation Attacks"
    """

    @staticmethod
    def add_benign_edges(graph: ProvenanceGraph, num_edges: int = 5) -> ProvenanceGraph:
        """
        Simulate attack by adding benign-looking edges
        Attackers try to hide malicious behavior by adding normal system calls
        """
        aug_graph = copy.deepcopy(graph)
        node_ids = list(aug_graph.nodes.keys())

        for _ in range(num_edges):
            if len(node_ids) < 2:
                break

            # Select process nodes preferentially (realistic attack)
            process_nodes = [nid for nid, n in aug_graph.nodes.items()
                            if n.node_type == NodeType.PROCESS]

            if process_nodes:
                source_id = random.choice(process_nodes)
            else:
                source_id = random.choice(node_ids)

            target_id = random.choice(node_ids)

            if source_id == target_id:
                continue

            source_node = aug_graph.nodes[source_id]
            target_node = aug_graph.nodes[target_id]

            # Add benign-looking edge (e.g., reading common system files)
            if LogicRules.can_nodes_connect(source_node.node_type, target_node.node_type):
                valid_edges = list(LogicRules.VALID_EDGES[(source_node.node_type, target_node.node_type)])
                edge_type = random.choice(valid_edges) if valid_edges else EdgeType.READ

                fake_edge = ProvenanceEdge(
                    source=source_id,
                    target=target_id,
                    edge_type=edge_type,
                    timestamp=source_node.timestamp,
                    attributes={'attack_injected': True}
                )
                aug_graph.add_edge(fake_edge)

        logger.info(f"Simulated attack: added {num_edges} benign edges")
        return aug_graph

    @staticmethod
    def remove_malicious_edges(graph: ProvenanceGraph, edge_ids: List[int]) -> ProvenanceGraph:
        """
        Simulate attack by removing malicious edges
        Attackers try to hide their traces
        """
        aug_graph = copy.deepcopy(graph)

        for edge_idx in edge_ids:
            if edge_idx < len(aug_graph.edges):
                aug_graph.edges.pop(edge_idx)

        logger.info(f"Simulated attack: removed {len(edge_ids)} edges")
        return aug_graph


if __name__ == '__main__':
    # Example usage
    from .provenance_graph import LogParser

    # Create sample graph
    sample_logs = [
        {
            'EventID': 1,
            'ProcessId': 1234,
            'ParentProcessId': 1000,
            'Image': 'C:\\Windows\\System32\\cmd.exe',
            'TimeCreated': '2024-11-19T18:00:00Z'
        },
        {
            'EventID': 11,
            'ProcessId': 1234,
            'TargetFilename': 'C:\\Users\\Public\\malware.exe',
            'TimeCreated': '2024-11-19T18:00:01Z'
        }
    ]

    parser = LogParser()
    graph = parser.parse_logs(sample_logs)

    print("\nOriginal Graph:")
    print(f"Nodes: {len(graph.nodes)}, Edges: {len(graph.edges)}")

    # Test augmentation
    augmentor = GraphAugmentor(
        edge_add_prob=0.2,
        edge_remove_prob=0.1,
        enforce_logic=True
    )

    view1, view2 = augmentor.generate_contrastive_pairs(graph)

    print("\nAugmented View 1:")
    print(f"Nodes: {len(view1.nodes)}, Edges: {len(view1.edges)}")

    print("\nAugmented View 2:")
    print(f"Nodes: {len(view2.nodes)}, Edges: {len(view2.edges)}")

    # Test attack simulation
    print("\nSimulating Graph Manipulation Attack...")
    attacked_graph = AttackSimulator.add_benign_edges(graph, num_edges=3)
    print(f"Attacked Graph - Nodes: {len(attacked_graph.nodes)}, Edges: {len(attacked_graph.edges)}")
