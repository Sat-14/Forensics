#!/usr/bin/env python3
"""
MirGuard - Provenance Graph Construction
Builds provenance graphs from system audit logs (Linux Auditd/Sysmon/Windows Event Logs)
Reference: "MirGuard: Towards a Robust Provenance-based Intrusion Detection System"
"""

import json
import logging
from typing import Dict, List, Set, Tuple, Optional
from dataclasses import dataclass, field
from enum import Enum
import networkx as nx
from datetime import datetime

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class NodeType(Enum):
    """Provenance graph node types"""
    PROCESS = "process"
    FILE = "file"
    SOCKET = "socket"
    REGISTRY = "registry"
    PIPE = "pipe"


class EdgeType(Enum):
    """Provenance graph edge types (system operations)"""
    EXECUTE = "execute"
    READ = "read"
    WRITE = "write"
    OPEN = "open"
    CLOSE = "close"
    CONNECT = "connect"
    BIND = "bind"
    SEND = "send"
    RECV = "recv"
    DELETE = "delete"
    RENAME = "rename"
    CREATE = "create"


@dataclass
class ProvenanceNode:
    """Node in provenance graph"""
    node_id: str
    node_type: NodeType
    attributes: Dict = field(default_factory=dict)
    timestamp: Optional[datetime] = None

    def __hash__(self):
        return hash(self.node_id)

    def __eq__(self, other):
        return isinstance(other, ProvenanceNode) and self.node_id == other.node_id


@dataclass
class ProvenanceEdge:
    """Edge in provenance graph"""
    source: str  # source node_id
    target: str  # target node_id
    edge_type: EdgeType
    timestamp: datetime
    attributes: Dict = field(default_factory=dict)


class ProvenanceGraph:
    """
    Provenance Graph representation for system behavior
    Nodes: Processes, Files, Sockets, Registry Keys
    Edges: System operations (read, write, execute, connect, etc.)
    """

    def __init__(self):
        self.graph = nx.MultiDiGraph()
        self.nodes: Dict[str, ProvenanceNode] = {}
        self.edges: List[ProvenanceEdge] = []

    def add_node(self, node: ProvenanceNode) -> None:
        """Add node to graph"""
        if node.node_id not in self.nodes:
            self.nodes[node.node_id] = node
            self.graph.add_node(
                node.node_id,
                node_type=node.node_type.value,
                attributes=node.attributes,
                timestamp=node.timestamp
            )

    def add_edge(self, edge: ProvenanceEdge) -> None:
        """Add edge to graph"""
        self.edges.append(edge)
        self.graph.add_edge(
            edge.source,
            edge.target,
            edge_type=edge.edge_type.value,
            timestamp=edge.timestamp,
            attributes=edge.attributes
        )

    def get_subgraph(self, node_ids: Set[str]) -> 'ProvenanceGraph':
        """Extract subgraph containing specified nodes"""
        subgraph = ProvenanceGraph()
        for node_id in node_ids:
            if node_id in self.nodes:
                subgraph.add_node(self.nodes[node_id])

        for edge in self.edges:
            if edge.source in node_ids and edge.target in node_ids:
                subgraph.add_edge(edge)

        return subgraph

    def get_statistics(self) -> Dict:
        """Get graph statistics"""
        node_type_counts = {}
        for node in self.nodes.values():
            node_type_counts[node.node_type.value] = node_type_counts.get(node.node_type.value, 0) + 1

        edge_type_counts = {}
        for edge in self.edges:
            edge_type_counts[edge.edge_type.value] = edge_type_counts.get(edge.edge_type.value, 0) + 1

        return {
            'num_nodes': len(self.nodes),
            'num_edges': len(self.edges),
            'node_types': node_type_counts,
            'edge_types': edge_type_counts,
            'density': nx.density(self.graph) if len(self.nodes) > 1 else 0
        }


class LogParser:
    """
    Parse system audit logs into provenance graph
    Supports: Linux Auditd, Sysmon (Windows), generic JSON logs
    """

    def __init__(self):
        self.graph = ProvenanceGraph()
        self.process_cache: Dict[str, str] = {}  # pid -> node_id mapping

    def parse_logs(self, logs: List[Dict]) -> ProvenanceGraph:
        """
        Parse logs into provenance graph

        Args:
            logs: List of log entries (dict format)

        Returns:
            ProvenanceGraph object
        """
        logger.info(f"Parsing {len(logs)} log entries into provenance graph")

        for log in logs:
            try:
                self._parse_single_log(log)
            except Exception as e:
                logger.warning(f"Failed to parse log entry: {e}")
                continue

        stats = self.graph.get_statistics()
        logger.info(f"Graph built: {stats['num_nodes']} nodes, {stats['num_edges']} edges")

        return self.graph

    def _parse_single_log(self, log: Dict) -> None:
        """Parse single log entry and add to graph"""
        log_type = log.get('type', '').lower()

        # Detect log format
        if 'EventID' in log or 'event_id' in log:
            self._parse_sysmon(log)
        elif log_type.startswith('audit'):
            self._parse_auditd(log)
        else:
            self._parse_generic(log)

    def _parse_sysmon(self, log: Dict) -> None:
        """Parse Windows Sysmon event"""
        event_id = log.get('EventID') or log.get('event_id')
        timestamp = self._parse_timestamp(log.get('TimeCreated') or log.get('timestamp'))

        if event_id == 1:  # Process Create
            self._handle_process_create_sysmon(log, timestamp)
        elif event_id == 11:  # File Create
            self._handle_file_create_sysmon(log, timestamp)
        elif event_id == 3:  # Network Connection
            self._handle_network_sysmon(log, timestamp)
        elif event_id in [12, 13, 14]:  # Registry events
            self._handle_registry_sysmon(log, timestamp)

    def _parse_auditd(self, log: Dict) -> None:
        """Parse Linux Auditd event"""
        msg_type = log.get('type', '')
        timestamp = self._parse_timestamp(log.get('timestamp') or log.get('time'))

        if msg_type in ['SYSCALL', 'EXECVE']:
            self._handle_syscall_auditd(log, timestamp)
        elif msg_type == 'PATH':
            self._handle_path_auditd(log, timestamp)
        elif msg_type == 'SOCKADDR':
            self._handle_socket_auditd(log, timestamp)

    def _parse_generic(self, log: Dict) -> None:
        """Parse generic JSON log format"""
        timestamp = self._parse_timestamp(log.get('timestamp'))

        # Generic event mapping
        if 'process' in log:
            proc_node = self._create_process_node(log['process'], timestamp)
            self.graph.add_node(proc_node)

        if 'file' in log:
            file_node = self._create_file_node(log['file'], timestamp)
            self.graph.add_node(file_node)

        if 'operation' in log and 'source' in log and 'target' in log:
            edge = ProvenanceEdge(
                source=log['source'],
                target=log['target'],
                edge_type=EdgeType[log['operation'].upper()],
                timestamp=timestamp,
                attributes=log.get('attributes', {})
            )
            self.graph.add_edge(edge)

    def _handle_process_create_sysmon(self, log: Dict, timestamp: datetime) -> None:
        """Handle Sysmon Process Create (Event ID 1)"""
        pid = log.get('ProcessId', f"unknown_{timestamp}")
        parent_pid = log.get('ParentProcessId')

        # Create process node
        proc_node = ProvenanceNode(
            node_id=f"proc_{pid}_{timestamp.timestamp()}",
            node_type=NodeType.PROCESS,
            attributes={
                'pid': pid,
                'name': log.get('Image', 'unknown'),
                'command_line': log.get('CommandLine', ''),
                'user': log.get('User', ''),
                'parent_pid': parent_pid
            },
            timestamp=timestamp
        )
        self.graph.add_node(proc_node)
        self.process_cache[str(pid)] = proc_node.node_id

        # Create parent-child relationship
        if parent_pid and str(parent_pid) in self.process_cache:
            parent_node_id = self.process_cache[str(parent_pid)]
            edge = ProvenanceEdge(
                source=parent_node_id,
                target=proc_node.node_id,
                edge_type=EdgeType.EXECUTE,
                timestamp=timestamp
            )
            self.graph.add_edge(edge)

    def _handle_file_create_sysmon(self, log: Dict, timestamp: datetime) -> None:
        """Handle Sysmon File Create (Event ID 11)"""
        pid = log.get('ProcessId')
        file_path = log.get('TargetFilename', 'unknown')

        # Create file node
        file_node = ProvenanceNode(
            node_id=f"file_{hash(file_path)}",
            node_type=NodeType.FILE,
            attributes={
                'path': file_path,
                'creation_time': str(timestamp)
            },
            timestamp=timestamp
        )
        self.graph.add_node(file_node)

        # Link process to file
        if pid and str(pid) in self.process_cache:
            proc_node_id = self.process_cache[str(pid)]
            edge = ProvenanceEdge(
                source=proc_node_id,
                target=file_node.node_id,
                edge_type=EdgeType.CREATE,
                timestamp=timestamp
            )
            self.graph.add_edge(edge)

    def _handle_network_sysmon(self, log: Dict, timestamp: datetime) -> None:
        """Handle Sysmon Network Connection (Event ID 3)"""
        pid = log.get('ProcessId')
        dest_ip = log.get('DestinationIp', 'unknown')
        dest_port = log.get('DestinationPort', 'unknown')

        # Create socket node
        socket_node = ProvenanceNode(
            node_id=f"socket_{dest_ip}_{dest_port}_{timestamp.timestamp()}",
            node_type=NodeType.SOCKET,
            attributes={
                'dest_ip': dest_ip,
                'dest_port': dest_port,
                'src_ip': log.get('SourceIp'),
                'src_port': log.get('SourcePort'),
                'protocol': log.get('Protocol', 'tcp')
            },
            timestamp=timestamp
        )
        self.graph.add_node(socket_node)

        # Link process to socket
        if pid and str(pid) in self.process_cache:
            proc_node_id = self.process_cache[str(pid)]
            edge = ProvenanceEdge(
                source=proc_node_id,
                target=socket_node.node_id,
                edge_type=EdgeType.CONNECT,
                timestamp=timestamp
            )
            self.graph.add_edge(edge)

    def _handle_registry_sysmon(self, log: Dict, timestamp: datetime) -> None:
        """Handle Sysmon Registry events (Event ID 12-14)"""
        pid = log.get('ProcessId')
        reg_path = log.get('TargetObject', 'unknown')
        event_id = log.get('EventID')

        # Create registry node
        reg_node = ProvenanceNode(
            node_id=f"reg_{hash(reg_path)}",
            node_type=NodeType.REGISTRY,
            attributes={
                'path': reg_path,
                'event_type': event_id
            },
            timestamp=timestamp
        )
        self.graph.add_node(reg_node)

        # Determine operation type
        if event_id == 12:  # Create/Delete
            operation = EdgeType.CREATE
        elif event_id == 13:  # SetValue
            operation = EdgeType.WRITE
        else:  # 14 - Rename
            operation = EdgeType.RENAME

        # Link process to registry
        if pid and str(pid) in self.process_cache:
            proc_node_id = self.process_cache[str(pid)]
            edge = ProvenanceEdge(
                source=proc_node_id,
                target=reg_node.node_id,
                edge_type=operation,
                timestamp=timestamp
            )
            self.graph.add_edge(edge)

    def _handle_syscall_auditd(self, log: Dict, timestamp: datetime) -> None:
        """Handle Linux Auditd SYSCALL"""
        pid = log.get('pid', 'unknown')
        ppid = log.get('ppid')
        exe = log.get('exe', log.get('comm', 'unknown'))
        syscall = log.get('syscall')

        # Create process node
        proc_node = ProvenanceNode(
            node_id=f"proc_{pid}_{timestamp.timestamp()}",
            node_type=NodeType.PROCESS,
            attributes={
                'pid': pid,
                'ppid': ppid,
                'exe': exe,
                'syscall': syscall,
                'uid': log.get('uid'),
                'gid': log.get('gid')
            },
            timestamp=timestamp
        )
        self.graph.add_node(proc_node)
        self.process_cache[str(pid)] = proc_node.node_id

    def _handle_path_auditd(self, log: Dict, timestamp: datetime) -> None:
        """Handle Linux Auditd PATH (file operations)"""
        name = log.get('name', 'unknown')
        mode = log.get('mode', '')

        # Create file node
        file_node = ProvenanceNode(
            node_id=f"file_{hash(name)}",
            node_type=NodeType.FILE,
            attributes={
                'path': name,
                'mode': mode,
                'inode': log.get('inode')
            },
            timestamp=timestamp
        )
        self.graph.add_node(file_node)

    def _handle_socket_auditd(self, log: Dict, timestamp: datetime) -> None:
        """Handle Linux Auditd SOCKADDR"""
        addr = log.get('saddr', 'unknown')

        # Create socket node
        socket_node = ProvenanceNode(
            node_id=f"socket_{hash(addr)}_{timestamp.timestamp()}",
            node_type=NodeType.SOCKET,
            attributes={
                'address': addr
            },
            timestamp=timestamp
        )
        self.graph.add_node(socket_node)

    def _create_process_node(self, proc_data: Dict, timestamp: datetime) -> ProvenanceNode:
        """Create process node from generic data"""
        pid = proc_data.get('pid', f"unknown_{timestamp}")
        return ProvenanceNode(
            node_id=f"proc_{pid}_{timestamp.timestamp()}",
            node_type=NodeType.PROCESS,
            attributes=proc_data,
            timestamp=timestamp
        )

    def _create_file_node(self, file_data: Dict, timestamp: datetime) -> ProvenanceNode:
        """Create file node from generic data"""
        path = file_data.get('path', 'unknown')
        return ProvenanceNode(
            node_id=f"file_{hash(path)}",
            node_type=NodeType.FILE,
            attributes=file_data,
            timestamp=timestamp
        )

    def _parse_timestamp(self, ts) -> datetime:
        """Parse timestamp from various formats"""
        if isinstance(ts, datetime):
            return ts
        if isinstance(ts, str):
            try:
                return datetime.fromisoformat(ts.replace('Z', '+00:00'))
            except:
                try:
                    return datetime.strptime(ts, '%Y-%m-%d %H:%M:%S')
                except:
                    return datetime.now()
        return datetime.now()


if __name__ == '__main__':
    # Example usage
    parser = LogParser()

    # Sample Sysmon logs
    sample_logs = [
        {
            'EventID': 1,
            'ProcessId': 1234,
            'ParentProcessId': 1000,
            'Image': 'C:\\Windows\\System32\\cmd.exe',
            'CommandLine': 'cmd.exe /c malicious.bat',
            'User': 'DOMAIN\\user',
            'TimeCreated': '2024-11-19T18:00:00Z'
        },
        {
            'EventID': 11,
            'ProcessId': 1234,
            'TargetFilename': 'C:\\Users\\Public\\malware.exe',
            'TimeCreated': '2024-11-19T18:00:01Z'
        },
        {
            'EventID': 3,
            'ProcessId': 1234,
            'DestinationIp': '192.168.1.100',
            'DestinationPort': 8080,
            'Protocol': 'tcp',
            'TimeCreated': '2024-11-19T18:00:02Z'
        }
    ]

    graph = parser.parse_logs(sample_logs)
    print("\nGraph Statistics:")
    print(json.dumps(graph.get_statistics(), indent=2))
