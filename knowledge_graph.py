#!/usr/bin/env python3
"""
Threat Intelligence Knowledge Graph with Neo4j
Layer 4 Implementation: Knowledge Structuring

This module creates a graph database of threat relationships:
- CVEs connected to attack techniques
- Threat actors linked to campaigns
- IOCs connected to malware families
- Attack patterns linked to defensive measures
"""

import json
import os
from datetime import datetime
from typing import List, Dict, Any, Optional
import networkx as nx
import matplotlib.pyplot as plt
from py2neo import Graph, Node, Relationship, NodeMatcher
from cve_collector import CVECollector

class ThreatKnowledgeGraph:
    """
    Advanced threat intelligence knowledge graph using Neo4j
    """

    def __init__(self, neo4j_uri="neo4j://localhost:7687", user="neo4j", password="neo4j"):
        """Initialize the knowledge graph"""
        self.neo4j_uri = neo4j_uri
        self.user = user
        self.password = password
        self.graph = None
        self.local_graph = nx.DiGraph()  # Fallback in-memory graph

        # Try to connect to Neo4j, fallback to NetworkX if not available
        try:
            self.graph = Graph(neo4j_uri, auth=(user, password))
            self.graph.run("MATCH (n) RETURN count(n) LIMIT 1")  # Test connection
            print("[KNOWLEDGE_GRAPH] Connected to Neo4j database")
            self.mode = "neo4j"
        except Exception as e:
            print(f"[KNOWLEDGE_GRAPH] Neo4j not available, using in-memory graph: {e}")
            self.mode = "networkx"

    def create_cve_node(self, cve_data: Dict[str, Any]) -> str:
        """Create or update a CVE node in the knowledge graph"""
        if self.mode == "neo4j" and self.graph:
            # Neo4j implementation
            cve_node = Node("CVE",
                          id=cve_data['id'],
                          title=cve_data.get('title', ''),
                          severity=cve_data.get('severity', ''),
                          published_date=cve_data.get('published_date', ''),
                          description=cve_data.get('description', ''),
                          cvss_score=cve_data.get('cvss_score', 0.0))

            self.graph.merge(cve_node, "CVE", "id")
            return cve_data['id']
        else:
            # NetworkX fallback
            self.local_graph.add_node(cve_data['id'],
                                    node_type="CVE",
                                    **cve_data)
            return cve_data['id']

    def create_attack_technique_node(self, technique_id: str, name: str, description: str = "") -> str:
        """Create MITRE ATT&CK technique node"""
        if self.mode == "neo4j" and self.graph:
            technique_node = Node("AttackTechnique",
                                id=technique_id,
                                name=name,
                                description=description,
                                framework="MITRE ATT&CK")

            self.graph.merge(technique_node, "AttackTechnique", "id")
            return technique_id
        else:
            self.local_graph.add_node(technique_id,
                                    node_type="AttackTechnique",
                                    name=name,
                                    description=description,
                                    framework="MITRE ATT&CK")
            return technique_id

    def create_threat_pattern_node(self, pattern_data: Dict[str, Any]) -> str:
        """Create threat pattern node from behavioral extraction"""
        pattern_id = f"pattern_{hash(pattern_data.get('action', '') + pattern_data.get('description', ''))}"

        if self.mode == "neo4j" and self.graph:
            pattern_node = Node("ThreatPattern",
                              id=pattern_id,
                              action=pattern_data.get('action', ''),
                              description=pattern_data.get('description', ''),
                              environment=pattern_data.get('environment', ''),
                              confidence=pattern_data.get('confidence', 0.0),
                              discovered_date=datetime.now().isoformat())

            self.graph.merge(pattern_node, "ThreatPattern", "id")
            return pattern_id
        else:
            self.local_graph.add_node(pattern_id,
                                    node_type="ThreatPattern",
                                    **pattern_data,
                                    discovered_date=datetime.now().isoformat())
            return pattern_id

    def create_detection_rule_node(self, rule_data: Dict[str, Any]) -> str:
        """Create detection rule node"""
        rule_id = f"rule_{hash(rule_data.get('name', '') + rule_data.get('type', ''))}"

        if self.mode == "neo4j" and self.graph:
            rule_node = Node("DetectionRule",
                           id=rule_id,
                           name=rule_data.get('name', ''),
                           rule_type=rule_data.get('type', ''),  # Falco, Sigma, etc.
                           content=rule_data.get('content', ''),
                           created_date=datetime.now().isoformat())

            self.graph.merge(rule_node, "DetectionRule", "id")
            return rule_id
        else:
            self.local_graph.add_node(rule_id,
                                    node_type="DetectionRule",
                                    **rule_data,
                                    created_date=datetime.now().isoformat())
            return rule_id

    def create_relationship(self, from_id: str, to_id: str, relationship_type: str, properties: Dict = None):
        """Create relationship between nodes"""
        if properties is None:
            properties = {}

        if self.mode == "neo4j" and self.graph:
            # Neo4j implementation
            matcher = NodeMatcher(self.graph)
            from_node = matcher.match().where(f"_.id = '{from_id}'").first()
            to_node = matcher.match().where(f"_.id = '{to_id}'").first()

            if from_node and to_node:
                rel = Relationship(from_node, relationship_type, to_node, **properties)
                self.graph.merge(rel)
        else:
            # NetworkX fallback
            self.local_graph.add_edge(from_id, to_id,
                                    relationship_type=relationship_type,
                                    **properties)

    def build_cve_threat_graph(self, cves: List[Dict], threat_patterns: List[Dict]) -> Dict:
        """Build comprehensive threat intelligence graph"""
        print("[KNOWLEDGE_GRAPH] Building threat intelligence knowledge graph...")

        stats = {
            "cve_nodes": 0,
            "pattern_nodes": 0,
            "technique_nodes": 0,
            "rule_nodes": 0,
            "relationships": 0
        }

        # Create CVE nodes
        for cve in cves:
            self.create_cve_node(cve)
            stats["cve_nodes"] += 1

            # Map CVE severity to attack techniques
            if cve.get('severity') in ['CRITICAL', 'HIGH']:
                # Container escape techniques
                technique_id = self.create_attack_technique_node(
                    "T1611", "Escape to Host", "Breaking out of container to access host system"
                )
                self.create_relationship(cve['id'], technique_id, "ENABLES_TECHNIQUE",
                                       {"confidence": 0.8, "severity": cve.get('severity')})
                stats["technique_nodes"] += 1
                stats["relationships"] += 1

        # Create threat pattern nodes
        for pattern in threat_patterns:
            pattern_id = self.create_threat_pattern_node(pattern)
            stats["pattern_nodes"] += 1

            # Link patterns to attack techniques
            if "escape" in pattern.get('action', '').lower():
                technique_id = self.create_attack_technique_node(
                    "T1611", "Escape to Host", "Breaking out of container to access host system"
                )
                self.create_relationship(pattern_id, technique_id, "IMPLEMENTS_TECHNIQUE",
                                       {"confidence": 0.9})
                stats["relationships"] += 1

            elif "privilege" in pattern.get('action', '').lower():
                technique_id = self.create_attack_technique_node(
                    "T1068", "Privilege Escalation", "Gaining elevated privileges"
                )
                self.create_relationship(pattern_id, technique_id, "IMPLEMENTS_TECHNIQUE",
                                       {"confidence": 0.85})
                stats["relationships"] += 1

        # Cross-correlate CVEs and patterns
        for cve in cves:
            for pattern in threat_patterns:
                # Simple correlation logic - can be enhanced with ML
                if (cve.get('severity') in ['CRITICAL', 'HIGH'] and
                    'container' in pattern.get('environment', '').lower()):
                    self.create_relationship(cve['id'],
                                           f"pattern_{hash(pattern.get('action', '') + pattern.get('description', ''))}",
                                           "EXPLOITED_BY_PATTERN",
                                           {"correlation_score": 0.7})
                    stats["relationships"] += 1

        return stats

    def query_threat_relationships(self, node_id: str) -> List[Dict]:
        """Query relationships for a specific node"""
        if self.mode == "neo4j" and self.graph:
            query = """
            MATCH (n)-[r]-(m)
            WHERE n.id = $node_id
            RETURN n, r, m
            """
            results = self.graph.run(query, node_id=node_id)
            return [dict(record) for record in results]
        else:
            # NetworkX fallback
            relationships = []
            if node_id in self.local_graph:
                for neighbor in self.local_graph.neighbors(node_id):
                    edge_data = self.local_graph.get_edge_data(node_id, neighbor)
                    relationships.append({
                        'from': node_id,
                        'to': neighbor,
                        'relationship': edge_data
                    })
            return relationships

    def visualize_local_graph(self, output_file: str = "threat_knowledge_graph.png"):
        """Visualize the threat knowledge graph"""
        if not self.local_graph.nodes():
            print("[KNOWLEDGE_GRAPH] No nodes to visualize")
            return

        plt.figure(figsize=(15, 10))

        # Create layout
        pos = nx.spring_layout(self.local_graph, k=1, iterations=50)

        # Color nodes by type
        node_colors = []
        node_sizes = []
        for node_id in self.local_graph.nodes():
            node_data = self.local_graph.nodes[node_id]
            node_type = node_data.get('node_type', 'unknown')

            if node_type == 'CVE':
                severity = node_data.get('severity', '')
                if severity == 'CRITICAL':
                    node_colors.append('red')
                    node_sizes.append(1000)
                elif severity == 'HIGH':
                    node_colors.append('orange')
                    node_sizes.append(800)
                else:
                    node_colors.append('yellow')
                    node_sizes.append(600)
            elif node_type == 'AttackTechnique':
                node_colors.append('purple')
                node_sizes.append(700)
            elif node_type == 'ThreatPattern':
                node_colors.append('blue')
                node_sizes.append(500)
            elif node_type == 'DetectionRule':
                node_colors.append('green')
                node_sizes.append(400)
            else:
                node_colors.append('gray')
                node_sizes.append(300)

        # Draw the graph
        nx.draw(self.local_graph, pos,
                node_color=node_colors,
                node_size=node_sizes,
                with_labels=True,
                labels={node: node[:15] + "..." if len(node) > 15 else node
                       for node in self.local_graph.nodes()},
                font_size=8,
                font_weight='bold',
                arrows=True,
                edge_color='gray',
                alpha=0.7)

        plt.title("Threat Intelligence Knowledge Graph", fontsize=16, fontweight='bold')

        # Create legend
        legend_elements = [
            plt.Line2D([0], [0], marker='o', color='w', markerfacecolor='red', markersize=10, label='Critical CVE'),
            plt.Line2D([0], [0], marker='o', color='w', markerfacecolor='orange', markersize=10, label='High CVE'),
            plt.Line2D([0], [0], marker='o', color='w', markerfacecolor='purple', markersize=10, label='Attack Technique'),
            plt.Line2D([0], [0], marker='o', color='w', markerfacecolor='blue', markersize=10, label='Threat Pattern'),
            plt.Line2D([0], [0], marker='o', color='w', markerfacecolor='green', markersize=10, label='Detection Rule')
        ]
        plt.legend(handles=legend_elements, loc='upper right')

        plt.tight_layout()
        plt.savefig(output_file, dpi=300, bbox_inches='tight')
        plt.close()
        print(f"[KNOWLEDGE_GRAPH] Visualization saved to {output_file}")

    def export_graph_data(self, output_file: str = "knowledge_graph_export.json"):
        """Export graph data for analysis"""
        if self.mode == "neo4j" and self.graph:
            # Export from Neo4j
            query = """
            MATCH (n)-[r]->(m)
            RETURN n as source, r as relationship, m as target
            """
            results = self.graph.run(query)
            export_data = [dict(record) for record in results]
        else:
            # Export from NetworkX
            export_data = {
                "nodes": dict(self.local_graph.nodes(data=True)),
                "edges": list(self.local_graph.edges(data=True))
            }

        with open(output_file, 'w') as f:
            json.dump(export_data, f, indent=2, default=str)

        print(f"[KNOWLEDGE_GRAPH] Graph data exported to {output_file}")
        return output_file

    def export_for_reactflow(self) -> Dict[str, List]:
        """
        Export graph data in ReactFlow format for frontend visualization.

        Returns:
            dict with 'nodes' and 'edges' arrays formatted for ReactFlow
        """
        nodes = []
        edges = []

        if self.mode == "neo4j" and self.graph:
            # Export from Neo4j
            query = """
            MATCH (n)
            OPTIONAL MATCH (n)-[r]->(m)
            RETURN n, r, m
            """
            results = self.graph.run(query)

            node_positions = {}  # Track node positions
            y_offset = 0
            node_type_counts = {}

            for record in results:
                source_node = record['n']
                relationship = record['r']
                target_node = record['m']

                # Add source node
                if source_node:
                    node_id = source_node['id']
                    node_labels = list(source_node.labels)
                    node_type = node_labels[0] if node_labels else 'Unknown'

                    if node_id not in [n['id'] for n in nodes]:
                        # Calculate position based on node type
                        if node_type not in node_type_counts:
                            node_type_counts[node_type] = 0

                        x_pos = {'CVE': 100, 'AttackTechnique': 400, 'ThreatPattern': 700, 'DetectionRule': 1000}.get(node_type, 550)
                        y_pos = node_type_counts[node_type] * 150 + 100
                        node_type_counts[node_type] += 1

                        nodes.append({
                            'id': node_id,
                            'type': node_type.lower(),
                            'data': {
                                'label': source_node.get('title') or source_node.get('name') or node_id,
                                **dict(source_node)
                            },
                            'position': {'x': x_pos, 'y': y_pos}
                        })

                # Add target node
                if target_node:
                    node_id = target_node['id']
                    node_labels = list(target_node.labels)
                    node_type = node_labels[0] if node_labels else 'Unknown'

                    if node_id not in [n['id'] for n in nodes]:
                        if node_type not in node_type_counts:
                            node_type_counts[node_type] = 0

                        x_pos = {'CVE': 100, 'AttackTechnique': 400, 'ThreatPattern': 700, 'DetectionRule': 1000}.get(node_type, 550)
                        y_pos = node_type_counts[node_type] * 150 + 100
                        node_type_counts[node_type] += 1

                        nodes.append({
                            'id': node_id,
                            'type': node_type.lower(),
                            'data': {
                                'label': target_node.get('title') or target_node.get('name') or node_id,
                                **dict(target_node)
                            },
                            'position': {'x': x_pos, 'y': y_pos}
                        })

                # Add edge
                if relationship and source_node and target_node:
                    edges.append({
                        'id': f"{source_node['id']}-{target_node['id']}",
                        'source': source_node['id'],
                        'target': target_node['id'],
                        'type': 'default',
                        'label': type(relationship).__name__,
                        'data': dict(relationship)
                    })

        else:
            # Export from NetworkX fallback
            node_type_counts = {}

            for node_id, node_data in self.local_graph.nodes(data=True):
                node_type = node_data.get('node_type', 'unknown')

                # Calculate position based on node type
                if node_type not in node_type_counts:
                    node_type_counts[node_type] = 0

                x_pos = {
                    'CVE': 100,
                    'AttackTechnique': 400,
                    'ThreatPattern': 700,
                    'DetectionRule': 1000
                }.get(node_type, 550)

                y_pos = node_type_counts[node_type] * 150 + 100
                node_type_counts[node_type] += 1

                nodes.append({
                    'id': str(node_id),
                    'type': node_type.lower(),
                    'data': {
                        'label': node_data.get('title') or node_data.get('name') or str(node_id),
                        **node_data
                    },
                    'position': {'x': x_pos, 'y': y_pos}
                })

            for source, target, edge_data in self.local_graph.edges(data=True):
                edges.append({
                    'id': f"{source}-{target}",
                    'source': str(source),
                    'target': str(target),
                    'type': 'default',
                    'label': edge_data.get('relationship_type', 'RELATED_TO'),
                    'data': edge_data
                })

        print(f"[KNOWLEDGE_GRAPH] Exported {len(nodes)} nodes and {len(edges)} edges for ReactFlow")

        return {
            'nodes': nodes,
            'edges': edges
        }

def demo_knowledge_graph():
    """Demonstrate the threat knowledge graph capabilities"""
    print("="*80)
    print("THREAT INTELLIGENCE KNOWLEDGE GRAPH DEMO")
    print("="*80)

    # Initialize knowledge graph
    kg = ThreatKnowledgeGraph()

    # Get CVE data
    cve_collector = CVECollector()
    cves = cve_collector.get_all_container_cves(30)
    print(f"[DEMO] Loaded {len(cves)} CVEs")

    # Simulated threat patterns (in real system, these come from behavioral extraction)
    threat_patterns = [
        {
            "action": "container escape attempt",
            "description": "Attacker uses mount syscall to break out of container isolation",
            "environment": "container",
            "confidence": 0.9
        },
        {
            "action": "privilege escalation",
            "description": "Exploitation of sudo or setuid programs to gain elevated privileges",
            "environment": "container",
            "confidence": 0.85
        },
        {
            "action": "lateral movement",
            "description": "Moving between container instances or to host system",
            "environment": "container",
            "confidence": 0.8
        }
    ]

    # Build the knowledge graph
    stats = kg.build_cve_threat_graph(cves, threat_patterns)

    print(f"\n[KNOWLEDGE_GRAPH] Graph Statistics:")
    print(f"  CVE Nodes: {stats['cve_nodes']}")
    print(f"  Threat Pattern Nodes: {stats['pattern_nodes']}")
    print(f"  Attack Technique Nodes: {stats['technique_nodes']}")
    print(f"  Detection Rule Nodes: {stats['rule_nodes']}")
    print(f"  Relationships: {stats['relationships']}")

    # Query relationships
    if cves:
        sample_cve = cves[0]['id']
        relationships = kg.query_threat_relationships(sample_cve)
        print(f"\n[DEMO] Relationships for {sample_cve}: {len(relationships)} connections")

    # Visualize and export
    if kg.mode == "networkx":
        kg.visualize_local_graph()
        kg.export_graph_data()

    print(f"\n[DEMO] Knowledge Graph Implementation: {kg.mode.upper()}")
    print("✅ Layer 4 (Knowledge Structuring) foundation complete!")

if __name__ == "__main__":
    demo_knowledge_graph()