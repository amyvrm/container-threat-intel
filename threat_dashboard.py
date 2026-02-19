#!/usr/bin/env python3
"""
Real-time Threat Intelligence Dashboard
Interactive web dashboard for visualizing threat intelligence data

Learning Objectives:
- Web application development with Dash/Flask
- Real-time data visualization with Plotly
- Interactive dashboard design for security operations
- Data aggregation and presentation techniques
"""

import dash
from dash import dcc, html, Input, Output, callback
import plotly.graph_objs as go
import plotly.express as px
import pandas as pd
import json
import os
from datetime import datetime, timedelta
import threading
import time

from cve_collector import CVECollector
from advanced_cve_correlator import AdvancedCVECorrelator
from knowledge_graph import ThreatKnowledgeGraph

class ThreatIntelligenceDashboard:
    """
    Interactive dashboard for threat intelligence visualization
    """

    def __init__(self, refresh_interval=30):
        """Initialize dashboard with data sources"""
        self.refresh_interval = refresh_interval
        self.cve_collector = CVECollector()
        self.correlator = AdvancedCVECorrelator()
        self.knowledge_graph = ThreatKnowledgeGraph()

        # Data storage
        self.latest_data = {
            'cves': [],
            'correlations': [],
            'threat_summary': {},
            'timestamp': datetime.now().isoformat()
        }

        # Initialize Dash app
        self.app = dash.Dash(__name__)
        self.setup_layout()
        self.setup_callbacks()

        # Start background data refresh
        self.refresh_thread = threading.Thread(target=self.background_refresh, daemon=True)
        self.refresh_thread.start()

    def setup_layout(self):
        """Setup the dashboard layout"""
        self.app.layout = html.Div([
            # Header
            html.Div([
                html.H1("🛡️ Threat Intelligence Dashboard",
                       style={'textAlign': 'center', 'color': '#2c3e50', 'marginBottom': 30}),
                html.H3("Autonomous Container Security Intelligence",
                       style={'textAlign': 'center', 'color': '#7f8c8d', 'marginBottom': 40})
            ]),

            # Status Row
            html.Div([
                html.Div([
                    html.H4("System Status", style={'color': '#27ae60'}),
                    html.P(id='status-text', style={'fontSize': 14})
                ], className='four columns', style={'backgroundColor': '#f8f9fa', 'padding': 15, 'border': '1px solid #dee2e6'}),

                html.Div([
                    html.H4("Last Updated", style={'color': '#3498db'}),
                    html.P(id='timestamp-text', style={'fontSize': 14})
                ], className='four columns', style={'backgroundColor': '#f8f9fa', 'padding': 15, 'border': '1px solid #dee2e6'}),

                html.Div([
                    html.H4("Total CVEs", style={'color': '#e74c3c'}),
                    html.P(id='cve-count', style={'fontSize': 18, 'fontWeight': 'bold'})
                ], className='four columns', style={'backgroundColor': '#f8f9fa', 'padding': 15, 'border': '1px solid #dee2e6'})
            ], className='row', style={'marginBottom': 30}),

            # Charts Row 1
            html.Div([
                html.Div([
                    dcc.Graph(id='cve-severity-chart')
                ], className='six columns'),

                html.Div([
                    dcc.Graph(id='threat-categories-chart')
                ], className='six columns')
            ], className='row', style={'marginBottom': 30}),

            # Charts Row 2
            html.Div([
                html.Div([
                    dcc.Graph(id='correlation-timeline')
                ], className='six columns'),

                html.Div([
                    dcc.Graph(id='correlation-heatmap')
                ], className='six columns')
            ], className='row', style={'marginBottom': 30}),

            # Data Tables
            html.Div([
                html.H3("Recent High-Priority CVEs", style={'color': '#2c3e50'}),
                html.Div(id='cve-table')
            ], style={'marginBottom': 30}),

            html.Div([
                html.H3("Top Threat Correlations", style={'color': '#2c3e50'}),
                html.Div(id='correlation-table')
            ], style={'marginBottom': 30}),

            # Auto-refresh component
            dcc.Interval(
                id='interval-component',
                interval=self.refresh_interval * 1000,  # in milliseconds
                n_intervals=0
            )
        ], style={'margin': 20})

    def setup_callbacks(self):
        """Setup dashboard callbacks for interactivity"""

        @self.app.callback(
            [Output('status-text', 'children'),
             Output('timestamp-text', 'children'),
             Output('cve-count', 'children'),
             Output('cve-severity-chart', 'figure'),
             Output('threat-categories-chart', 'figure'),
             Output('correlation-timeline', 'figure'),
             Output('correlation-heatmap', 'figure'),
             Output('cve-table', 'children'),
             Output('correlation-table', 'children')],
            [Input('interval-component', 'n_intervals')]
        )
        def update_dashboard(n):
            """Update all dashboard components"""
            data = self.latest_data

            # Status
            status = "✅ Active" if data['cves'] else "⚠️ No Data"
            timestamp = data['timestamp'][:19].replace('T', ' ')
            cve_count = len(data['cves'])

            # CVE Severity Chart
            if data['cves']:
                severity_counts = {}
                for cve in data['cves']:
                    sev = cve.get('severity', 'UNKNOWN')
                    severity_counts[sev] = severity_counts.get(sev, 0) + 1

                severity_fig = px.pie(
                    values=list(severity_counts.values()),
                    names=list(severity_counts.keys()),
                    title="CVE Distribution by Severity",
                    color_discrete_map={
                        'CRITICAL': '#e74c3c',
                        'HIGH': '#f39c12',
                        'MEDIUM': '#f1c40f',
                        'LOW': '#2ecc71',
                        'UNKNOWN': '#95a5a6'
                    }
                )
            else:
                severity_fig = go.Figure().add_annotation(text="No CVE data", x=0.5, y=0.5)

            # Threat Categories Chart
            if data['threat_summary']:
                categories_fig = px.bar(
                    x=list(data['threat_summary'].keys()),
                    y=list(data['threat_summary'].values()),
                    title="Threat Categories Detection",
                    labels={'x': 'Category', 'y': 'Occurrences'}
                )
                categories_fig.update_traces(marker_color='#3498db')
            else:
                categories_fig = go.Figure().add_annotation(text="No threat data", x=0.5, y=0.5)

            # Correlation Timeline (simulated)
            timeline_fig = self.create_correlation_timeline(data['correlations'])

            # Correlation Heatmap
            heatmap_fig = self.create_correlation_heatmap(data['correlations'])

            # CVE Table
            cve_table = self.create_cve_table(data['cves'][:10])

            # Correlation Table
            correlation_table = self.create_correlation_table(data['correlations'][:10])

            return (status, timestamp, cve_count, severity_fig, categories_fig,
                   timeline_fig, heatmap_fig, cve_table, correlation_table)

    def create_correlation_timeline(self, correlations):
        """Create correlation timeline chart"""
        if not correlations:
            return go.Figure().add_annotation(text="No correlation data", x=0.5, y=0.5)

        # Create time series data (simulated for demo)
        hours = [datetime.now() - timedelta(hours=i) for i in range(24, 0, -1)]
        correlation_counts = [len([c for c in correlations if c['combined_score'] > 0.5 - i*0.02])
                            for i in range(24)]

        fig = go.Figure()
        fig.add_trace(go.Scatter(
            x=hours,
            y=correlation_counts,
            mode='lines+markers',
            name='High Confidence Correlations',
            line=dict(color='#e74c3c', width=2)
        ))

        fig.update_layout(
            title="Correlation Trends (24 Hours)",
            xaxis_title="Time",
            yaxis_title="High Confidence Correlations",
            hovermode='x'
        )

        return fig

    def create_correlation_heatmap(self, correlations):
        """Create correlation heatmap"""
        if not correlations:
            return go.Figure().add_annotation(text="No correlation data", x=0.5, y=0.5)

        # Create heatmap data
        cve_ids = list(set([c['cve_id'] for c in correlations]))
        articles = list(set([f"Article {c['article_index']}" for c in correlations]))

        # Create matrix
        matrix = [[0 for _ in articles] for _ in cve_ids]

        for corr in correlations:
            cve_idx = cve_ids.index(corr['cve_id'])
            art_idx = articles.index(f"Article {corr['article_index']}")
            matrix[cve_idx][art_idx] = corr['combined_score']

        fig = go.Figure(data=go.Heatmap(
            z=matrix,
            x=articles,
            y=cve_ids,
            colorscale='RdYlBu_r',
            hoverongaps=False
        ))

        fig.update_layout(
            title="CVE-Article Correlation Heatmap",
            xaxis_title="Articles",
            yaxis_title="CVEs"
        )

        return fig

    def create_cve_table(self, cves):
        """Create CVE data table"""
        if not cves:
            return html.P("No CVE data available")

        table_rows = []
        for cve in cves:
            severity_color = {
                'CRITICAL': '#e74c3c',
                'HIGH': '#f39c12',
                'MEDIUM': '#f1c40f',
                'LOW': '#2ecc71'
            }.get(cve.get('severity', 'UNKNOWN'), '#95a5a6')

            row = html.Tr([
                html.Td(cve['id'], style={'fontWeight': 'bold'}),
                html.Td(cve.get('title', '')[:50] + "..."),
                html.Td(cve.get('severity', 'UNKNOWN'),
                        style={'color': severity_color, 'fontWeight': 'bold'}),
                html.Td(cve.get('published_date', '')[:10])
            ])
            table_rows.append(row)

        table = html.Table([
            html.Thead([
                html.Tr([
                    html.Th("CVE ID"),
                    html.Th("Title"),
                    html.Th("Severity"),
                    html.Th("Published")
                ])
            ]),
            html.Tbody(table_rows)
        ], style={'width': '100%', 'border': '1px solid #dee2e6'})

        return table

    def create_correlation_table(self, correlations):
        """Create correlation data table"""
        if not correlations:
            return html.P("No correlation data available")

        table_rows = []
        for corr in correlations:
            score_color = '#e74c3c' if corr['combined_score'] > 0.7 else '#f39c12' if corr['combined_score'] > 0.5 else '#f1c40f'

            row = html.Tr([
                html.Td(corr['cve_id']),
                html.Td(f"Article {corr['article_index']}"),
                html.Td(f"{corr['combined_score']:.3f}",
                        style={'color': score_color, 'fontWeight': 'bold'}),
                html.Td(', '.join(corr['threat_categories'][:2]))
            ])
            table_rows.append(row)

        table = html.Table([
            html.Thead([
                html.Tr([
                    html.Th("CVE ID"),
                    html.Th("Article"),
                    html.Th("Score"),
                    html.Th("Categories")
                ])
            ]),
            html.Tbody(table_rows)
        ], style={'width': '100%', 'border': '1px solid #dee2e6'})

        return table

    def background_refresh(self):
        """Background thread to refresh data"""
        while True:
            try:
                print("[DASHBOARD] Refreshing threat intelligence data...")

                # Get fresh CVE data
                cves = self.cve_collector.get_all_container_cves(30)

                # Sample articles for correlation
                sample_articles = [
                    "Docker Desktop vulnerability allows container escape through API access",
                    "RunC race condition enables privilege escalation in containers",
                    "Kubernetes clusters targeted by lateral movement campaigns"
                ]

                # Run correlation analysis
                correlations = self.correlator.find_advanced_correlations(cves, sample_articles)

                # Generate threat summary
                threat_summary = {}
                for corr in correlations:
                    for category in corr['threat_categories']:
                        threat_summary[category] = threat_summary.get(category, 0) + 1

                # Update data
                self.latest_data = {
                    'cves': cves,
                    'correlations': correlations,
                    'threat_summary': threat_summary,
                    'timestamp': datetime.now().isoformat()
                }

                print(f"[DASHBOARD] Data refresh complete: {len(cves)} CVEs, {len(correlations)} correlations")

            except Exception as e:
                print(f"[DASHBOARD] Refresh error: {e}")

            time.sleep(self.refresh_interval)

    def run(self, debug=False, port=8050):
        """Run the dashboard server"""
        print(f"[DASHBOARD] Starting threat intelligence dashboard on http://localhost:{port}")
        print(f"[DASHBOARD] Auto-refresh interval: {self.refresh_interval} seconds")
        self.app.run_server(debug=debug, port=port, host='0.0.0.0')

def demo_dashboard():
    """Demo the threat intelligence dashboard"""
    print("="*80)
    print("THREAT INTELLIGENCE DASHBOARD DEMO")
    print("="*80)

    dashboard = ThreatIntelligenceDashboard(refresh_interval=10)  # 10 second refresh for demo

    print("\n[DEMO] Dashboard features:")
    print("  ✅ Real-time CVE monitoring")
    print("  ✅ Threat correlation analysis")
    print("  ✅ Interactive visualizations")
    print("  ✅ Auto-refresh capabilities")
    print("  ✅ Web-based interface")

    print(f"\n[DEMO] Starting dashboard server...")
    print(f"       Open http://localhost:8050 in your browser")
    print(f"       Press Ctrl+C to stop\n")

    try:
        dashboard.run(debug=False, port=8050)
    except KeyboardInterrupt:
        print("\n[DEMO] Dashboard stopped")

if __name__ == "__main__":
    demo_dashboard()