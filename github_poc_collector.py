#!/usr/bin/env python3
"""
GitHub POC/Exploit Collector
Collects real exploit PoCs from GitHub for container/Kubernetes CVEs
"""

import os
import re
import json
import time
import requests
from datetime import datetime, timedelta
from typing import List, Dict, Optional
from database import ThreatIntelDB
from core.event_bus import ThreatEventBus

class GitHubPoCCollector:
    def __init__(self):
        self.db = ThreatIntelDB()
        self.event_bus = ThreatEventBus()
        self.github_token = os.getenv('GITHUB_TOKEN')  # Optional, for higher rate limits
        self.session = requests.Session()

        if self.github_token:
            self.session.headers.update({
                'Authorization': f'token {self.github_token}',
                'Accept': 'application/vnd.github.v3+json'
            })

    def search_github_pocs(self, query: str, days_back: int = 30) -> List[Dict]:
        """
        Search GitHub for PoC repositories

        Args:
            query: Search query (e.g., "kubernetes CVE exploit")
            days_back: How many days back to search

        Returns:
            List of repository dictionaries
        """
        since_date = (datetime.now() - timedelta(days=days_back)).strftime('%Y-%m-%d')

        # GitHub Code Search API
        search_url = 'https://api.github.com/search/repositories'
        params = {
            'q': f'{query} pushed:>{since_date}',
            'sort': 'updated',
            'order': 'desc',
            'per_page': 50
        }

        try:
            response = self.session.get(search_url, params=params)
            response.raise_for_status()
            data = response.json()

            print(f"[GitHub] Found {data['total_count']} repositories for query: {query}")
            return data.get('items', [])

        except requests.exceptions.RequestException as e:
            print(f"[ERROR] GitHub API request failed: {e}")
            return []

    def extract_cve_from_text(self, text: str) -> List[str]:
        """Extract CVE IDs from text"""
        cve_pattern = r'CVE-\d{4}-\d{4,7}'
        return list(set(re.findall(cve_pattern, text, re.IGNORECASE)))

    def get_repository_details(self, repo: Dict) -> Optional[Dict]:
        """
        Get detailed information about a repository

        Args:
            repo: Repository object from GitHub API

        Returns:
            Dictionary with PoC details
        """
        repo_name = repo['full_name']
        readme_url = f"https://api.github.com/repos/{repo_name}/readme"

        try:
            # Get README content
            response = self.session.get(readme_url)

            if response.status_code == 200:
                readme_data = response.json()
                import base64
                readme_content = base64.b64decode(readme_data['content']).decode('utf-8')
            else:
                readme_content = repo.get('description', '')

            # Extract CVEs mentioned
            cves = self.extract_cve_from_text(readme_content)
            cves.extend(self.extract_cve_from_text(repo.get('description', '')))
            cves = list(set(cves))  # Deduplicate

            # Determine if it's a real exploit/PoC
            exploit_indicators = [
                'exploit', 'poc', 'proof of concept', 'vulnerability',
                'cve', 'attack', 'bypass', 'privilege escalation'
            ]

            description_lower = (repo.get('description', '') + ' ' + readme_content).lower()
            is_exploit = any(indicator in description_lower for indicator in exploit_indicators)

            if not is_exploit:
                return None

            # Extract attack techniques from description/readme
            behavior_text = self._extract_behavior(readme_content, repo.get('description', ''))

            # Determine category
            category = self._determine_category(description_lower)

            return {
                'source_type': 'github_poc',
                'source_url': repo['html_url'],
                'repo_name': repo_name,
                'description': repo.get('description', ''),
                'cves': cves,
                'behavior_text': behavior_text,
                'category': category,
                'stars': repo.get('stargazers_count', 0),
                'updated_at': repo.get('updated_at'),
                'exploit_code_available': True,
                'reliability': 'HIGH' if repo.get('stargazers_count', 0) > 10 else 'MEDIUM'
            }

        except Exception as e:
            print(f"[ERROR] Failed to process repo {repo_name}: {e}")
            return None

    def _extract_behavior(self, readme: str, description: str) -> str:
        """Extract attack behavior from README and description"""
        # Combine text
        full_text = f"{description}\n{readme}"

        # Look for common patterns
        patterns = [
            r'exploit[s]?\s+([^.]+)',
            r'bypass[es]?\s+([^.]+)',
            r'escalate[s]?\s+([^.]+)',
            r'escape[s]?\s+([^.]+)',
            r'gain[s]?\s+([^.]+)',
        ]

        for pattern in patterns:
            match = re.search(pattern, full_text, re.IGNORECASE)
            if match:
                behavior = match.group(0).strip()
                # Capitalize first letter
                return behavior[0].upper() + behavior[1:]

        # Fallback to description
        if description:
            return description[:200]

        return "Exploit PoC for container/Kubernetes vulnerability"

    def _determine_category(self, text: str) -> str:
        """Determine attack category from text"""
        if any(word in text for word in ['kubernetes', 'k8s', 'kubectl']):
            return 'kubernetes'
        elif any(word in text for word in ['docker', 'container', 'containerized']):
            return 'container'
        elif any(word in text for word in ['cloud', 'aws', 'azure', 'gcp']):
            return 'cloud'
        else:
            return 'host'

    def map_to_mitre(self, behavior_text: str, category: str) -> Optional[str]:
        """Map behavior to MITRE ATT&CK technique"""
        MITRE_KEYWORDS = {
            'T1611': ['container escape', 'escape to host', 'breakout', '/proc mount', 'escape container'],
            'T1068': ['privilege escalation', 'escalate privilege', 'gain root', 'elevate privilege'],
            'T1078.004': ['valid account', 'cloud account', 'service account', 'credential'],
            'T1136': ['create account', 'add user', 'new user'],
            'T1083': ['file and directory discovery', 'discover', 'enumerate'],
            'T1082': ['system information discovery'],
            'T1021': ['remote service', 'lateral movement'],
        }

        behavior_lower = behavior_text.lower()

        for technique_id, keywords in MITRE_KEYWORDS.items():
            for keyword in keywords:
                if keyword in behavior_lower:
                    return technique_id

        # Category-based default
        if category == 'container':
            return 'T1611'  # Container Escape
        elif category == 'kubernetes':
            return 'T1078.004'  # Valid Accounts (Cloud)

        return None

    def score_severity(self, poc_data: Dict) -> str:
        """Score the severity of the PoC/exploit"""
        severity_score = 0

        # Based on CVE mentioned
        if poc_data.get('cves'):
            severity_score += 30

        # Based on stars (community validation)
        stars = poc_data.get('stars', 0)
        if stars > 100:
            severity_score += 40
        elif stars > 50:
            severity_score += 30
        elif stars > 10:
            severity_score += 20

        # Based on keywords
        behavior_lower = poc_data.get('behavior_text', '').lower()
        if any(word in behavior_lower for word in ['critical', 'rce', 'remote code execution']):
            severity_score += 40
        elif any(word in behavior_lower for word in ['privilege escalation', 'escape']):
            severity_score += 30
        elif any(word in behavior_lower for word in ['bypass', 'disclosure']):
            severity_score += 20

        # Convert score to severity
        if severity_score >= 80:
            return 'CRITICAL'
        elif severity_score >= 60:
            return 'HIGH'
        elif severity_score >= 40:
            return 'MEDIUM'
        else:
            return 'LOW'

    def collect_pocs(self):
        """Main collection function"""
        print("[GitHub PoC Collector] Starting collection...")

        # Search queries for container/K8s exploits
        queries = [
            'kubernetes CVE exploit',
            'kubernetes privilege escalation',
            'docker escape exploit',
            'container breakout',
            'k8s RBAC bypass',
            'containerd CVE',
        ]

        total_collected = 0

        for query in queries:
            print(f"\n[SEARCH] Query: {query}")
            repos = self.search_github_pocs(query, days_back=60)

            for repo in repos[:10]:  # Limit to top 10 per query
                poc_data = self.get_repository_details(repo)

                if not poc_data:
                    continue

                # Check if already collected (by source URL)
                if self.db.poc_exists(poc_data['source_url']):
                    print(f"  ⊙ Already collected: {poc_data['repo_name']}")
                    continue

                # Map to MITRE
                mitre_technique = self.map_to_mitre(
                    poc_data['behavior_text'],
                    poc_data['category']
                )

                # Score severity
                severity = self.score_severity(poc_data)

                # Save to database
                behavior_id = self.db.save_poc_behavior(
                    source_url=poc_data['source_url'],
                    source_type='github_poc',
                    behavior_text=poc_data['behavior_text'],
                    category=poc_data['category'],
                    mitre_technique=mitre_technique,
                    severity=severity,
                    cves=poc_data['cves'],
                    metadata={
                        'repo_name': poc_data['repo_name'],
                        'stars': poc_data['stars'],
                        'reliability': poc_data['reliability'],
                        'updated_at': poc_data['updated_at']
                    }
                )

                print(f"  ✓ Collected: {poc_data['repo_name']} (Severity: {severity}, MITRE: {mitre_technique})")

                # Publish event
                if mitre_technique:
                    behavior_dict = {
                        'id': behavior_id,
                        'behavior_text': poc_data['behavior_text'],
                        'category': poc_data['category'],
                        'mitre_technique': mitre_technique,
                        'severity': severity,
                        'confidence': 0.95
                    }
                    article_dict = {
                        'title': poc_data['repo_name'],
                        'url': poc_data['source_url'],
                        'source_name': 'GitHub'
                    }
                    self.event_bus.publish_threat_detected(
                        behavior=behavior_dict,
                        article=article_dict,
                        severity=severity
                    )

                total_collected += 1

                # Rate limiting
                time.sleep(2)  # Be nice to GitHub API

        print(f"\n[COMPLETE] Collected {total_collected} new PoCs from GitHub")
        return total_collected


if __name__ == '__main__':
    collector = GitHubPoCCollector()
    collector.collect_pocs()
