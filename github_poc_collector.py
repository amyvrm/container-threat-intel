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
import openai
from datetime import datetime, timedelta
from typing import List, Dict, Optional
from database import ThreatIntelDB
from core.event_bus import ThreatEventBus
from schemas import BEHAVIOR_EXTRACTION_SCHEMA
from prompts import BEHAVIOR_EXTRACTION_PROMPT
from dotenv import load_dotenv

load_dotenv()

class GitHubPoCCollector:
    def __init__(self):
        self.db = ThreatIntelDB()
        self.event_bus = ThreatEventBus()
        self.github_token = os.getenv('GITHUB_TOKEN')  # Optional, for higher rate limits
        self.session = requests.Session()

        # Initialize OpenAI client for IOC extraction
        self.openai_client = openai.OpenAI(
            api_key=os.getenv("OPENAI_API_KEY"),
            base_url=os.getenv("OPENAI_BASE_URL")
        )

        if self.github_token:
            self.session.headers.update({
                'Authorization': f'token {self.github_token}',
                'Accept': 'application/vnd.github.v3+json'
            })

        # Exclusion patterns (Stage 1 filtering) - refined from colleague's suggestion
        # Only exclude scanner/testing tools, not exploit frameworks
        self.exclusion_patterns = [
            'vulnerability scanner', 'security scanner', 'scanning tool',
            'awesome-', 'awesome list', 'vuln-list', '-collection',
            'trivy', 'nuclei', 'clair', 'grype', 'anchore',
            'tutorial', 'learning', 'course', 'training',
            'template', 'boilerplate'
        ]

        # Inclusion keywords (Stage 2 filtering) - must have at least one
        self.inclusion_keywords = [
            'poc', 'proof-of-concept', 'proof of concept', 'exploit',
            'cve-', 'bypass', '0day', 'zero-day', 'vulnerability',
            'attack', 'weaponized'
        ]

    def filter_exclusions(self, repo: Dict) -> bool:
        """
        Stage 1: Exclusion filtering - refined from colleague's recommendation
        Returns True if repo should be EXCLUDED
        Only excludes scanner/testing frameworks, not exploit code
        """
        repo_name = repo.get('full_name', '').lower()
        description = repo.get('description', '').lower() if repo.get('description') else ''

        combined_text = f"{repo_name} {description}"

        # Don't exclude if it has "framework" WITH any inclusion keywords
        # This allows "exploit...framework", "poc...framework" but blocks "scanner framework"
        # CHECK THIS FIRST before other exclusions
        if 'framework' in combined_text:
            # Allow if it has any POC/exploit indicators anywhere in the text
            exploit_indicators = ['exploit', 'poc', 'proof-of-concept', 'proof of concept',
                                'vulnerability', 'attack', 'escape', 'bypass', '0day', 'zero-day']
            if any(indicator in combined_text for indicator in exploit_indicators):
                return False  # Don't exclude - it's an exploit/POC framework
            # Otherwise exclude (scanner/testing framework)
            return True

        # Check for exclusion patterns
        for pattern in self.exclusion_patterns:
            if pattern in combined_text:
                return True  # Exclude this repo

        return False  # Don't exclude

    def filter_inclusions(self, repo: Dict) -> bool:
        """
        Stage 2: Inclusion filtering - colleague's recommendation
        Returns True if repo has at least one strong PoC indicator
        """
        repo_name = repo.get('full_name', '').lower()
        description = repo.get('description', '').lower() if repo.get('description') else ''

        combined_text = f"{repo_name} {description}"

        for keyword in self.inclusion_keywords:
            if keyword in combined_text:
                return True  # Include this repo

        return False  # Don't include

    def score_repository(self, repo: Dict, cve_id: Optional[str] = None, readme_content: str = '') -> int:
        """
        Score repository based on colleague's recommendation:
        - Base: star count
        - CVE ID in repo name: +100
        - Updated within last month: +100
        - poc or exploit in name: +50 each
        - PoC phrasing in description: +30
        """
        score = repo.get('stargazers_count', 0)

        repo_name = repo.get('full_name', '').lower()
        description = (repo.get('description', '') or '').lower()

        # CVE ID in repo name
        if cve_id and cve_id.lower() in repo_name:
            score += 100

        # Updated within last month
        try:
            updated_at = datetime.strptime(repo.get('updated_at', ''), '%Y-%m-%dT%H:%M:%SZ')
            if (datetime.now() - updated_at).days <= 30:
                score += 100
        except:
            pass

        # POC or exploit in repo name
        if 'poc' in repo_name:
            score += 50
        if 'exploit' in repo_name:
            score += 50

        # PoC phrasing in description
        poc_phrases = ['proof of concept', 'proof-of-concept', 'vulnerability', 'exploit code']
        if any(phrase in description for phrase in poc_phrases):
            score += 30

        return score

    def verify_cve_in_readme(self, readme_content: str, cve_id: str) -> bool:
        """
        Verify that CVE ID actually appears in README - colleague's recommendation
        Returns True if CVE is found (verified)
        """
        if not readme_content or not cve_id:
            return False

        return cve_id.upper() in readme_content.upper()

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

    def extract_iocs_with_ai(self, readme_content: str) -> Dict:
        """
        Extract IOCs from README using AI-powered behavior extraction
        Returns dict with IOCs, CVEs, and behavior description
        """
        if not readme_content or len(readme_content) < 50:
            return {'iocs': [], 'cves': [], 'description': ''}

        try:
            # Format prompt with README content (truncate if too long)
            content_snippet = readme_content[:8000]  # Same as agent_pipeline
            prompt = BEHAVIOR_EXTRACTION_PROMPT.format(content=content_snippet)

            # Call OpenAI with structured output schema
            response = self.openai_client.chat.completions.create(
                model="gpt-4o-mini",
                messages=[{"role": "user", "content": prompt}],
                temperature=0.2,
                response_format={
                    "type": "json_schema",
                    "json_schema": {
                        "name": "behavior_extraction",
                        "schema": BEHAVIOR_EXTRACTION_SCHEMA,
                        "strict": True
                    }
                }
            )

            # Parse response
            result = json.loads(response.choices[0].message.content)
            behaviors = result.get('behaviors', [])

            if not behaviors:
                return {'iocs': [], 'cves': [], 'description': ''}

            # Aggregate all IOCs and CVEs from all behaviors
            all_iocs = []
            all_cves = []
            descriptions = []

            for behavior in behaviors:
                all_iocs.extend(behavior.get('iocs', []))
                all_cves.extend(behavior.get('cves', []))
                descriptions.append(behavior.get('description', ''))

            # Deduplicate
            all_iocs = list(set(all_iocs))
            all_cves = list(set(all_cves))

            return {
                'iocs': all_iocs,
                'cves': all_cves,
                'description': ' | '.join(descriptions[:2])  # Top 2 behaviors
            }

        except Exception as e:
            print(f"    [WARNING] IOC extraction failed: {e}")
            return {'iocs': [], 'cves': [], 'description': ''}

    def get_repository_details(self, repo: Dict) -> Optional[Dict]:
        """
        Get detailed information about a repository
        Enhanced with colleague's 2-stage filtering and scoring

        Args:
            repo: Repository object from GitHub API

        Returns:
            Dictionary with PoC details
        """
        repo_name = repo['full_name']

        # Stage 1: Exclusion filtering (colleague's suggestion)
        if self.filter_exclusions(repo):
            print(f"  ⊘ Excluded (scanner/framework): {repo_name}")
            return None

        # Stage 2: Inclusion filtering (colleague's suggestion)
        if not self.filter_inclusions(repo):
            print(f"  ⊘ Excluded (no PoC indicators): {repo_name}")
            return None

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

            # Extract IOCs and CVEs with AI (NEW: colleague's suggestion)
            print(f"    [AI] Extracting IOCs from README...")
            ai_extraction = self.extract_iocs_with_ai(readme_content)

            # Extract CVEs with regex (fallback)
            regex_cves = self.extract_cve_from_text(readme_content)
            regex_cves.extend(self.extract_cve_from_text(repo.get('description', '')))

            # Merge AI-extracted CVEs with regex CVEs
            cves = list(set(ai_extraction.get('cves', []) + regex_cves))

            # Get IOCs from AI extraction
            iocs = ai_extraction.get('iocs', [])
            behavior_description = ai_extraction.get('description', '')

            # README verification for CVE (colleague's suggestion)
            cve_verified = False
            if cves:
                cve_verified = self.verify_cve_in_readme(readme_content, cves[0])

            # Calculate score (colleague's suggestion)
            cve_id = cves[0] if cves else None
            score = self.score_repository(repo, cve_id, readme_content)

            # Skip low-scoring repos (score < 10)
            if score < 10:
                print(f"  ⊘ Excluded (score too low: {score}): {repo_name}")
                return None

            # Extract attack techniques from description/readme
            # Use AI-extracted behavior if available, else fallback to regex extraction
            if behavior_description:
                behavior_text = behavior_description
            else:
                behavior_text = self._extract_behavior(readme_content, repo.get('description', ''))

            # Determine category
            description_lower = (repo.get('description', '') + ' ' + readme_content).lower()
            category = self._determine_category(description_lower)

            # Determine reliability based on score and verification
            if score > 150 and cve_verified:
                reliability = 'VERY_HIGH'
            elif score > 100 or cve_verified:
                reliability = 'HIGH'
            elif score > 50:
                reliability = 'MEDIUM'
            else:
                reliability = 'LOW'

            print(f"    [IOC] Extracted {len(iocs)} IOCs, {len(cves)} CVEs")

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
                'reliability': reliability,
                'score': score,  # NEW: colleague's scoring
                'cve_verified': cve_verified,  # NEW: README verification
                'readme_content': readme_content,  # Store for later IOC extraction
                'iocs': iocs  # NEW: AI-extracted IOCs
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

                # Save to database (with IOCs)
                behavior_id = self.db.save_poc_behavior(
                    source_url=poc_data['source_url'],
                    source_type='github_poc',
                    behavior_text=poc_data['behavior_text'],
                    category=poc_data['category'],
                    mitre_technique=mitre_technique,
                    severity=severity,
                    cves=poc_data['cves'],
                    iocs=poc_data.get('iocs', []),  # NEW: AI-extracted IOCs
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
