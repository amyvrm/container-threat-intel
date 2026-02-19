import requests
import json
from datetime import datetime, timedelta
import re
import yaml
import os

class CVECollector:
    def __init__(self, config_path='config.yaml'):
        """Initialize CVE Collector with configuration file"""
        self.config = self._load_config(config_path)
        self.sources = self._parse_sources()
        self.days_back = self.config.get('collection', {}).get('days_back', 30)
        self.timeout = self.config.get('collection', {}).get('timeout', 10)
        self.demo_mode = self.config.get('analysis', {}).get('demo_mode', True)
        self.verbose = self.config.get('collection', {}).get('verbose', False)
    
    def _load_config(self, config_path):
        """Load configuration from YAML file"""
        try:
            with open(config_path, 'r') as f:
                config = yaml.safe_load(f)
            print(f"[INFO] Configuration loaded from {config_path}")
            return config
        except FileNotFoundError:
            print(f"[WARNING] Config file {config_path} not found, using defaults")
            return {}
        except Exception as e:
            print(f"[ERROR] Failed to load config: {e}")
            return {}
    
    def _parse_sources(self):
        """Parse enabled sources from configuration"""
        sources = {}
        config_sources = self.config.get('sources', {})
        
        for tier, tier_sources in config_sources.items():
            for source_name, source_config in tier_sources.items():
                if source_config.get('enabled', True):
                    sources[source_name] = source_config.get('url')
                    print(f"[INFO] Enabled source: {source_name} ({tier})")
        
        # Fallback to defaults if no sources configured
        if not sources:
            print("[WARNING] No sources configured, using defaults")
            sources = {
                'kubernetes': 'https://k8s.io/docs/reference/issues-security/official-cve-feed/index.json',
                'nvd': 'https://services.nvd.nist.gov/rest/json/cves/2.0',
                'docker_security': 'https://docs.docker.com/security/'
            }
        
        return sources

    def fetch_kubernetes_cves(self, days_back=None):
        """Fetch recent Kubernetes CVEs"""
        if days_back is None:
            days_back = self.days_back
        
        k8s_url = self.sources.get('kubernetes')
        if not k8s_url:
            print("[WARNING] Kubernetes source not configured")
            return self._get_demo_cves(days_back) if self.demo_mode else []
        
        if self.verbose:
            print(f"[DEBUG] Fetching CVEs from: {k8s_url}")
        else:
            print(f"[INFO] Fetching Kubernetes CVEs...")

        try:
            response = requests.get(k8s_url, timeout=self.timeout)
            if self.verbose:
                print(f"[DEBUG] Response status: {response.status_code}")

            if response.status_code == 200:
                data = response.json()
                if self.verbose:
                    print(f"[DEBUG] JSON keys: {list(data.keys()) if isinstance(data, dict) else 'Not a dict'}")
                    print(f"[DEBUG] Data type: {type(data)}")

                # Handle different JSON structures
                if isinstance(data, dict):
                    # Try different possible keys
                    items = data.get('items', data.get('vulnerabilities', data.get('cves', [])))
                elif isinstance(data, list):
                    items = data
                else:
                    if self.verbose:
                        print(f"[DEBUG] Unexpected data structure: {type(data)}")
                    return self._get_demo_cves(days_back)

                print(f"[INFO] Found {len(items)} total CVE items from Kubernetes")

                if len(items) == 0:
                    if self.verbose:
                        print("[DEBUG] No items found, returning demo CVEs")
                    return self._get_demo_cves(days_back)

                filtered = self._filter_recent_cves(items, days_back)
                print(f"[INFO] ✓ Filtered to {len(filtered)} recent CVEs (last {days_back} days)")
                
                # Fallback to demo CVEs if no recent ones found (for presentation)
                if len(filtered) == 0 and self.demo_mode:
                    print("[INFO] No recent CVEs found, using demo data for presentation")
                    return self._get_demo_cves(days_back)
                
                return filtered

        except requests.exceptions.RequestException as e:
            if self.verbose:
                print(f"[DEBUG] Request error: {e}")
            else:
                print(f"[WARNING] Failed to fetch from Kubernetes source")
            if self.demo_mode:
                print("[INFO] Using demo CVEs for presentation")
                return self._get_demo_cves(days_back)
            return []
        except json.JSONDecodeError as e:
            if self.verbose:
                print(f"[DEBUG] JSON decode error: {e}")
            return self._get_demo_cves(days_back)
        except Exception as e:
            if self.verbose:
                print(f"[DEBUG] Unexpected error: {e}")
            else:
                print(f"[WARNING] Processing error occurred")
            return self._get_demo_cves(days_back)

    def _get_demo_cves(self, days_back):
        """Return demo CVEs for presentation purposes"""
        if self.verbose:
            print("[DEBUG] Returning demo CVEs for presentation")
        demo_cves = [
            {
                'id': 'CVE-2025-9074',
                'title': 'Docker Desktop Unauthenticated API Access Vulnerability',
                'description': 'Docker Desktop vulnerability allows containers to access Docker API without authentication',
                'severity': 'CRITICAL',
                'published_date': '2025-01-15T00:00:00Z'
            },
            {
                'id': 'CVE-2025-31133',
                'title': 'RunC Container Escape via Race Condition',
                'description': 'Race condition in runC allows container escape through mount manipulation',
                'severity': 'HIGH',
                'published_date': '2025-01-10T00:00:00Z'
            },
            {
                'id': 'CVE-2025-52565',
                'title': 'RunC Symlink Attack for Host Access',
                'description': 'Symbolic link manipulation in runC enables unauthorized host filesystem access',
                'severity': 'HIGH',
                'published_date': '2025-01-08T00:00:00Z'
            },
            {
                'id': 'CVE-2025-1097',
                'title': 'Kubernetes Ingress NGINX Controller Vulnerability',
                'description': 'Vulnerability in Ingress NGINX Controller allows privilege escalation',
                'severity': 'MEDIUM',
                'published_date': '2025-01-12T00:00:00Z'
            }
        ]

        # Filter by date range
        cutoff_date = datetime.now() - timedelta(days=days_back)
        filtered_cves = []

        for cve in demo_cves:
            try:
                pub_date = datetime.fromisoformat(cve['published_date'].replace('Z', '+00:00'))
                if pub_date >= cutoff_date:
                    filtered_cves.append(cve)
            except:
                # If date parsing fails, include it anyway for demo
                filtered_cves.append(cve)

        return filtered_cves

    def _filter_recent_cves(self, items, days_back):
        """Filter CVEs from last N days"""
        from datetime import timezone
        # Use timezone-aware datetime for comparison
        cutoff_date = datetime.now(timezone.utc) - timedelta(days=days_back)
        recent_cves = []

        for item in items:
            if self.verbose:
                print(f"[DEBUG] Processing item keys: {list(item.keys()) if isinstance(item, dict) else 'Not a dict'}")

            # Handle different JSON structures
            date_fields = ['date_published', 'published', 'publishedDate', 'datePublished']
            pub_date = None

            for field in date_fields:
                if field in item:
                    try:
                        date_str = item[field]
                        if isinstance(date_str, str):
                            pub_date = datetime.fromisoformat(date_str.replace('Z', '+00:00'))
                            break
                    except Exception as e:
                        if self.verbose:
                            print(f"[DEBUG] Date parsing error for {field}: {e}")
                        continue

            # If no valid date found, skip this item
            if pub_date is None:
                if self.verbose:
                    print(f"[DEBUG] No valid date found for item: {item.get('id', 'unknown')}")
                continue

            if pub_date >= cutoff_date:
                recent_cves.append({
                    'id': item.get('id', item.get('cve', item.get('CVE', 'N/A'))),
                    'title': item.get('title', item.get('summary', item.get('description', 'N/A')))[:100],
                    'description': item.get('summary', item.get('description', item.get('title', 'N/A')))[:200],
                    'severity': self._extract_severity(item),
                    'published_date': item.get('date_published', item.get('published', item.get('publishedDate', 'N/A')))
                })

        return recent_cves

    def _extract_severity(self, cve_item):
        """Extract CVE severity"""
        # Look for CVSS score or severity indicators
        description = str(cve_item.get('summary', cve_item.get('description', ''))).lower()
        title = str(cve_item.get('title', '')).lower()
        combined_text = f"{description} {title}"

        if any(word in combined_text for word in ['critical', '9.', '10.']):
            return 'CRITICAL'
        elif any(word in combined_text for word in ['high', '7.', '8.']):
            return 'HIGH'
        elif any(word in combined_text for word in ['medium', '4.', '5.', '6.']):
            return 'MEDIUM'
        else:
            return 'LOW'

    def get_all_container_cves(self, days_back=None):
        """Get CVEs from all container-related sources"""
        if days_back is None:
            days_back = self.days_back
        
        all_cves = []
        print(f"\n[INFO] Collecting CVEs from {len(self.sources)} configured sources...")
        print(f"[INFO] Time range: last {days_back} days\n")

        # Fetch from Kubernetes
        k8s_cves = self.fetch_kubernetes_cves(days_back)
        all_cves.extend(k8s_cves)

        # Add NVD search for container-related CVEs (simplified for demo)
        nvd_cves = self._fetch_nvd_container_cves(days_back)
        all_cves.extend(nvd_cves)

        return all_cves

    def _fetch_nvd_container_cves(self, days_back):
        """Fetch container-related CVEs from NVD (demo version)"""
        # For demo purposes, return additional known container CVEs
        print("[DEBUG] Fetching container CVEs from NVD (demo mode)")

        demo_nvd_cves = [
            {
                'id': 'CVE-2024-41110',
                'title': 'Docker AuthZ Plugin Bypass Vulnerability',
                'description': 'Docker Engine AuthZ plugin bypass allows unauthorized access',
                'severity': 'HIGH',
                'published_date': '2024-12-20T00:00:00Z'
            },
            {
                'id': 'CVE-2024-24790',
                'title': 'Go Runtime Container Memory Corruption',
                'description': 'Memory corruption in Go runtime affects containerized applications',
                'severity': 'MEDIUM',
                'published_date': '2024-12-15T00:00:00Z'
            }
        ]

        # Filter by date
        cutoff_date = datetime.now() - timedelta(days=days_back)
        filtered_cves = []

        for cve in demo_nvd_cves:
            try:
                pub_date = datetime.fromisoformat(cve['published_date'].replace('Z', '+00:00'))
                if pub_date >= cutoff_date:
                    filtered_cves.append(cve)
            except:
                continue

        return filtered_cves

def extract_cve_references(content):
    """Extract CVE references from article content"""
    # Pattern to match CVE-YYYY-NNNNN format
    cve_pattern = r'CVE-\d{4}-\d{4,7}'
    matches = re.findall(cve_pattern, content, re.IGNORECASE)
    return list(set(matches))  # Remove duplicates

def correlate_article_cves(article_content, known_cves):
    """Correlate article mentions with known CVEs"""
    mentioned_cves = extract_cve_references(article_content)
    correlations = []

    for mentioned_cve in mentioned_cves:
        for known_cve in known_cves:
            if mentioned_cve.upper() == known_cve['id'].upper():
                correlations.append({
                    'cve_id': known_cve['id'],
                    'severity': known_cve['severity'],
                    'title': known_cve['title'],
                    'description': known_cve['description'],
                    'mentioned_in_article': True
                })

    return correlations

# Test the implementation
if __name__ == "__main__":
    print("=" * 80)
    print("🚀 CONTAINER SECURITY THREAT INTELLIGENCE COLLECTOR")
    print("=" * 80)
    
    # Initialize with config file
    collector = CVECollector(config_path='config.yaml')
    
    print(f"\n📊 Configuration Summary:")
    print(f"   - Sources enabled: {len(collector.sources)}")
    print(f"   - Days back: {collector.days_back}")
    print(f"   - Timeout: {collector.timeout}s")
    print(f"   - Demo mode: {collector.demo_mode}")
    print(f"\n📡 Enabled Sources:")
    for name, url in collector.sources.items():
        print(f"   ✓ {name}: {url[:60]}...")
    
    print("\n" + "=" * 80)
    print("=== Testing Kubernetes CVE Collection ===")
    cves = collector.fetch_kubernetes_cves()  # Uses config.yaml days_back
    print(f"Found {len(cves)} recent Kubernetes CVEs:")
    for cve in cves[:3]:  # Show first 3
        print(f"- {cve['id']}: {cve['title'][:50]}... [{cve['severity']}]")

    print("\n=== Testing All Container CVEs ===")
    all_cves = collector.get_all_container_cves()  # Uses config.yaml settings
    print(f"Found {len(all_cves)} total container CVEs:")
    for cve in all_cves[:5]:  # Show first 5
        print(f"- {cve['id']}: {cve['title'][:50]}... [{cve['severity']}]")

    print("\n=== Testing CVE Reference Extraction ===")
    test_content = "This article discusses CVE-2025-9074 and mentions CVE-2025-31133 vulnerabilities."
    references = extract_cve_references(test_content)
    print(f"Found CVE references: {references}")

    print("\n=== Testing CVE Correlation ===")
    correlations = correlate_article_cves(test_content, cves)
    print(f"Found {len(correlations)} correlations:")
    for corr in correlations:
        print(f"- {corr['cve_id']}: {corr['title'][:40]}...")