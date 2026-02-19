"""
MITRE ATT&CK Mapper for Container Security
Maps attacker behaviors to MITRE ATT&CK techniques and tactics
Focus on container, Kubernetes, and cloud-native attack patterns
"""

import re
from typing import Dict, List, Optional, Tuple
import logging

logger = logging.getLogger(__name__)


class MITREMapper:
    """
    Maps threat behaviors to MITRE ATT&CK framework.

    Focuses on container security techniques including:
    - T1611: Escape to Host (Container Escape)
    - T1068: Exploitation for Privilege Escalation
    - T1610: Deploy Container
    - T1613: Container and Resource Discovery
    """

    # Container-specific MITRE ATT&CK techniques
    CONTAINER_TECHNIQUES = {
        'T1611': {
            'name': 'Escape to Host',
            'tactic': 'Privilege Escalation',
            'keywords': [
                'container escape', 'breakout', 'escape to host',
                'privileged container', 'host mount', 'namespace escape',
                'cgroup escape', 'docker socket', 'runC', 'containerd',
                'proc filesystem', '/proc/self', 'mount syscall',
                'unshare', 'nsenter', 'chroot escape'
            ]
        },
        'T1068': {
            'name': 'Exploitation for Privilege Escalation',
            'tactic': 'Privilege Escalation',
            'keywords': [
                'privilege escalation', 'escalate privileges', 'root access',
                'sudo exploit', 'setuid', 'capabilities', 'cap_sys_admin',
                'service account', 'rbac bypass', 'elevation of privilege',
                'administrator group', 'add user', 'user creation',
                'service configuration', 'registry key', 'service replace'
            ]
        },
        'T1610': {
            'name': 'Deploy Container',
            'tactic': 'Execution',
            'keywords': [
                'deploy container', 'malicious container', 'backdoor container',
                'rogue pod', 'unauthorized deployment', 'pod creation',
                'container deployment', 'image pull', 'docker run',
                'kubectl apply', 'helm install'
            ]
        },
        'T1613': {
            'name': 'Container and Resource Discovery',
            'tactic': 'Discovery',
            'keywords': [
                'container discovery', 'enumerate containers', 'list pods',
                'kubectl get', 'docker ps', 'container enumeration',
                'resource discovery', 'cluster enumeration', 'namespace discovery',
                'service discovery', 'api server query'
            ]
        },
        'T1552': {
            'name': 'Unsecured Credentials',
            'tactic': 'Credential Access',
            'keywords': [
                'credential access', 'exposed secrets', 'api keys',
                'service account token', 'kubernetes secrets', 'docker secrets',
                'environment variables', 'plaintext credentials', 'password file',
                'config file', '.env file', 'credentials.json',
                'bearer token', 'jwt token', 'access token'
            ]
        },
        'T1078': {
            'name': 'Valid Accounts',
            'tactic': 'Initial Access',
            'keywords': [
                'compromised account', 'stolen credentials', 'valid account',
                'cloud account', 'service account abuse', 'legitimate credentials',
                'account takeover', 'credential reuse', 'default credentials',
                'weak password', 'brute force'
            ]
        },
        'T1190': {
            'name': 'Exploit Public-Facing Application',
            'tactic': 'Initial Access',
            'keywords': [
                'web application exploit', 'api exploit', 'ingress exploit',
                'exposed service', 'public endpoint', 'vulnerable application',
                'sql injection', 'remote code execution', 'rce',
                'web shell', 'command injection', 'deserialization'
            ]
        },
        'T1053': {
            'name': 'Scheduled Task/Job',
            'tactic': 'Persistence',
            'keywords': [
                'cronjob', 'scheduled task', 'cron', 'kubernetes cronjob',
                'periodic execution', 'scheduled pod', 'daemonset',
                'job scheduling', 'persistent job', 'init container'
            ]
        },
        'T1021': {
            'name': 'Remote Services',
            'tactic': 'Lateral Movement',
            'keywords': [
                'lateral movement', 'pod to pod', 'service mesh',
                'kubectl exec', 'docker exec', 'remote shell',
                'ssh to pod', 'internal communication', 'east-west traffic',
                'cluster access', 'api server access'
            ]
        },
        'T1567': {
            'name': 'Exfiltration Over Web Service',
            'tactic': 'Exfiltration',
            'keywords': [
                'data exfiltration', 'cloud storage upload', 's3 upload',
                'download data', 'external transfer', 'data egress',
                'cloud backup', 'blob storage', 'object storage',
                'http post', 'dns exfiltration'
            ]
        },
        'T1496': {
            'name': 'Resource Hijacking',
            'tactic': 'Impact',
            'keywords': [
                'cryptomining', 'resource abuse', 'cpu hijacking',
                'cryptocurrency mining', 'bitcoin mining', 'monero',
                'unauthorized workload', 'compute abuse', 'gpu mining'
            ]
        },
        'T1531': {
            'name': 'Account Access Removal',
            'tactic': 'Impact',
            'keywords': [
                'delete user', 'remove access', 'revoke credentials',
                'disable account', 'rbac removal', 'service account deletion',
                'access denial', 'lock out'
            ]
        },
        'T1562': {
            'name': 'Impair Defenses',
            'tactic': 'Defense Evasion',
            'keywords': [
                'disable security', 'bypass detection', 'evade monitoring',
                'falco bypass', 'logging disabled', 'audit log',
                'security tool', 'detection evasion', 'anti-forensics',
                'clear logs', 'delete logs', 'seccomp bypass',
                'apparmor bypass', 'selinux bypass'
            ]
        },
        'T1036': {
            'name': 'Masquerading',
            'tactic': 'Defense Evasion',
            'keywords': [
                'masquerade', 'impersonate', 'fake process',
                'legitimate image', 'typosquatting', 'similar name',
                'disguised container', 'mimic service', 'renamed binary'
            ]
        },
        'T1595': {
            'name': 'Active Scanning',
            'tactic': 'Reconnaissance',
            'keywords': [
                'port scan', 'network scan', 'vulnerability scan',
                'reconnaissance', 'enumeration', 'nmap', 'masscan',
                'service fingerprint', 'banner grab', 'probe'
            ]
        },
    }

    # Cloud-specific techniques
    CLOUD_TECHNIQUES = {
        'T1078.004': {
            'name': 'Valid Accounts: Cloud Accounts',
            'tactic': 'Initial Access',
            'keywords': [
                'cloud account', 'aws account', 'azure account', 'gcp account',
                'cloud credential', 'iam role', 'service principal',
                'managed identity', 'cloud identity'
            ]
        },
        'T1530': {
            'name': 'Data from Cloud Storage Object',
            'tactic': 'Collection',
            'keywords': [
                'cloud storage', 's3 bucket', 'blob storage', 'gcs bucket',
                'object storage', 'storage account', 'bucket access',
                'download from cloud', 'cloud data access'
            ]
        },
        'T1537': {
            'name': 'Transfer Data to Cloud Account',
            'tactic': 'Exfiltration',
            'keywords': [
                'transfer to cloud', 'upload to s3', 'copy to blob',
                'cloud backup', 'cloud sync', 'cloud upload'
            ]
        },
    }

    # Host-level techniques
    HOST_TECHNIQUES = {
        'T1059': {
            'name': 'Command and Scripting Interpreter',
            'tactic': 'Execution',
            'keywords': [
                'bash', 'shell script', 'python script', 'powershell',
                'command execution', 'script execution', 'interpreter',
                'exec command', 'run script'
            ]
        },
        'T1136': {
            'name': 'Create Account',
            'tactic': 'Persistence',
            'keywords': [
                'create user', 'add user', 'new account', 'user creation',
                'useradd', 'net user add', 'administrator group',
                'sudo user', 'privileged user'
            ]
        },
    }

    def __init__(self):
        """Initialize MITRE mapper with all techniques."""
        # Combine all technique mappings
        self.techniques = {
            **self.CONTAINER_TECHNIQUES,
            **self.CLOUD_TECHNIQUES,
            **self.HOST_TECHNIQUES
        }
        logger.info(f"✅ MITRE mapper initialized with {len(self.techniques)} techniques")

    def map_behavior(self, behavior_text: str, category: str = None) -> Optional[Tuple[str, str, str]]:
        """
        Map behavior text to MITRE ATT&CK technique.

        Args:
            behavior_text: Description of attacker behavior
            category: Behavior category (container, kubernetes, host, cloud)

        Returns:
            Tuple of (technique_id, technique_name, tactic) or None if no match
        """
        behavior_lower = behavior_text.lower()

        # Score each technique based on keyword matches
        scores = {}
        for technique_id, technique_data in self.techniques.items():
            score = 0
            matched_keywords = []

            for keyword in technique_data['keywords']:
                if keyword in behavior_lower:
                    score += 1
                    matched_keywords.append(keyword)

            # Bonus score for category match
            if category:
                if category == 'container' and technique_id.startswith('T161'):
                    score += 2  # Boost container-specific techniques
                elif category == 'cloud' and 'Cloud' in technique_data['name']:
                    score += 2
                elif category == 'host' and technique_id in self.HOST_TECHNIQUES:
                    score += 2

            if score > 0:
                scores[technique_id] = {
                    'score': score,
                    'matched_keywords': matched_keywords,
                    'technique': technique_data
                }

        # Return the highest scoring technique
        if scores:
            best_match = max(scores.items(), key=lambda x: x[1]['score'])
            technique_id = best_match[0]
            technique_data = best_match[1]['technique']

            logger.info(
                f"✅ Mapped behavior to {technique_id} ({technique_data['name']}) "
                f"with score {best_match[1]['score']} "
                f"(keywords: {', '.join(best_match[1]['matched_keywords'][:3])})"
            )

            return (
                technique_id,
                technique_data['name'],
                technique_data['tactic']
            )

        logger.warning(f"⚠️  No MITRE technique match found for: {behavior_text[:50]}...")
        return None

    def map_multiple_behaviors(self, behaviors: List[Dict]) -> List[Dict]:
        """
        Map multiple behaviors at once.

        Args:
            behaviors: List of behavior dicts with 'behavior_text' and 'category'

        Returns:
            List of behaviors with added 'mitre_technique', 'mitre_technique_name', 'mitre_tactic'
        """
        mapped_behaviors = []

        for behavior in behaviors:
            behavior_text = behavior.get('behavior_text', '')
            category = behavior.get('category', '')

            result = self.map_behavior(behavior_text, category)

            if result:
                technique_id, technique_name, tactic = result
                behavior['mitre_technique'] = technique_id
                behavior['mitre_technique_name'] = technique_name
                behavior['mitre_tactic'] = tactic
            else:
                behavior['mitre_technique'] = None
                behavior['mitre_technique_name'] = None
                behavior['mitre_tactic'] = None

            mapped_behaviors.append(behavior)

        return mapped_behaviors

    def get_technique_info(self, technique_id: str) -> Optional[Dict]:
        """
        Get detailed information about a MITRE technique.

        Args:
            technique_id: MITRE technique ID (e.g., "T1611")

        Returns:
            Dict with technique details or None
        """
        return self.techniques.get(technique_id)

    def get_techniques_by_tactic(self, tactic: str) -> List[Dict]:
        """
        Get all techniques for a specific tactic.

        Args:
            tactic: MITRE tactic name (e.g., "Privilege Escalation")

        Returns:
            List of technique dicts
        """
        techniques = []
        for technique_id, technique_data in self.techniques.items():
            if technique_data['tactic'] == tactic:
                techniques.append({
                    'id': technique_id,
                    **technique_data
                })
        return techniques

    def get_container_techniques(self) -> List[Dict]:
        """Get all container-specific techniques."""
        return [
            {'id': tid, **tdata}
            for tid, tdata in self.CONTAINER_TECHNIQUES.items()
        ]

    def get_all_tactics(self) -> List[str]:
        """Get unique list of all tactics."""
        tactics = set()
        for technique_data in self.techniques.values():
            tactics.add(technique_data['tactic'])
        return sorted(list(tactics))

    def generate_coverage_report(self, behaviors: List[Dict]) -> Dict:
        """
        Generate MITRE ATT&CK coverage report.

        Args:
            behaviors: List of mapped behaviors

        Returns:
            Dict with coverage statistics
        """
        mapped_count = sum(1 for b in behaviors if b.get('mitre_technique'))
        unmapped_count = len(behaviors) - mapped_count

        # Count unique techniques
        techniques_used = set()
        tactics_used = set()

        for behavior in behaviors:
            if behavior.get('mitre_technique'):
                techniques_used.add(behavior['mitre_technique'])
                if behavior.get('mitre_tactic'):
                    tactics_used.add(behavior['mitre_tactic'])

        return {
            'total_behaviors': len(behaviors),
            'mapped_behaviors': mapped_count,
            'unmapped_behaviors': unmapped_count,
            'mapping_rate': mapped_count / len(behaviors) if behaviors else 0,
            'unique_techniques': len(techniques_used),
            'unique_tactics': len(tactics_used),
            'techniques_used': sorted(list(techniques_used)),
            'tactics_used': sorted(list(tactics_used))
        }


def map_behaviors_in_database(db, dry_run: bool = False) -> Dict:
    """
    Map all behaviors in database to MITRE ATT&CK techniques.

    Args:
        db: ThreatIntelDB instance
        dry_run: If True, don't update database (just report)

    Returns:
        Dict with mapping statistics
    """
    logger.info("🔍 Starting MITRE ATT&CK mapping for database behaviors...")

    # Get all behaviors
    behaviors = db.get_behaviors_enhanced(limit=1000)

    if not behaviors:
        logger.warning("⚠️  No behaviors found in database")
        return {'total_behaviors': 0}

    # Map behaviors
    mapper = MITREMapper()
    mapped_behaviors = mapper.map_multiple_behaviors(behaviors)

    # Update database
    updated_count = 0
    for behavior in mapped_behaviors:
        if behavior.get('mitre_technique') and not dry_run:
            db.update_behavior_mitre(
                behavior_id=behavior['id'],
                technique=behavior['mitre_technique'],
                tactic=behavior['mitre_tactic']
            )
            updated_count += 1

    # Generate report
    report = mapper.generate_coverage_report(mapped_behaviors)
    report['updated_in_db'] = updated_count if not dry_run else 0
    report['dry_run'] = dry_run

    logger.info(f"✅ MITRE mapping complete: {report['mapped_behaviors']}/{report['total_behaviors']} behaviors mapped")
    logger.info(f"   Unique techniques: {report['unique_techniques']}")
    logger.info(f"   Unique tactics: {report['unique_tactics']}")

    return report


if __name__ == "__main__":
    """Test MITRE mapper with sample behaviors."""
    import sys
    import os
    sys.path.insert(0, os.path.dirname(__file__))
    from database import ThreatIntelDB

    # Setup logging
    logging.basicConfig(
        level=logging.INFO,
        format='%(levelname)s:%(name)s:%(message)s'
    )

    # Test with database
    print("=" * 70)
    print("MITRE ATT&CK Mapper - Test Run")
    print("=" * 70)

    try:
        db = ThreatIntelDB()

        # Run mapping (dry run first)
        print("\n🧪 Dry run (no database updates):")
        report = map_behaviors_in_database(db, dry_run=True)

        print(f"\n📊 Mapping Report:")
        print(f"   Total behaviors: {report['total_behaviors']}")
        print(f"   Mapped: {report['mapped_behaviors']}")
        print(f"   Unmapped: {report['unmapped_behaviors']}")
        print(f"   Mapping rate: {report['mapping_rate']:.1%}")
        print(f"   Unique techniques: {report['unique_techniques']}")
        print(f"   Techniques used: {', '.join(report['techniques_used'])}")
        print(f"   Tactics covered: {', '.join(report['tactics_used'])}")

        # Ask to proceed
        print("\n" + "=" * 70)
        response = input("Proceed with database update? (yes/no): ")

        if response.lower() in ['yes', 'y']:
            print("\n💾 Updating database...")
            report = map_behaviors_in_database(db, dry_run=False)
            print(f"✅ Updated {report['updated_in_db']} behaviors in database")
        else:
            print("❌ Database update cancelled")

        db.close()

    except Exception as e:
        print(f"\n❌ Error: {e}")
        import traceback
        traceback.print_exc()
