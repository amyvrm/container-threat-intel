"""
Severity Scorer for Threat Intelligence
Calculates severity levels (CRITICAL/HIGH/MEDIUM/LOW) for attacker behaviors
Based on MITRE techniques, category, confidence, CVE context, and keywords
"""

from typing import Dict, Optional, List
import logging

logger = logging.getLogger(__name__)


class SeverityScorer:
    """
    Calculate severity scores for threat behaviors.

    Severity is determined by multiple factors:
    1. MITRE technique criticality (40 points max)
    2. Environment/category (20 points max)
    3. AI confidence score (20 points max)
    4. Associated CVE severity (20 points max)
    5. Critical keywords (10 points bonus)

    Total score 0-100+ → Severity mapping:
    - 80+: CRITICAL
    - 60-79: HIGH
    - 40-59: MEDIUM
    - <40: LOW
    """

    # MITRE technique severity weights
    TECHNIQUE_SEVERITY = {
        # CRITICAL (40 points) - Immediate system compromise
        'T1611': 40,  # Escape to Host (Container Escape)
        'T1068': 40,  # Privilege Escalation
        'T1190': 40,  # Exploit Public-Facing Application
        'T1210': 40,  # Exploitation of Remote Services

        # HIGH (30 points) - Significant security impact
        'T1610': 30,  # Deploy Container
        'T1552': 30,  # Unsecured Credentials
        'T1078': 30,  # Valid Accounts
        'T1078.004': 30,  # Cloud Accounts
        'T1136': 30,  # Create Account
        'T1053': 30,  # Scheduled Task/Job (Persistence)
        'T1496': 30,  # Resource Hijacking (Cryptomining)
        'T1567': 30,  # Exfiltration Over Web Service
        'T1530': 30,  # Data from Cloud Storage

        # MEDIUM (20 points) - Moderate threat
        'T1613': 20,  # Container Discovery
        'T1021': 20,  # Remote Services
        'T1595': 20,  # Active Scanning
        'T1036': 20,  # Masquerading
        'T1562': 20,  # Impair Defenses
        'T1059': 20,  # Command and Scripting

        # LOW (10 points) - Reconnaissance/low impact
        'T1087': 10,  # Account Discovery
        'T1083': 10,  # File and Directory Discovery
        'T1046': 10,  # Network Service Scanning
    }

    # Category severity weights
    CATEGORY_WEIGHTS = {
        'container': 20,    # High priority
        'kubernetes': 20,   # High priority
        'cloud': 15,        # Medium-high priority
        'host': 15,         # Medium-high priority
        'network': 10,      # Medium priority
        'unknown': 0,       # No bonus
    }

    # Tactic severity modifiers
    TACTIC_MODIFIERS = {
        'Initial Access': 1.2,      # 20% boost
        'Execution': 1.2,            # 20% boost
        'Privilege Escalation': 1.3, # 30% boost (very critical)
        'Defense Evasion': 1.1,      # 10% boost
        'Credential Access': 1.2,    # 20% boost
        'Persistence': 1.15,         # 15% boost
        'Lateral Movement': 1.1,     # 10% boost
        'Collection': 1.05,          # 5% boost
        'Exfiltration': 1.2,         # 20% boost
        'Impact': 1.25,              # 25% boost (data destruction, etc.)
        'Discovery': 0.9,            # 10% reduction (recon)
        'Reconnaissance': 0.8,       # 20% reduction (passive)
    }

    # Critical keywords for severity boost
    CRITICAL_KEYWORDS = [
        # Zero-days and exploits
        'zero-day', '0-day', 'zero day',
        'exploit available', 'public exploit', 'poc available',
        'actively exploited', 'in the wild',

        # Remote execution
        'remote code execution', 'rce', 'remote execution',
        'arbitrary code execution', 'code execution',

        # Critical vulnerabilities
        'critical vulnerability', 'critical flaw',
        'authentication bypass', 'auth bypass',
        'unauthenticated', 'no authentication',

        # Container escapes
        'container escape', 'breakout', 'escape to host',
        'kernel exploit', 'kernel vulnerability',

        # Ransomware/destructive
        'ransomware', 'data encryption', 'wiper',
        'destructive', 'data destruction',

        # Supply chain
        'supply chain', 'software supply chain',
        'dependency confusion', 'typosquatting',

        # Wide impact
        'widespread', 'mass exploitation', 'actively scanning',
        'botnet', 'worm', 'self-propagating',
    ]

    # High-severity keywords (medium boost)
    HIGH_KEYWORDS = [
        'privilege escalation', 'root access', 'admin access',
        'credential theft', 'password dumping', 'token theft',
        'lateral movement', 'network propagation',
        'data exfiltration', 'sensitive data',
        'cryptomining', 'cryptocurrency', 'bitcoin',
        'backdoor', 'webshell', 'reverse shell',
        'persistence mechanism', 'scheduled task',
    ]

    def __init__(self):
        """Initialize severity scorer."""
        logger.info("✅ Severity scorer initialized")

    def score_behavior(self,
                      behavior_text: str,
                      category: str = 'unknown',
                      confidence: float = 0.0,
                      mitre_technique: Optional[str] = None,
                      mitre_tactic: Optional[str] = None,
                      cve_context: Optional[Dict] = None) -> tuple[str, float]:
        """
        Calculate severity score for a behavior.

        Args:
            behavior_text: Description of the behavior
            category: Behavior category (container, kubernetes, etc.)
            confidence: AI confidence score (0.0-1.0)
            mitre_technique: MITRE ATT&CK technique (e.g., "T1611")
            mitre_tactic: MITRE tactic (e.g., "Privilege Escalation")
            cve_context: Optional dict with CVE info (cvss_score, severity)

        Returns:
            Tuple of (severity_level, score) where severity is LOW/MEDIUM/HIGH/CRITICAL
        """
        score = 0.0
        details = []

        # Factor 1: MITRE technique criticality (0-40 points)
        if mitre_technique:
            technique_score = self.TECHNIQUE_SEVERITY.get(mitre_technique, 15)  # Default 15
            score += technique_score
            details.append(f"MITRE {mitre_technique}: +{technique_score}")
        else:
            # No MITRE mapping - default medium score
            score += 15
            details.append("No MITRE: +15")

        # Factor 2: Environment/category (0-20 points)
        category_score = self.CATEGORY_WEIGHTS.get(category, 0)
        score += category_score
        if category_score > 0:
            details.append(f"Category '{category}': +{category_score}")

        # Factor 3: AI confidence (0-20 points)
        confidence_score = confidence * 20
        score += confidence_score
        details.append(f"Confidence {confidence:.2f}: +{confidence_score:.1f}")

        # Factor 4: CVE context (0-20 points)
        if cve_context:
            cvss_score = cve_context.get('cvss_score', 0)
            cve_severity = cve_context.get('severity', '')

            if cvss_score >= 9.0 or cve_severity == 'CRITICAL':
                cve_score = 20
            elif cvss_score >= 7.0 or cve_severity == 'HIGH':
                cve_score = 15
            elif cvss_score >= 4.0 or cve_severity == 'MEDIUM':
                cve_score = 10
            else:
                cve_score = 5

            score += cve_score
            details.append(f"CVE CVSS {cvss_score}: +{cve_score}")

        # Factor 5: Critical keywords bonus (0-10 points)
        behavior_lower = behavior_text.lower()

        critical_keyword_count = sum(
            1 for keyword in self.CRITICAL_KEYWORDS
            if keyword in behavior_lower
        )

        high_keyword_count = sum(
            1 for keyword in self.HIGH_KEYWORDS
            if keyword in behavior_lower
        )

        keyword_bonus = min(critical_keyword_count * 5 + high_keyword_count * 2, 10)
        if keyword_bonus > 0:
            score += keyword_bonus
            details.append(f"Keywords: +{keyword_bonus}")

        # Apply tactic modifier (multiplier)
        if mitre_tactic:
            modifier = self.TACTIC_MODIFIERS.get(mitre_tactic, 1.0)
            if modifier != 1.0:
                old_score = score
                score *= modifier
                details.append(f"Tactic '{mitre_tactic}' x{modifier}: {old_score:.1f} → {score:.1f}")

        # Determine severity level
        if score >= 80:
            severity = 'CRITICAL'
        elif score >= 60:
            severity = 'HIGH'
        elif score >= 40:
            severity = 'MEDIUM'
        else:
            severity = 'LOW'

        logger.info(
            f"✅ Scored behavior: {severity} (score: {score:.1f}) - "
            f"{behavior_text[:50]}..."
        )
        logger.debug(f"   Score breakdown: {' | '.join(details)}")

        return severity, score

    def score_multiple_behaviors(self, behaviors: List[Dict]) -> List[Dict]:
        """
        Score multiple behaviors at once.

        Args:
            behaviors: List of behavior dicts with required fields

        Returns:
            List of behaviors with added 'severity' and 'severity_score'
        """
        scored_behaviors = []

        for behavior in behaviors:
            severity, score = self.score_behavior(
                behavior_text=behavior.get('behavior_text', ''),
                category=behavior.get('category', 'unknown'),
                confidence=behavior.get('confidence', 0.0),
                mitre_technique=behavior.get('mitre_technique'),
                mitre_tactic=behavior.get('mitre_tactic'),
                cve_context=behavior.get('cve_context')
            )

            behavior['severity'] = severity
            behavior['severity_score'] = score
            scored_behaviors.append(behavior)

        return scored_behaviors

    def generate_severity_report(self, behaviors: List[Dict]) -> Dict:
        """
        Generate severity distribution report.

        Args:
            behaviors: List of scored behaviors

        Returns:
            Dict with severity statistics
        """
        severity_counts = {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0}
        total_score = 0

        for behavior in behaviors:
            severity = behavior.get('severity', 'MEDIUM')
            severity_counts[severity] = severity_counts.get(severity, 0) + 1
            total_score += behavior.get('severity_score', 0)

        avg_score = total_score / len(behaviors) if behaviors else 0

        return {
            'total_behaviors': len(behaviors),
            'critical_count': severity_counts['CRITICAL'],
            'high_count': severity_counts['HIGH'],
            'medium_count': severity_counts['MEDIUM'],
            'low_count': severity_counts['LOW'],
            'average_score': avg_score,
            'severity_distribution': severity_counts
        }


def score_behaviors_in_database(db, dry_run: bool = False) -> Dict:
    """
    Score all behaviors in database.

    Args:
        db: ThreatIntelDB instance
        dry_run: If True, don't update database (just report)

    Returns:
        Dict with scoring statistics
    """
    logger.info("🎯 Starting severity scoring for database behaviors...")

    # Get all behaviors with MITRE mappings
    behaviors = db.get_behaviors_enhanced(limit=1000)

    if not behaviors:
        logger.warning("⚠️  No behaviors found in database")
        return {'total_behaviors': 0}

    # Score behaviors
    scorer = SeverityScorer()
    scored_behaviors = scorer.score_multiple_behaviors(behaviors)

    # Update database
    updated_count = 0
    severity_changes = {'upgraded': 0, 'downgraded': 0, 'unchanged': 0}

    for behavior in scored_behaviors:
        old_severity = behavior.get('severity_original', 'MEDIUM')
        new_severity = behavior['severity']

        # Track changes
        severity_order = {'LOW': 1, 'MEDIUM': 2, 'HIGH': 3, 'CRITICAL': 4}
        if severity_order.get(new_severity, 0) > severity_order.get(old_severity, 0):
            severity_changes['upgraded'] += 1
        elif severity_order.get(new_severity, 0) < severity_order.get(old_severity, 0):
            severity_changes['downgraded'] += 1
        else:
            severity_changes['unchanged'] += 1

        if not dry_run:
            db.update_behavior_severity(
                behavior_id=behavior['id'],
                severity=new_severity,
                confidence=behavior.get('confidence', 0.0)
            )
            updated_count += 1

    # Generate report
    report = scorer.generate_severity_report(scored_behaviors)
    report['updated_in_db'] = updated_count if not dry_run else 0
    report['severity_changes'] = severity_changes
    report['dry_run'] = dry_run

    logger.info(f"✅ Severity scoring complete")
    logger.info(f"   CRITICAL: {report['critical_count']}")
    logger.info(f"   HIGH: {report['high_count']}")
    logger.info(f"   MEDIUM: {report['medium_count']}")
    logger.info(f"   LOW: {report['low_count']}")
    logger.info(f"   Average score: {report['average_score']:.1f}")

    return report


if __name__ == "__main__":
    """Test severity scorer with database behaviors."""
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
    print("Severity Scorer - Test Run")
    print("=" * 70)

    try:
        db = ThreatIntelDB()

        # Run scoring (dry run first)
        print("\n🧪 Dry run (no database updates):")
        report = score_behaviors_in_database(db, dry_run=True)

        print(f"\n📊 Severity Report:")
        print(f"   Total behaviors: {report['total_behaviors']}")
        print(f"   CRITICAL: {report['critical_count']}")
        print(f"   HIGH: {report['high_count']}")
        print(f"   MEDIUM: {report['medium_count']}")
        print(f"   LOW: {report['low_count']}")
        print(f"   Average score: {report['average_score']:.1f}")
        print(f"\n   Severity changes:")
        print(f"   ↑ Upgraded: {report['severity_changes']['upgraded']}")
        print(f"   ↓ Downgraded: {report['severity_changes']['downgraded']}")
        print(f"   = Unchanged: {report['severity_changes']['unchanged']}")

        # Ask to proceed
        print("\n" + "=" * 70)
        response = input("Proceed with database update? (yes/no): ")

        if response.lower() in ['yes', 'y']:
            print("\n💾 Updating database...")
            report = score_behaviors_in_database(db, dry_run=False)
            print(f"✅ Updated {report['updated_in_db']} behaviors in database")
        else:
            print("❌ Database update cancelled")

        db.close()

    except Exception as e:
        print(f"\n❌ Error: {e}")
        import traceback
        traceback.print_exc()
