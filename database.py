"""
Enhanced Threat Intelligence Database Layer
Migrated from SQLite to PostgreSQL with connection pooling and MITRE ATT&CK support
"""

from psycopg2.pool import SimpleConnectionPool
from psycopg2.extras import RealDictCursor
import hashlib
import json
import os
from datetime import datetime
from contextlib import contextmanager
from typing import List, Dict, Optional, Tuple, Any
import logging

# Setup logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class ThreatIntelDB:
    """
    Enhanced database layer for threat intelligence platform.

    Features:
    - PostgreSQL with connection pooling for concurrent access
    - MITRE ATT&CK mapping (technique, tactic)
    - Severity scoring (LOW, MEDIUM, HIGH, CRITICAL)
    - Confidence tracking (0.0-1.0)
    - Attack surface monitoring
    - CVE tracking with container focus
    - Threat event streaming support
    """

    def __init__(self, db_url: Optional[str] = None, min_conn: int = 1, max_conn: int = 10):
        """
        Initialize database connection pool.

        Args:
            db_url: PostgreSQL connection string (default: from env var DATABASE_URL)
            min_conn: Minimum connections in pool
            max_conn: Maximum connections in pool
        """
        # Get database URL from environment or parameter
        self.db_url = db_url or os.getenv(
            'DATABASE_URL',
            'postgresql://postgres:threat_intel_password@localhost:5432/threat_intel'
        )

        try:
            # Create connection pool
            self.pool = SimpleConnectionPool(
                minconn=min_conn,
                maxconn=max_conn,
                dsn=self.db_url
            )
            logger.info(f"✅ Database connection pool created (min={min_conn}, max={max_conn})")

            # Test connection
            with self._get_connection() as conn:
                with conn.cursor() as cursor:
                    cursor.execute("SELECT version();")
                    version = cursor.fetchone()[0]
                    logger.info(f"✅ Connected to PostgreSQL: {version.split(',')[0]}")

        except Exception as e:
            logger.error(f"❌ Failed to initialize database: {e}")
            raise

    @contextmanager
    def _get_connection(self):
        """
        Context manager for database connections.
        Automatically returns connection to pool on exit.
        """
        conn = self.pool.getconn()
        try:
            yield conn
            conn.commit()
        except Exception as e:
            conn.rollback()
            logger.error(f"Database error: {e}")
            raise
        finally:
            self.pool.putconn(conn)

    def create_tables(self):
        """
        Create tables if they don't exist.
        Note: In production, use migrations/schema.sql instead.
        This method is kept for backward compatibility.
        """
        logger.info("⚠️  Tables should be created via migrations/schema.sql")
        logger.info("   Database schema is already initialized in PostgreSQL")
        pass

    # ========================================================================
    # ARTICLES - Core Intelligence Sources
    # ========================================================================

    def article_exists(self, url: str) -> bool:
        """Check if article exists by URL hash."""
        url_hash = hashlib.md5(url.encode()).hexdigest()

        with self._get_connection() as conn:
            with conn.cursor() as cursor:
                cursor.execute(
                    "SELECT 1 FROM articles WHERE url_hash = %s",
                    (url_hash,)
                )
                return cursor.fetchone() is not None

    def save_article(self, title: str, url: str, content: str, behaviors: List[Dict],
                    source_tier: int = 1, source_name: str = 'unknown') -> int:
        """
        Save article with behaviors (backward compatible + enhanced).

        Args:
            title: Article title
            url: Article URL
            content: Article content
            behaviors: List of behavior dicts
            source_tier: Priority tier (1-4, default 1)
            source_name: Source attribution (e.g., "Unit42", "Sysdig")

        Returns:
            article_id: ID of saved article
        """
        url_hash = hashlib.md5(url.encode()).hexdigest()

        with self._get_connection() as conn:
            with conn.cursor() as cursor:
                # Insert article (ignore if duplicate)
                cursor.execute("""
                    INSERT INTO articles (url_hash, title, url, content, source_tier, source_name)
                    VALUES (%s, %s, %s, %s, %s, %s)
                    ON CONFLICT (url_hash) DO NOTHING
                    RETURNING id
                """, (url_hash, title, url, content[:10000], source_tier, source_name))

                result = cursor.fetchone()

                # Get article_id (either newly inserted or existing)
                if result:
                    article_id = result[0]
                else:
                    cursor.execute(
                        "SELECT id FROM articles WHERE url_hash = %s",
                        (url_hash,)
                    )
                    article_id = cursor.fetchone()[0]

                # Save behaviors with enhanced fields and URL tracking
                for behavior in behaviors:
                    self._save_behavior(cursor, article_id, behavior, article_url=url)

                logger.info(f"✅ Saved article {article_id}: {title[:50]}... ({len(behaviors)} behaviors)")
                return article_id

    def _save_behavior(self, cursor, article_id: int, behavior: Dict, article_url: str = None):
        """
        Internal method to save a single behavior.
        Handles both old and new behavior formats.

        Args:
            cursor: Database cursor
            article_id: Foreign key to articles table
            behavior: Behavior dict with extracted data
            article_url: URL of source article (for source_url field)
        """
        # Extract behavior text (multiple possible keys for backward compatibility)
        behavior_text = (
            behavior.get('behavior') or
            behavior.get('description') or
            behavior.get('action', 'unknown')
        )

        # Extract category/environment
        category = (
            behavior.get('category') or
            behavior.get('environment', 'unknown')
        ).lower()

        # Normalize category to valid values
        valid_categories = ['container', 'kubernetes', 'host', 'cloud', 'network']
        if category not in valid_categories:
            category = 'unknown'

        # Extract enhanced fields (with defaults)
        confidence = float(behavior.get('confidence', 0.0))
        mitre_technique = behavior.get('mitre_technique')
        mitre_tactic = behavior.get('mitre_tactic')
        severity = behavior.get('severity', 'MEDIUM').upper()

        # NEW: URL tracking fields
        source_url = article_url  # Use provided article URL
        source_type = 'blog_article'  # Default for blog articles

        # NEW: IOC extraction fields
        iocs = behavior.get('iocs', [])  # List of indicators
        cves = behavior.get('cves', [])  # List of CVE IDs

        # Insert behavior with URL tracking and IOCs
        cursor.execute("""
            INSERT INTO behaviors
            (article_id, behavior_text, category, confidence,
             mitre_technique, mitre_tactic, severity,
             source_url, source_type, iocs, cves)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        """, (article_id, behavior_text, category, confidence,
              mitre_technique, mitre_tactic, severity,
              source_url, source_type, iocs, cves))

    def get_recent_articles(self, limit: int = 10) -> List[Tuple]:
        """Get recent articles (backward compatible)."""
        with self._get_connection() as conn:
            with conn.cursor() as cursor:
                cursor.execute("""
                    SELECT id, title, url, fetched_at
                    FROM articles
                    ORDER BY fetched_at DESC
                    LIMIT %s
                """, (limit,))
                return cursor.fetchall()

    # ========================================================================
    # BEHAVIORS - Attacker TTPs with MITRE Mapping
    # ========================================================================

    def get_behaviors_for_article(self, article_id: int) -> List[Tuple]:
        """Get behaviors for specific article (backward compatible)."""
        with self._get_connection() as conn:
            with conn.cursor() as cursor:
                cursor.execute("""
                    SELECT behavior_text, category, extracted_at
                    FROM behaviors
                    WHERE article_id = %s
                """, (article_id,))
                return cursor.fetchall()

    def get_all_behaviors(self) -> List[Tuple]:
        """Get all behaviors with article info (backward compatible)."""
        with self._get_connection() as conn:
            with conn.cursor() as cursor:
                cursor.execute("""
                    SELECT b.behavior_text, b.category, b.extracted_at, a.title, a.url
                    FROM behaviors b
                    JOIN articles a ON b.article_id = a.id
                    ORDER BY b.extracted_at DESC
                """)
                return cursor.fetchall()

    def get_behaviors_enhanced(self, limit: int = 100, offset: int = 0, category: Optional[str] = None,
                               severity: Optional[str] = None,
                               mitre_technique: Optional[str] = None) -> List[Dict]:
        """
        Get behaviors with enhanced filtering (NEW).

        Args:
            limit: Maximum number of results
            offset: Offset for pagination
            category: Filter by category (container, kubernetes, etc.)
            severity: Filter by severity (CRITICAL, HIGH, MEDIUM, LOW)
            mitre_technique: Filter by MITRE technique (e.g., "T1611")

        Returns:
            List of behavior dicts with all fields
        """
        query = """
            SELECT
                b.id, b.behavior_text, b.category, b.confidence,
                b.mitre_technique, b.mitre_tactic, b.severity,
                b.extracted_at, b.article_id,
                a.title AS article_title, a.url AS article_url
            FROM behaviors b
            JOIN articles a ON b.article_id = a.id
            WHERE 1=1
        """
        params = []

        if category:
            query += " AND b.category = %s"
            params.append(category)

        if severity:
            query += " AND b.severity = %s"
            params.append(severity)

        if mitre_technique:
            query += " AND b.mitre_technique = %s"
            params.append(mitre_technique)

        query += " ORDER BY b.extracted_at DESC LIMIT %s OFFSET %s"
        params.append(limit)
        params.append(offset)

        with self._get_connection() as conn:
            with conn.cursor(cursor_factory=RealDictCursor) as cursor:
                cursor.execute(query, params)
                return [dict(row) for row in cursor.fetchall()]

    def update_behavior_mitre(self, behavior_id: int, technique: str, tactic: str):
        """
        Update MITRE ATT&CK mapping for a behavior (NEW).

        Args:
            behavior_id: Behavior ID
            technique: MITRE technique (e.g., "T1611")
            tactic: MITRE tactic (e.g., "Privilege Escalation")
        """
        with self._get_connection() as conn:
            with conn.cursor() as cursor:
                cursor.execute("""
                    UPDATE behaviors
                    SET mitre_technique = %s, mitre_tactic = %s
                    WHERE id = %s
                """, (technique, tactic, behavior_id))
                logger.info(f"✅ Updated behavior {behavior_id} with MITRE {technique} ({tactic})")

    def update_behavior_severity(self, behavior_id: int, severity: str, confidence: Optional[float] = None):
        """
        Update severity and optionally confidence for a behavior (NEW).

        Args:
            behavior_id: Behavior ID
            severity: Severity level (LOW, MEDIUM, HIGH, CRITICAL)
            confidence: Optional confidence score (0.0-1.0)
        """
        with self._get_connection() as conn:
            with conn.cursor() as cursor:
                if confidence is not None:
                    cursor.execute("""
                        UPDATE behaviors
                        SET severity = %s, confidence = %s
                        WHERE id = %s
                    """, (severity, confidence, behavior_id))
                else:
                    cursor.execute("""
                        UPDATE behaviors
                        SET severity = %s
                        WHERE id = %s
                    """, (severity, behavior_id))
                logger.info(f"✅ Updated behavior {behavior_id} severity to {severity}")

    # ========================================================================
    # CVEs - Container Security Tracking
    # ========================================================================

    def save_cve(self, cve_id: str, title: str, description: str,
                 cvss_score: float, severity: str, published_date: datetime,
                 is_container_related: bool = False,
                 affected_components: Optional[List[str]] = None,
                 exploit_available: bool = False) -> int:
        """
        Save CVE with container security context (NEW).

        Args:
            cve_id: CVE identifier (e.g., "CVE-2025-1234")
            title: CVE title
            description: CVE description
            cvss_score: CVSS score (0.0-10.0)
            severity: Severity (LOW, MEDIUM, HIGH, CRITICAL)
            published_date: Publication date
            is_container_related: True if affects containers/K8s
            affected_components: List of affected components (e.g., ["kubernetes", "docker"])
            exploit_available: True if public exploit exists

        Returns:
            cve_id: Database ID
        """
        with self._get_connection() as conn:
            with conn.cursor() as cursor:
                cursor.execute("""
                    INSERT INTO cves
                    (cve_id, title, description, cvss_score, severity, published_date,
                     is_container_related, affected_components, exploit_available)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                    ON CONFLICT (cve_id) DO UPDATE SET
                        title = EXCLUDED.title,
                        description = EXCLUDED.description,
                        cvss_score = EXCLUDED.cvss_score,
                        severity = EXCLUDED.severity,
                        updated_at = NOW()
                    RETURNING id
                """, (cve_id, title, description, cvss_score, severity, published_date,
                      is_container_related, affected_components or [], exploit_available))

                db_id = cursor.fetchone()[0]
                logger.info(f"✅ Saved CVE {cve_id} (CVSS: {cvss_score}, Severity: {severity})")
                return db_id

    def get_cves(self, container_only: bool = False, exploitable_only: bool = False,
                 min_severity: str = 'LOW', limit: int = 100) -> List[Dict]:
        """
        Get CVEs with filtering (NEW).

        Args:
            container_only: Only container-related CVEs
            exploitable_only: Only CVEs with known exploits
            min_severity: Minimum severity (LOW, MEDIUM, HIGH, CRITICAL)
            limit: Maximum results

        Returns:
            List of CVE dicts
        """
        severity_order = {'LOW': 1, 'MEDIUM': 2, 'HIGH': 3, 'CRITICAL': 4}
        min_severity_value = severity_order.get(min_severity, 1)

        query = """
            SELECT id, cve_id, title, description, cvss_score, severity,
                   published_date, is_container_related, affected_components,
                   exploit_available, created_at
            FROM cves
            WHERE 1=1
        """
        params = []

        if container_only:
            query += " AND is_container_related = true"

        if exploitable_only:
            query += " AND exploit_available = true"

        # Filter by severity (CRITICAL=4, HIGH=3, MEDIUM=2, LOW=1)
        if min_severity in severity_order:
            query += " AND CASE severity "
            query += "WHEN 'CRITICAL' THEN 4 "
            query += "WHEN 'HIGH' THEN 3 "
            query += "WHEN 'MEDIUM' THEN 2 "
            query += "WHEN 'LOW' THEN 1 ELSE 0 END >= %s"
            params.append(min_severity_value)

        query += " ORDER BY cvss_score DESC, published_date DESC LIMIT %s"
        params.append(limit)

        with self._get_connection() as conn:
            with conn.cursor(cursor_factory=RealDictCursor) as cursor:
                cursor.execute(query, params)
                return [dict(row) for row in cursor.fetchall()]

    # ========================================================================
    # ATTACK SURFACES - Container Security Monitoring
    # ========================================================================

    def save_attack_surface(self, asset_type: str, asset_name: str,
                           exposure_type: str, risk_level: str,
                           description: Optional[str] = None,
                           metadata: Optional[Dict[str, Any]] = None) -> int:
        """
        Save attack surface finding (NEW).

        Args:
            asset_type: Type (container, pod, node, cluster, registry, image, service, ingress)
            asset_name: Asset identifier
            exposure_type: Exposure type (exposed_port, public_endpoint, misconfiguration, etc.)
            risk_level: Risk level (LOW, MEDIUM, HIGH, CRITICAL)
            description: Optional description
            metadata: Optional metadata dict

        Returns:
            attack_surface_id
        """
        with self._get_connection() as conn:
            with conn.cursor() as cursor:
                cursor.execute("""
                    INSERT INTO attack_surfaces
                    (asset_type, asset_name, exposure_type, risk_level, description, metadata)
                    VALUES (%s, %s, %s, %s, %s, %s)
                    RETURNING id
                """, (asset_type, asset_name, exposure_type, risk_level,
                      description, json.dumps(metadata or {})))

                surface_id = cursor.fetchone()[0]
                logger.info(f"✅ Saved attack surface: {asset_type}/{asset_name} (Risk: {risk_level})")
                return surface_id

    def get_attack_surfaces(self, active_only: bool = True,
                           risk_level: Optional[str] = None,
                           asset_type: Optional[str] = None) -> List[Dict]:
        """
        Get attack surfaces with filtering (NEW).

        Args:
            active_only: Only active surfaces
            risk_level: Filter by risk level
            asset_type: Filter by asset type

        Returns:
            List of attack surface dicts
        """
        query = """
            SELECT id, asset_type, asset_name, exposure_type, risk_level,
                   description, metadata, first_detected, last_seen, is_active
            FROM attack_surfaces
            WHERE 1=1
        """
        params = []

        if active_only:
            query += " AND is_active = true"

        if risk_level:
            query += " AND risk_level = %s"
            params.append(risk_level)

        if asset_type:
            query += " AND asset_type = %s"
            params.append(asset_type)

        query += " ORDER BY risk_level DESC, last_seen DESC"

        with self._get_connection() as conn:
            with conn.cursor(cursor_factory=RealDictCursor) as cursor:
                cursor.execute(query, params)
                return [dict(row) for row in cursor.fetchall()]

    def update_attack_surface_status(self, surface_id: int, is_active: bool):
        """Mark attack surface as active/inactive (NEW)."""
        with self._get_connection() as conn:
            with conn.cursor() as cursor:
                cursor.execute("""
                    UPDATE attack_surfaces
                    SET is_active = %s, last_seen = NOW()
                    WHERE id = %s
                """, (is_active, surface_id))
                logger.info(f"✅ Updated attack surface {surface_id} status to {is_active}")

    # ========================================================================
    # THREAT EVENTS - Real-time Streaming Support
    # ========================================================================

    def save_threat_event(self, event_type: str, event_data: Dict, severity: str = 'INFO') -> int:
        """
        Save threat event for real-time streaming (NEW).

        Args:
            event_type: Event type (behavior_detected, cve_published, attack_surface_changed, etc.)
            event_data: Event data dict
            severity: Event severity (INFO, LOW, MEDIUM, HIGH, CRITICAL)

        Returns:
            event_id
        """
        with self._get_connection() as conn:
            with conn.cursor() as cursor:
                cursor.execute("""
                    INSERT INTO threat_events (event_type, event_data, severity)
                    VALUES (%s, %s, %s)
                    RETURNING id
                """, (event_type, json.dumps(event_data), severity))

                event_id = cursor.fetchone()[0]
                return event_id

    def get_recent_threat_events(self, limit: int = 50,
                                event_type: Optional[str] = None,
                                severity: Optional[str] = None) -> List[Dict]:
        """
        Get recent threat events (NEW).

        Args:
            limit: Maximum results
            event_type: Filter by event type
            severity: Filter by severity

        Returns:
            List of event dicts
        """
        query = """
            SELECT id, event_type, event_data, severity, created_at
            FROM threat_events
            WHERE 1=1
        """
        params = []

        if event_type:
            query += " AND event_type = %s"
            params.append(event_type)

        if severity:
            query += " AND severity = %s"
            params.append(severity)

        query += " ORDER BY created_at DESC LIMIT %s"
        params.append(limit)

        with self._get_connection() as conn:
            with conn.cursor(cursor_factory=RealDictCursor) as cursor:
                cursor.execute(query, params)
                return [dict(row) for row in cursor.fetchall()]

    # ========================================================================
    # STATISTICS & DASHBOARD
    # ========================================================================

    def get_stats(self) -> Dict:
        """
        Get database statistics (enhanced, backward compatible).

        Returns:
            Stats dict with counts by category, severity, etc.
        """
        with self._get_connection() as conn:
            with conn.cursor(cursor_factory=RealDictCursor) as cursor:
                # Use the pre-built dashboard_stats view
                cursor.execute("SELECT * FROM dashboard_stats")
                stats = dict(cursor.fetchone())

                # Add category breakdown (backward compatible)
                cursor.execute("""
                    SELECT category, COUNT(*) as count
                    FROM behaviors
                    GROUP BY category
                """)
                stats['by_category'] = {row['category']: row['count'] for row in cursor.fetchall()}

                # Add severity breakdown (new)
                cursor.execute("""
                    SELECT severity, COUNT(*) as count
                    FROM behaviors
                    GROUP BY severity
                """)
                stats['by_severity'] = {row['severity']: row['count'] for row in cursor.fetchall()}

                return stats

    def get_dashboard_summary(self) -> Dict:
        """
        Get comprehensive dashboard summary (NEW).

        Returns:
            Dict with all dashboard metrics
        """
        with self._get_connection() as conn:
            with conn.cursor(cursor_factory=RealDictCursor) as cursor:
                # Get main stats from view
                cursor.execute("SELECT * FROM dashboard_stats")
                summary = dict(cursor.fetchone())

                # Add recent activity counts
                cursor.execute("""
                    SELECT COUNT(*) as count
                    FROM behaviors
                    WHERE extracted_at > NOW() - INTERVAL '24 hours'
                """)
                summary['behaviors_last_24h'] = cursor.fetchone()['count']

                cursor.execute("""
                    SELECT COUNT(*) as count
                    FROM cves
                    WHERE created_at > NOW() - INTERVAL '24 hours'
                """)
                summary['cves_last_24h'] = cursor.fetchone()['count']

                return summary

    def get_container_cve_stats(self) -> Dict:
        """
        Get statistics on container-related CVEs (NEW - for Trivy integration).

        Returns:
            Dict with container CVE statistics
        """
        with self._get_connection() as conn:
            with conn.cursor(cursor_factory=RealDictCursor) as cursor:
                stats = {}

                # Total container CVEs
                cursor.execute("""
                    SELECT COUNT(*) as count
                    FROM cves
                    WHERE is_container_related = TRUE
                """)
                stats['total_container_cves'] = cursor.fetchone()['count']

                # Severity breakdown
                cursor.execute("""
                    SELECT severity, COUNT(*) as count
                    FROM cves
                    WHERE is_container_related = TRUE
                    GROUP BY severity
                    ORDER BY
                        CASE severity
                            WHEN 'CRITICAL' THEN 1
                            WHEN 'HIGH' THEN 2
                            WHEN 'MEDIUM' THEN 3
                            WHEN 'LOW' THEN 4
                            ELSE 5
                        END
                """)
                for row in cursor.fetchall():
                    stats[f"{row['severity'].lower()}_count"] = row['count']

                # High CVSS score count (9.0+)
                cursor.execute("""
                    SELECT COUNT(*) as count
                    FROM cves
                    WHERE is_container_related = TRUE
                    AND cvss_score >= 9.0
                """)
                stats['high_cvss_count'] = cursor.fetchone()['count']

                # Recent container CVEs (last 7 days)
                cursor.execute("""
                    SELECT COUNT(*) as count
                    FROM cves
                    WHERE is_container_related = TRUE
                    AND created_at > NOW() - INTERVAL '7 days'
                """)
                stats['recent_container_cves'] = cursor.fetchone()['count']

                return stats

    # ========================================================================
    # GITHUB POC / EXPLOIT COLLECTION
    # ========================================================================

    def poc_exists(self, source_url: str) -> bool:
        """
        Check if PoC from source URL already exists.

        Args:
            source_url: GitHub repository URL

        Returns:
            True if already collected
        """
        with self._get_connection() as conn:
            with conn.cursor(cursor_factory=RealDictCursor) as cursor:
                cursor.execute("""
                    SELECT COUNT(*) as count
                    FROM articles
                    WHERE url = %s AND source_name = 'GitHub'
                """, (source_url,))
                return cursor.fetchone()['count'] > 0

    def save_poc_behavior(self, source_url: str, source_type: str,
                         behavior_text: str, category: str,
                         mitre_technique: Optional[str],
                         severity: str, cves: List[str],
                         iocs: List[str] = None,
                         metadata: Dict[str, Any] = None) -> int:
        """
        Save GitHub PoC/exploit as behavior with IOCs.

        Args:
            source_url: GitHub repository URL or ExploitDB URL
            source_type: 'github_poc' or 'exploitdb'
            behavior_text: Extracted attack behavior
            category: container/kubernetes/cloud/host
            mitre_technique: MITRE ATT&CK technique ID
            severity: LOW/MEDIUM/HIGH/CRITICAL
            cves: List of CVE IDs mentioned
            iocs: List of IOCs (file paths, commands, IPs, etc.)
            metadata: Additional metadata (repo name, stars, etc.)

        Returns:
            behavior_id
        """
        if iocs is None:
            iocs = []
        if metadata is None:
            metadata = {}
        with self._get_connection() as conn:
            with conn.cursor(cursor_factory=RealDictCursor) as cursor:
                # First, save as an article (source_tier=99 for PoCs)
                url_hash = hashlib.md5(source_url.encode()).hexdigest()

                cursor.execute("""
                    INSERT INTO articles (
                        url_hash, title, url, source_tier, source_name
                    ) VALUES (%s, %s, %s, %s, %s)
                    ON CONFLICT (url_hash) DO UPDATE
                    SET fetched_at = NOW()
                    RETURNING id
                """, (
                    url_hash,
                    metadata.get('repo_name', 'GitHub PoC'),
                    source_url,
                    4,  # Tier 4 for GitHub PoCs (community sources)
                    'GitHub'
                ))
                article_id = cursor.fetchone()['id']

                # Then save as behavior with URL tracking
                cursor.execute("""
                    INSERT INTO behaviors (
                        article_id, behavior_text, category,
                        mitre_technique, severity, confidence,
                        source_url, source_type, poc_stars, poc_repo_name
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    RETURNING id
                """, (
                    article_id,
                    behavior_text,
                    category,
                    mitre_technique,
                    severity,
                    0.95,  # High confidence for PoCs with code
                    source_url,
                    source_type,  # Use the parameter instead of hardcoded value
                    metadata.get('stars', 0),
                    metadata.get('repo_name', 'Unknown')
                ))
                behavior_id = cursor.fetchone()['id']

                # Link CVEs if mentioned
                for cve_id in cves:
                    cursor.execute("""
                        INSERT INTO cves (
                            cve_id, title, is_container_related, exploit_available
                        ) VALUES (%s, %s, %s, %s)
                        ON CONFLICT (cve_id) DO UPDATE
                        SET exploit_available = TRUE
                    """, (
                        cve_id,
                        f"Container/K8s vulnerability with PoC available",
                        True,
                        True
                    ))

                # Save IOCs if provided
                for ioc in iocs:
                    cursor.execute("""
                        INSERT INTO iocs (
                            behavior_id, ioc_type, ioc_value
                        ) VALUES (%s, %s, %s)
                        ON CONFLICT DO NOTHING
                    """, (
                        behavior_id,
                        'mixed',  # Type classification can be enhanced later
                        ioc
                    ))

                conn.commit()
                logger.info(f"✓ Saved {source_type}: {metadata.get('repo_name', 'Unknown')} (behavior_id: {behavior_id}, {len(iocs)} IOCs)")
                return behavior_id

    # ========================================================================
    # UTILITY METHODS
    # ========================================================================

    def close(self):
        """Close all connections in pool."""
        if hasattr(self, 'pool') and self.pool and not self.pool.closed:
            self.pool.closeall()
            logger.info("✅ Database connection pool closed")

    def __del__(self):
        """Cleanup on deletion."""
        try:
            self.close()
        except:
            pass  # Ignore errors during cleanup

    def __enter__(self):
        """Context manager entry."""
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        """Context manager exit."""
        self.close()


# Backward compatibility: Allow old-style initialization
# Example: db = ThreatIntelDB("threat_intel.db")
# Will now connect to PostgreSQL instead
def __init_compat__(db_path="threat_intel.db"):
    """Backward compatible initialization."""
    logger.warning(f"⚠️  Ignoring SQLite path '{db_path}', using PostgreSQL instead")
    return ThreatIntelDB()
