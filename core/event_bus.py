"""
Redis Event Bus for Real-Time Threat Intelligence Streaming
Implements pub/sub pattern for threat events, CVE alerts, and attack surface changes
"""

import redis
import json
import logging
from typing import Dict, Any, Optional, Callable
from datetime import datetime
from enum import Enum

logger = logging.getLogger(__name__)


class EventType(Enum):
    """Event types for threat intelligence streaming."""
    THREAT_DETECTED = "threat_detected"
    CVE_PUBLISHED = "cve_published"
    ATTACK_SURFACE_CHANGED = "attack_surface_changed"
    RULE_GENERATED = "rule_generated"
    PIPELINE_STATUS = "pipeline_status"
    BEHAVIOR_UPDATED = "behavior_updated"
    MITRE_MAPPED = "mitre_mapped"
    SEVERITY_SCORED = "severity_scored"


class ThreatEventBus:
    """
    Redis-based event bus for real-time threat intelligence streaming.

    Supports pub/sub pattern for:
    - New threat behaviors detected
    - CVE publications
    - Attack surface changes
    - Detection rule generation
    - Pipeline status updates
    """

    def __init__(self, redis_url: Optional[str] = None):
        """
        Initialize event bus with Redis connection.

        Args:
            redis_url: Redis connection string (default: from environment or localhost)
        """
        import os

        # Get Redis URL from environment or use default
        self.redis_url = redis_url or os.getenv('REDIS_URL', 'redis://localhost:6379/0')

        try:
            # Create Redis client
            self.redis_client = redis.from_url(
                self.redis_url,
                decode_responses=True,  # Automatically decode bytes to strings
                socket_connect_timeout=5,
                socket_timeout=5
            )

            # Test connection
            self.redis_client.ping()
            logger.info(f"✅ Event bus connected to Redis at {self.redis_url}")

        except redis.ConnectionError as e:
            logger.error(f"❌ Failed to connect to Redis at {self.redis_url}: {e}")
            raise
        except Exception as e:
            logger.error(f"❌ Unexpected error connecting to Redis: {e}")
            raise

    def publish_event(
        self,
        event_type: EventType,
        event_data: Dict[str, Any],
        severity: str = "MEDIUM",
        channel: Optional[str] = None
    ) -> bool:
        """
        Publish an event to the event bus.

        Args:
            event_type: Type of event (from EventType enum)
            event_data: Event payload data
            severity: Event severity (LOW|MEDIUM|HIGH|CRITICAL)
            channel: Optional custom channel (default: threat_events)

        Returns:
            True if published successfully, False otherwise
        """
        try:
            # Default channel
            if channel is None:
                channel = "threat_events"

            # Build event message
            event_message = {
                "event_type": event_type.value,
                "event_data": event_data,
                "severity": severity,
                "timestamp": datetime.utcnow().isoformat()
            }

            # Publish to Redis channel
            subscribers = self.redis_client.publish(channel, json.dumps(event_message))

            logger.info(
                f"📡 Published {event_type.value} event to channel '{channel}' "
                f"(severity: {severity}, subscribers: {subscribers})"
            )

            return True

        except Exception as e:
            logger.error(f"❌ Failed to publish event: {e}")
            return False

    def publish_threat_detected(
        self,
        behavior: Dict[str, Any],
        article: Dict[str, Any],
        severity: str = "MEDIUM"
    ) -> bool:
        """
        Publish a threat detection event.

        Args:
            behavior: Behavior data (behavior_text, category, confidence, etc.)
            article: Article data (id, title, url, source_name)
            severity: Threat severity level

        Returns:
            True if published successfully
        """
        event_data = {
            "behavior": {
                "id": behavior.get("id"),
                "behavior_text": behavior.get("behavior_text"),
                "category": behavior.get("category"),
                "confidence": behavior.get("confidence"),
                "mitre_technique": behavior.get("mitre_technique"),
                "mitre_tactic": behavior.get("mitre_tactic"),
                "severity": behavior.get("severity", severity)
            },
            "article": {
                "id": article.get("id"),
                "title": article.get("title"),
                "url": article.get("url"),
                "source_name": article.get("source_name", "unknown"),
                "source_tier": article.get("source_tier", 1)
            }
        }

        return self.publish_event(
            event_type=EventType.THREAT_DETECTED,
            event_data=event_data,
            severity=severity
        )

    def publish_cve_found(
        self,
        cve_id: str,
        title: str,
        cvss_score: float,
        severity: str,
        is_container_related: bool = False,
        affected_components: Optional[list] = None,
        exploit_available: bool = False,
        metadata: Optional[Dict[str, Any]] = None
    ) -> bool:
        """
        Publish a CVE discovery event.

        Args:
            cve_id: CVE identifier (e.g., CVE-2024-1234)
            title: CVE title
            cvss_score: CVSS score (0.0-10.0)
            severity: Severity level
            is_container_related: Whether CVE affects containers
            affected_components: List of affected components
            exploit_available: Whether public exploit exists
            metadata: Additional metadata (e.g., image_name, package_name, versions)

        Returns:
            True if published successfully
        """
        event_data = {
            "cve_id": cve_id,
            "title": title,
            "cvss_score": cvss_score,
            "severity": severity,
            "is_container_related": is_container_related,
            "affected_components": affected_components or [],
            "exploit_available": exploit_available,
            "metadata": metadata or {}
        }

        return self.publish_event(
            event_type=EventType.CVE_PUBLISHED,
            event_data=event_data,
            severity=severity
        )

    def publish_attack_surface_changed(
        self,
        asset_type: str,
        asset_name: str,
        exposure_type: str,
        risk_level: str,
        action: str = "detected",
        metadata: Optional[Dict[str, Any]] = None
    ) -> bool:
        """
        Publish an attack surface change event.

        Args:
            asset_type: Type of asset (container|pod|node|cluster|registry)
            asset_name: Name of the asset
            exposure_type: Type of exposure (exposed_port|public_endpoint|misconfiguration)
            risk_level: Risk level (LOW|MEDIUM|HIGH|CRITICAL)
            action: Action type (detected|resolved|updated)
            metadata: Additional metadata

        Returns:
            True if published successfully
        """
        event_data = {
            "asset_type": asset_type,
            "asset_name": asset_name,
            "exposure_type": exposure_type,
            "risk_level": risk_level,
            "action": action,
            "metadata": metadata or {}
        }

        return self.publish_event(
            event_type=EventType.ATTACK_SURFACE_CHANGED,
            event_data=event_data,
            severity=risk_level
        )

    def publish_rule_generated(
        self,
        rule_type: str,
        rule_name: str,
        behavior_id: Optional[int] = None,
        cve_id: Optional[str] = None
    ) -> bool:
        """
        Publish a detection rule generation event.

        Args:
            rule_type: Type of rule (falco|sigma|yara|custom)
            rule_name: Name of the rule
            behavior_id: Related behavior ID
            cve_id: Related CVE ID

        Returns:
            True if published successfully
        """
        event_data = {
            "rule_type": rule_type,
            "rule_name": rule_name,
            "behavior_id": behavior_id,
            "cve_id": cve_id
        }

        return self.publish_event(
            event_type=EventType.RULE_GENERATED,
            event_data=event_data,
            severity="MEDIUM"
        )

    def publish_pipeline_status(
        self,
        status: str,
        message: str,
        details: Optional[Dict[str, Any]] = None
    ) -> bool:
        """
        Publish a pipeline status update event.

        Args:
            status: Status (running|completed|failed|paused)
            message: Status message
            details: Additional details (articles_processed, behaviors_extracted, etc.)

        Returns:
            True if published successfully
        """
        event_data = {
            "status": status,
            "message": message,
            "details": details or {}
        }

        severity = "HIGH" if status == "failed" else "LOW"

        return self.publish_event(
            event_type=EventType.PIPELINE_STATUS,
            event_data=event_data,
            severity=severity
        )

    def subscribe(
        self,
        callback: Callable[[Dict[str, Any]], None],
        channels: Optional[list] = None,
        event_types: Optional[list] = None
    ):
        """
        Subscribe to events with a callback function.

        Args:
            callback: Function to call when event is received
            channels: List of channels to subscribe to (default: ["threat_events"])
            event_types: List of event types to filter (default: all)

        Usage:
            def handle_event(event):
                print(f"Received: {event['event_type']}")

            event_bus.subscribe(handle_event)
        """
        if channels is None:
            channels = ["threat_events"]

        # Create pubsub object
        pubsub = self.redis_client.pubsub()
        pubsub.subscribe(*channels)

        logger.info(f"🔔 Subscribed to channels: {', '.join(channels)}")

        try:
            for message in pubsub.listen():
                if message['type'] == 'message':
                    try:
                        # Parse event
                        event = json.loads(message['data'])

                        # Filter by event type if specified
                        if event_types:
                            if event.get('event_type') not in [et.value for et in event_types]:
                                continue

                        # Call callback
                        callback(event)

                    except json.JSONDecodeError as e:
                        logger.error(f"Failed to parse event: {e}")
                    except Exception as e:
                        logger.error(f"Error in event callback: {e}")

        except KeyboardInterrupt:
            logger.info("Subscription interrupted by user")
        finally:
            pubsub.unsubscribe()
            pubsub.close()

    def get_event_count(self, channel: str = "threat_events") -> int:
        """
        Get the number of subscribers for a channel.

        Args:
            channel: Channel name

        Returns:
            Number of subscribers
        """
        try:
            channels = self.redis_client.pubsub_channels(pattern=channel)
            return len(channels)
        except Exception as e:
            logger.error(f"Failed to get event count: {e}")
            return 0

    def close(self):
        """Close the Redis connection."""
        try:
            self.redis_client.close()
            logger.info("✅ Event bus connection closed")
        except Exception as e:
            logger.error(f"Error closing event bus: {e}")

    def __enter__(self):
        """Context manager entry."""
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        """Context manager exit."""
        self.close()


if __name__ == "__main__":
    """Test event bus with sample events."""

    # Setup logging
    logging.basicConfig(
        level=logging.INFO,
        format='%(levelname)s:%(name)s:%(message)s'
    )

    print("=" * 70)
    print("Redis Event Bus - Test Run")
    print("=" * 70)

    try:
        # Create event bus
        event_bus = ThreatEventBus()

        # Test 1: Publish threat detected event
        print("\n📡 Test 1: Publishing threat detection event...")
        success = event_bus.publish_threat_detected(
            behavior={
                "id": 1,
                "behavior_text": "Container escape via privileged mount",
                "category": "container",
                "confidence": 0.95,
                "mitre_technique": "T1611",
                "mitre_tactic": "Privilege Escalation",
                "severity": "CRITICAL"
            },
            article={
                "id": 1,
                "title": "New Container Escape Technique Discovered",
                "url": "https://unit42.paloaltonetworks.com/example",
                "source_name": "Unit42",
                "source_tier": 1
            },
            severity="CRITICAL"
        )
        print(f"   Result: {'✅ Success' if success else '❌ Failed'}")

        # Test 2: Publish CVE event
        print("\n📡 Test 2: Publishing CVE event...")
        success = event_bus.publish_cve_found(
            cve_id="CVE-2024-1234",
            title="Container Runtime Vulnerability",
            cvss_score=9.8,
            severity="CRITICAL",
            is_container_related=True,
            affected_components=["containerd", "docker"],
            exploit_available=True
        )
        print(f"   Result: {'✅ Success' if success else '❌ Failed'}")

        # Test 3: Publish attack surface change
        print("\n📡 Test 3: Publishing attack surface change...")
        success = event_bus.publish_attack_surface_changed(
            asset_type="pod",
            asset_name="nginx-deployment-abc123",
            exposure_type="exposed_port",
            risk_level="HIGH",
            action="detected",
            metadata={"port": 8080, "namespace": "production"}
        )
        print(f"   Result: {'✅ Success' if success else '❌ Failed'}")

        # Test 4: Publish rule generation
        print("\n📡 Test 4: Publishing rule generation event...")
        success = event_bus.publish_rule_generated(
            rule_type="falco",
            rule_name="detect_container_escape",
            behavior_id=1
        )
        print(f"   Result: {'✅ Success' if success else '❌ Failed'}")

        # Test 5: Publish pipeline status
        print("\n📡 Test 5: Publishing pipeline status...")
        success = event_bus.publish_pipeline_status(
            status="completed",
            message="Successfully processed 10 articles",
            details={
                "articles_processed": 10,
                "behaviors_extracted": 25,
                "cves_found": 3,
                "duration_seconds": 120
            }
        )
        print(f"   Result: {'✅ Success' if success else '❌ Failed'}")

        print("\n" + "=" * 70)
        print("✅ All tests completed successfully!")
        print("=" * 70)

        # Close connection
        event_bus.close()

    except redis.ConnectionError:
        print("\n❌ Error: Cannot connect to Redis")
        print("   Please ensure Redis is running (docker-compose up -d)")
    except Exception as e:
        print(f"\n❌ Error: {e}")
        import traceback
        traceback.print_exc()
