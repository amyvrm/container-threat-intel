"""
Server-Sent Events (SSE) Streaming Endpoints
Real-time threat intelligence streaming using Redis pub/sub
"""

from fastapi import APIRouter, Request
from fastapi.responses import StreamingResponse
import asyncio
import json
import logging
import sys
import os

# Add parent directory to path for imports
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.event_bus import ThreatEventBus
import redis

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1/stream", tags=["Streaming"])


async def event_generator(channel: str, event_types: list = None):
    """
    Generate Server-Sent Events from Redis pub/sub.

    Args:
        channel: Redis channel to subscribe to
        event_types: Optional list of event types to filter
    """
    # Create Redis client for pub/sub
    redis_url = os.getenv('REDIS_URL', 'redis://localhost:6379/0')
    redis_client = redis.from_url(redis_url, decode_responses=True)
    pubsub = redis_client.pubsub()

    try:
        # Subscribe to channel
        pubsub.subscribe(channel)
        logger.info(f"📡 SSE client subscribed to channel: {channel}")

        # Send initial connection event
        yield f"event: connected\n"
        yield f"data: {json.dumps({'status': 'connected', 'channel': channel})}\n\n"

        # Listen for messages
        while True:
            message = pubsub.get_message(ignore_subscribe_messages=True)

            if message and message['type'] == 'message':
                try:
                    # Parse event data
                    event_data = json.loads(message['data'])
                    event_type = event_data.get('event_type')

                    # Filter by event type if specified
                    if event_types and event_type not in event_types:
                        await asyncio.sleep(0.1)
                        continue

                    # Send SSE event
                    yield f"event: {event_type}\n"
                    yield f"data: {json.dumps(event_data)}\n\n"

                except json.JSONDecodeError as e:
                    logger.error(f"Failed to parse event: {e}")
                except Exception as e:
                    logger.error(f"Error processing message: {e}")

            # Small delay to prevent busy loop
            await asyncio.sleep(0.1)

    except asyncio.CancelledError:
        logger.info(f"📡 SSE client disconnected from channel: {channel}")
    except Exception as e:
        logger.error(f"SSE stream error: {e}")
    finally:
        pubsub.unsubscribe(channel)
        pubsub.close()
        redis_client.close()


@router.get("/threats")
async def stream_threats(request: Request):
    """
    Stream all threat events in real-time using Server-Sent Events.

    This endpoint streams:
    - threat_detected: New behaviors discovered
    - cve_published: New CVE discoveries
    - attack_surface_changed: Attack surface changes
    - rule_generated: Detection rule generation
    - pipeline_status: Pipeline updates

    Usage with curl:
        curl -N http://localhost:8000/api/v1/stream/threats

    Usage with JavaScript (EventSource):
        const eventSource = new EventSource('http://localhost:8000/api/v1/stream/threats');
        eventSource.addEventListener('threat_detected', (e) => {
            const data = JSON.parse(e.data);
            console.log('New threat:', data);
        });
    """
    return StreamingResponse(
        event_generator(channel="threat_events"),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",  # Disable buffering in Nginx
        }
    )


@router.get("/behaviors")
async def stream_behaviors(request: Request):
    """
    Stream only behavior detection events.

    This endpoint streams only:
    - threat_detected: New attacker behaviors

    Usage:
        const eventSource = new EventSource('http://localhost:8000/api/v1/stream/behaviors');
        eventSource.addEventListener('threat_detected', (e) => {
            const data = JSON.parse(e.data);
            console.log('New behavior:', data.event_data.behavior);
        });
    """
    return StreamingResponse(
        event_generator(
            channel="threat_events",
            event_types=["threat_detected"]
        ),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        }
    )


@router.get("/attack-surface")
async def stream_attack_surface(request: Request):
    """
    Stream attack surface change events.

    This endpoint streams only:
    - attack_surface_changed: New exposures or resolved issues

    Usage:
        const eventSource = new EventSource('http://localhost:8000/api/v1/stream/attack-surface');
        eventSource.addEventListener('attack_surface_changed', (e) => {
            const data = JSON.parse(e.data);
            console.log('Attack surface change:', data.event_data);
        });
    """
    return StreamingResponse(
        event_generator(
            channel="threat_events",
            event_types=["attack_surface_changed"]
        ),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        }
    )


@router.get("/cves")
async def stream_cves(request: Request):
    """
    Stream CVE publication events.

    This endpoint streams only:
    - cve_published: New CVE discoveries

    Usage:
        const eventSource = new EventSource('http://localhost:8000/api/v1/stream/cves');
        eventSource.addEventListener('cve_published', (e) => {
            const data = JSON.parse(e.data);
            console.log('New CVE:', data.event_data);
        });
    """
    return StreamingResponse(
        event_generator(
            channel="threat_events",
            event_types=["cve_published"]
        ),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        }
    )


@router.get("/pipeline")
async def stream_pipeline_status(request: Request):
    """
    Stream pipeline status updates.

    This endpoint streams only:
    - pipeline_status: Agent pipeline updates

    Usage:
        const eventSource = new EventSource('http://localhost:8000/api/v1/stream/pipeline');
        eventSource.addEventListener('pipeline_status', (e) => {
            const data = JSON.parse(e.data);
            console.log('Pipeline status:', data.event_data.status);
        });
    """
    return StreamingResponse(
        event_generator(
            channel="threat_events",
            event_types=["pipeline_status"]
        ),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        }
    )


# ============================================================================
# TESTING ENDPOINT (for development)
# ============================================================================

@router.post("/test/publish")
async def test_publish_event(event_type: str = "threat_detected"):
    """
    Test endpoint to manually publish events for SSE testing.

    Usage:
        curl -X POST http://localhost:8000/api/v1/stream/test/publish?event_type=threat_detected
    """
    try:
        event_bus = ThreatEventBus()

        if event_type == "threat_detected":
            event_bus.publish_threat_detected(
                behavior={
                    'id': 999,
                    'behavior_text': 'Test: Container escape via privileged mount',
                    'category': 'container',
                    'mitre_technique': 'T1611',
                    'severity': 'CRITICAL'
                },
                article={
                    'id': 999,
                    'title': 'Test Article: SSE Streaming Test',
                    'url': 'https://example.com/test'
                },
                severity='CRITICAL'
            )

        elif event_type == "cve_published":
            event_bus.publish_cve_found(
                cve_id='CVE-2026-TEST',
                title='Test CVE: Container Runtime Vulnerability',
                cvss_score=9.8,
                severity='CRITICAL',
                is_container_related=True
            )

        elif event_type == "attack_surface_changed":
            event_bus.publish_attack_surface_changed(
                asset_type='pod',
                asset_name='test-pod-123',
                exposure_type='exposed_port',
                risk_level='HIGH',
                action='detected'
            )

        else:
            return {"error": "Unknown event type"}

        event_bus.close()

        return {
            "status": "published",
            "event_type": event_type,
            "message": f"Test event published to Redis channel"
        }

    except Exception as e:
        logger.error(f"Failed to publish test event: {e}")
        return {"error": str(e)}
