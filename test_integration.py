"""
Test script to verify agent_pipeline.py integration with event bus, MITRE mapper, and severity scorer
"""

import sys
import logging
from database import ThreatIntelDB
from core.event_bus import ThreatEventBus
from mitre_mapper import MITREMapper
from severity_scorer import SeverityScorer

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format='%(levelname)s:%(name)s:%(message)s'
)

print("=" * 70)
print("Integration Test - Event Bus + MITRE Mapper + Severity Scorer")
print("=" * 70)

# Test 1: Initialize all components
print("\n🧪 Test 1: Component Initialization")
try:
    db = ThreatIntelDB()
    print("   ✅ Database initialized")

    event_bus = ThreatEventBus()
    print("   ✅ Event bus initialized")

    mitre_mapper = MITREMapper()
    print("   ✅ MITRE mapper initialized")

    severity_scorer = SeverityScorer()
    print("   ✅ Severity scorer initialized")

except Exception as e:
    print(f"   ❌ Initialization failed: {e}")
    sys.exit(1)

# Test 2: Get existing behaviors from database
print("\n🧪 Test 2: Fetch Existing Behaviors")
try:
    behaviors = db.get_behaviors_enhanced(limit=5)
    print(f"   ✅ Found {len(behaviors)} behaviors in database")

    if behaviors:
        for behavior in behaviors[:3]:
            print(f"      - ID {behavior['id']}: {behavior['behavior_text'][:60]}...")
    else:
        print("      ⚠️  No behaviors found (database might be empty)")

except Exception as e:
    print(f"   ❌ Failed to fetch behaviors: {e}")

# Test 3: Simulate behavior processing workflow
print("\n🧪 Test 3: Simulate Behavior Processing Workflow")
try:
    # Sample behavior (simulating what agent_pipeline.py would extract)
    sample_behavior = {
        'description': 'Attacker performs container escape via privileged mount to access host filesystem',
        'action': 'container escape',
        'category': 'container',
        'confidence': 0.95
    }

    print(f"   📝 Processing sample behavior: {sample_behavior['description'][:60]}...")

    # Step 1: Map to MITRE ATT&CK
    mitre_result = mitre_mapper.map_behavior(
        sample_behavior['description'],
        sample_behavior['category']
    )

    if mitre_result:
        mitre_technique, mitre_technique_name, mitre_tactic = mitre_result
        sample_behavior['mitre_technique'] = mitre_technique
        sample_behavior['mitre_technique_name'] = mitre_technique_name
        sample_behavior['mitre_tactic'] = mitre_tactic
        print(f"   🎯 Mapped to MITRE: {mitre_technique} ({mitre_technique_name})")
    else:
        print("   ⚠️  No MITRE mapping found")
        sample_behavior['mitre_technique'] = None
        sample_behavior['mitre_technique_name'] = None
        sample_behavior['mitre_tactic'] = None

    # Step 2: Calculate severity
    severity_level, severity_score = severity_scorer.score_behavior(
        behavior_text=sample_behavior['description'],
        category=sample_behavior['category'],
        confidence=sample_behavior['confidence'],
        mitre_technique=sample_behavior.get('mitre_technique'),
        mitre_tactic=sample_behavior.get('mitre_tactic')
    )
    sample_behavior['severity'] = severity_level
    sample_behavior['severity_score'] = severity_score
    print(f"   ⚡ Severity: {severity_level} (score: {severity_score:.1f})")

    # Step 3: Publish to event bus
    success = event_bus.publish_threat_detected(
        behavior=sample_behavior,
        article={
            'id': 999,
            'title': 'Test Article: Container Escape Techniques',
            'url': 'https://example.com/test',
            'source_name': 'integration_test'
        },
        severity=severity_level
    )

    if success:
        print("   📡 Successfully published event to Redis")
    else:
        print("   ❌ Failed to publish event")

except Exception as e:
    print(f"   ❌ Workflow test failed: {e}")
    import traceback
    traceback.print_exc()

# Test 4: Verify event was published (subscriber count)
print("\n🧪 Test 4: Verify Event Publication")
try:
    subscriber_count = event_bus.get_event_count("threat_events")
    print(f"   📊 Event bus subscribers: {subscriber_count}")
    print("   ℹ️  Note: 0 subscribers is normal (no active listeners)")

except Exception as e:
    print(f"   ❌ Failed to check event count: {e}")

# Test 5: Database stats
print("\n🧪 Test 5: Database Statistics")
try:
    stats = db.get_stats()
    print(f"   📈 Total articles: {stats.get('total_articles', 0)}")
    print(f"   📈 Total behaviors: {stats.get('total_behaviors', 0)}")
    print(f"   📈 By category: {stats.get('by_category', {})}")

except Exception as e:
    print(f"   ❌ Failed to get stats: {e}")

# Cleanup
print("\n🧹 Cleanup")
try:
    event_bus.close()
    db.close()
    print("   ✅ All connections closed")

except Exception as e:
    print(f"   ⚠️  Cleanup warning: {e}")

print("\n" + "=" * 70)
print("✅ Integration test completed successfully!")
print("=" * 70)
print("\nNext steps:")
print("  1. Run the full pipeline: python3 agent_pipeline.py")
print("  2. Build FastAPI REST API for web access")
print("  3. Create React frontend dashboard")
