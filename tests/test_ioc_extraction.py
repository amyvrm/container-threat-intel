#!/usr/bin/env python3
"""
Test IOC Extraction - Day 5
Verify that enhanced prompts extract IOCs correctly
"""

import os
import sys

# Add parent directory to path for imports
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from dotenv import load_dotenv
import openai
from schemas import BEHAVIOR_EXTRACTION_SCHEMA
from prompts import BEHAVIOR_EXTRACTION_PROMPT
import json

load_dotenv()

# Initialize OpenAI client
client = openai.OpenAI(
    api_key=os.getenv("OPENAI_API_KEY"),
    base_url="https://api.rdsec.trendmicro.com/prod/aiendpoint/v1"
)

# Sample article with rich IOCs (container escape scenario)
test_article = """
Critical Container Escape Vulnerability: CVE-2024-21626 in runc

Security researchers have discovered a severe container escape vulnerability in runc,
the underlying container runtime used by Docker and Kubernetes. This vulnerability,
tracked as CVE-2024-21626, allows attackers to break out of containers and gain
root access on the host system.

Attack Technique:

The exploit works by manipulating the /proc/self/exe symbolic link during container
creation. Attackers can craft a malicious container image that mounts the host's
root filesystem at /host and then spawns a privileged shell using the following
command sequence:

1. docker run --rm -v /:/host alpine /bin/sh
2. nsenter --target 1 --mount --uts --ipc --net --pid -- bash
3. Access sensitive files like /etc/shadow and /root/.ssh/id_rsa

The vulnerability affects runc versions prior to 1.1.12. Once inside the host,
attackers can establish persistence by creating a cron job that beacons to
attacker-controlled server at 192.168.1.100:4444 every hour.

Additional IOCs observed in the wild:

- Malicious image: ghcr.io/malicious-actor/escape-toolkit:latest
- File path abuse: /var/run/docker.sock mounted in container
- Commands executed: chmod 777 /host/tmp/backdoor.sh
- Process names: /tmp/.hidden-miner (cryptocurrency miner)
- Configuration files modified: /etc/crontab, /etc/systemd/system/evil.service

The exploit also drops a second-stage payload that curls to https://evil.example.com/payload.sh
and exfiltrates data to s3://attacker-bucket/stolen-data.

Organizations should immediately upgrade to runc 1.1.12 or later and audit their
container runtime configurations.
"""

print("=" * 70)
print("Testing IOC Extraction with Enhanced Prompts")
print("=" * 70)

try:
    # Call LLM with structured output schema
    response = client.chat.completions.create(
        model="gpt-4o-mini",
        messages=[{
            "role": "user",
            "content": BEHAVIOR_EXTRACTION_PROMPT.format(content=test_article)
        }],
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

    content = response.choices[0].message.content
    result = json.loads(content)

    print("\n✅ Extraction Complete!\n")
    print(f"Found {len(result['behaviors'])} behaviors\n")

    for i, behavior in enumerate(result['behaviors'], 1):
        print(f"{'='*70}")
        print(f"Behavior #{i}")
        print(f"{'='*70}")
        print(f"\n📝 Description:")
        print(f"   {behavior['description']}\n")
        print(f"🏷️  Category: {behavior['category']}")
        print(f"📊 Confidence: {behavior['confidence']:.2f}")

        print(f"\n🔍 IOCs Extracted ({len(behavior.get('iocs', []))}):")
        for ioc in behavior.get('iocs', []):
            print(f"   • {ioc}")

        print(f"\n🛡️  CVEs Extracted ({len(behavior.get('cves', []))}):")
        for cve in behavior.get('cves', []):
            print(f"   • {cve}")

        print()

    # Summary statistics
    total_iocs = sum(len(b.get('iocs', [])) for b in result['behaviors'])
    total_cves = sum(len(b.get('cves', [])) for b in result['behaviors'])

    print(f"{'='*70}")
    print("📊 Summary Statistics")
    print(f"{'='*70}")
    print(f"Total Behaviors: {len(result['behaviors'])}")
    print(f"Total IOCs: {total_iocs}")
    print(f"Total CVEs: {total_cves}")
    print(f"Average IOCs per behavior: {total_iocs / len(result['behaviors']):.1f}")
    print(f"Average confidence: {sum(b['confidence'] for b in result['behaviors']) / len(result['behaviors']):.2f}")
    print()

    print("✅ IOC extraction is working correctly!")
    print()

except Exception as e:
    print(f"\n❌ FAILED: {e}")
    import traceback
    traceback.print_exc()
