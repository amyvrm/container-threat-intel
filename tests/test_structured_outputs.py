#!/usr/bin/env python3
"""
Test Structured Outputs Implementation
Verify that confidence field is ALWAYS populated
"""

import os
import sys

# Add parent directory to path for imports
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from dotenv import load_dotenv
import openai
from schemas import BEHAVIOR_EXTRACTION_SCHEMA, RELEVANCE_SCHEMA, ATTACK_PRESENCE_SCHEMA
from prompts import BEHAVIOR_EXTRACTION_PROMPT
import json

load_dotenv()

# Initialize OpenAI client
client = openai.OpenAI(
    api_key=os.getenv("OPENAI_API_KEY"),
    base_url="https://api.rdsec.trendmicro.com/prod/aiendpoint/v1"
)

def test_llm_with_schema(prompt: str, schema: dict, schema_name: str):
    """Test LLM call with structured output schema"""
    print("=" * 70)
    print(f"Testing: {schema_name}")
    print("=" * 70)

    try:
        response = client.chat.completions.create(
            model="gpt-4o-mini",
            messages=[{"role": "user", "content": prompt}],
            temperature=0.2,
            response_format={
                "type": "json_schema",
                "json_schema": {
                    "name": schema_name,
                    "schema": schema,
                    "strict": True  # Enforce strict compliance
                }
            }
        )

        content = response.choices[0].message.content
        result = json.loads(content)

        print("✅ SUCCESS! Received valid JSON matching schema")
        print("\nResponse:")
        print(json.dumps(result, indent=2))

        # Verify required fields
        if schema_name == "behavior_extraction":
            for i, behavior in enumerate(result.get('behaviors', []), 1):
                assert 'description' in behavior, f"Behavior {i} missing description!"
                assert 'category' in behavior, f"Behavior {i} missing category!"
                assert 'confidence' in behavior, f"Behavior {i} missing confidence!"
                assert isinstance(behavior['confidence'], (int, float)), f"Confidence not a number!"
                assert 0.0 <= behavior['confidence'] <= 1.0, f"Confidence out of range!"
                print(f"\n✅ Behavior {i} validation passed:")
                print(f"   - Confidence: {behavior['confidence']:.2f}")
                print(f"   - Category: {behavior['category']}")
                print(f"   - IOCs: {len(behavior.get('iocs', []))}")
                print(f"   - CVEs: {len(behavior.get('cves', []))}")

        elif schema_name in ["relevance_check", "attack_presence"]:
            assert 'confidence' in result, "Missing confidence field!"
            assert isinstance(result['confidence'], (int, float)), "Confidence not a number!"
            assert 0.0 <= result['confidence'] <= 1.0, "Confidence out of range!"
            print(f"\n✅ Validation passed - Confidence: {result['confidence']:.2f}")

        return result

    except Exception as e:
        print(f"\n❌ FAILED: {e}")
        return None


if __name__ == "__main__":
    print("\n🔬 Testing Structured Outputs Implementation\n")

    # Test 1: Behavior Extraction (MOST IMPORTANT)
    test_article = """
    Recent research revealed a container escape technique exploiting CVE-2024-9999.
    Attackers mount the Docker socket at /var/run/docker.sock and spawn a privileged
    container using the command 'docker run --privileged -v /:/host alpine' to gain
    root access on the host. Data is then exfiltrated to an attacker-controlled S3
    bucket using curl commands.
    """

    prompt = BEHAVIOR_EXTRACTION_PROMPT.format(content=test_article)
    result = test_llm_with_schema(prompt, BEHAVIOR_EXTRACTION_SCHEMA, "behavior_extraction")

    if result:
        print("\n" + "=" * 70)
        print("🎉 STRUCTURED OUTPUTS WORKING!")
        print("=" * 70)
        print("\nKey Improvements:")
        print("✅ Confidence field GUARANTEED present (no more 0.0 defaults)")
        print("✅ JSON parsing NEVER fails (schema enforced by OpenAI)")
        print("✅ IOCs and CVEs automatically extracted")
        print("✅ Category validated (must be container|kubernetes|host|cloud)")
    else:
        print("\n❌ Test failed - check API configuration")

    # Test 2: Relevance Check
    print("\n\n")
    relevance_prompt = f"""
    You are a classification function.

    Your task:
    - Decide if the content is related to container security or Kubernetes security.

    Content:
    {test_article}

    Respond with valid JSON only.
    """

    test_llm_with_schema(relevance_prompt, RELEVANCE_SCHEMA, "relevance_check")

    # Test 3: Attack Presence Check
    print("\n\n")
    attack_prompt = f"""
    You are a security analyst.

    Determine whether the following content describes ATTACK TECHNIQUES.

    Content:
    {test_article}

    Respond with valid JSON only.
    """

    test_llm_with_schema(attack_prompt, ATTACK_PRESENCE_SCHEMA, "attack_presence")

    print("\n\n" + "=" * 70)
    print("✅ All Structured Output Tests Completed!")
    print("=" * 70)
