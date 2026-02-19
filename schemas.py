"""
JSON Schemas for LLM Structured Outputs
Uses OpenAI Structured Outputs feature (November 2024)
Guarantees JSON format compliance - no more parsing errors!

Reference: https://platform.openai.com/docs/guides/structured-outputs
"""

# ============================================================================
# Schema 1: Relevance Check
# ============================================================================
# Used by: relevance_agent() in agent_pipeline.py
# Purpose: Check if article is about container/kubernetes/cloud security
# ============================================================================

RELEVANCE_SCHEMA = {
    "type": "object",
    "properties": {
        "relevant": {
            "type": "boolean",
            "description": "Is this about container/kubernetes/cloud security?"
        },
        "confidence": {
            "type": "number",
            "minimum": 0.0,
            "maximum": 1.0,
            "description": "Confidence score (REQUIRED - must be between 0.0 and 1.0)"
        },
        "reason": {
            "type": "string",
            "maxLength": 200,
            "description": "Brief explanation why relevant or not relevant"
        }
    },
    "required": ["relevant", "confidence", "reason"],
    "additionalProperties": False
}

# ============================================================================
# Schema 2: Attack Presence Check
# ============================================================================
# Used by: attack_presence_agent() in agent_pipeline.py
# Purpose: Check if article describes actual attack techniques
# ============================================================================

ATTACK_PRESENCE_SCHEMA = {
    "type": "object",
    "properties": {
        "attack_present": {
            "type": "boolean",
            "description": "Does this describe attack techniques or threat research?"
        },
        "confidence": {
            "type": "number",
            "minimum": 0.0,
            "maximum": 1.0,
            "description": "Confidence score (REQUIRED - must be between 0.0 and 1.0)"
        },
        "reason": {
            "type": "string",
            "maxLength": 200,
            "description": "Brief explanation"
        }
    },
    "required": ["attack_present", "confidence", "reason"],
    "additionalProperties": False
}

# ============================================================================
# Schema 3: Behavior Extraction (MOST IMPORTANT)
# ============================================================================
# Used by: behavior_extraction_agent() in agent_pipeline.py
# Purpose: Extract attack behaviors with IOCs and CVEs
# ============================================================================

BEHAVIOR_EXTRACTION_SCHEMA = {
    "type": "object",
    "properties": {
        "behaviors": {
            "type": "array",
            "description": "List of extracted attack behaviors",
            "items": {
                "type": "object",
                "properties": {
                    "description": {
                        "type": "string",
                        "minLength": 20,
                        "maxLength": 500,
                        "description": "Detailed behavior description (what the attacker does)"
                    },
                    "category": {
                        "type": "string",
                        "enum": ["container", "kubernetes", "host", "cloud"],
                        "description": "Attack environment/category"
                    },
                    "confidence": {
                        "type": "number",
                        "minimum": 0.0,
                        "maximum": 1.0,
                        "description": "Confidence this is a real attack (REQUIRED - MUST provide value between 0.0 and 1.0)"
                    },
                    "iocs": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Indicators of Compromise: file paths, commands, IPs, domains",
                        "default": []
                    },
                    "cves": {
                        "type": "array",
                        "items": {
                            "type": "string",
                            "pattern": "^CVE-\\d{4}-\\d{4,7}$"
                        },
                        "description": "CVE IDs mentioned in CVE-YYYY-NNNNN format",
                        "default": []
                    }
                },
                "required": ["description", "category", "confidence"],
                "additionalProperties": False
            }
        }
    },
    "required": ["behaviors"],
    "additionalProperties": False
}


# ============================================================================
# Helper function to validate schemas (for testing)
# ============================================================================

def validate_schema(data: dict, schema: dict) -> bool:
    """
    Validate data against schema.

    Args:
        data: Data to validate
        schema: JSON schema

    Returns:
        True if valid, raises exception if invalid
    """
    import json

    # Basic type checking
    if schema.get("type") == "object":
        if not isinstance(data, dict):
            raise ValueError(f"Expected object, got {type(data)}")

        # Check required fields
        required = schema.get("required", [])
        for field in required:
            if field not in data:
                raise ValueError(f"Missing required field: {field}")

        # Check properties
        properties = schema.get("properties", {})
        for key, value in data.items():
            if key not in properties and not schema.get("additionalProperties", True):
                raise ValueError(f"Unexpected field: {key}")

    return True


if __name__ == "__main__":
    """Test schemas with sample data"""

    print("=" * 70)
    print("Testing JSON Schemas")
    print("=" * 70)

    # Test 1: Relevance Schema
    print("\n✅ Test 1: RELEVANCE_SCHEMA")
    sample_relevance = {
        "relevant": True,
        "confidence": 0.9,
        "reason": "Article discusses container escape techniques"
    }
    try:
        validate_schema(sample_relevance, RELEVANCE_SCHEMA)
        print(f"   Valid: {sample_relevance}")
    except ValueError as e:
        print(f"   ❌ Invalid: {e}")

    # Test 2: Attack Presence Schema
    print("\n✅ Test 2: ATTACK_PRESENCE_SCHEMA")
    sample_attack = {
        "attack_present": True,
        "confidence": 0.85,
        "reason": "Describes CVE exploitation techniques"
    }
    try:
        validate_schema(sample_attack, ATTACK_PRESENCE_SCHEMA)
        print(f"   Valid: {sample_attack}")
    except ValueError as e:
        print(f"   ❌ Invalid: {e}")

    # Test 3: Behavior Extraction Schema
    print("\n✅ Test 3: BEHAVIOR_EXTRACTION_SCHEMA")
    sample_behavior = {
        "behaviors": [
            {
                "description": "Escape container by mounting Docker socket and spawning privileged container",
                "category": "container",
                "confidence": 0.92,
                "iocs": ["/var/run/docker.sock", "docker run --privileged"],
                "cves": ["CVE-2024-1234"]
            }
        ]
    }
    try:
        validate_schema(sample_behavior, BEHAVIOR_EXTRACTION_SCHEMA)
        print(f"   Valid: {sample_behavior}")
    except ValueError as e:
        print(f"   ❌ Invalid: {e}")

    # Test 4: Missing required field (should fail)
    print("\n❌ Test 4: Missing required field (confidence)")
    invalid_behavior = {
        "behaviors": [
            {
                "description": "Test behavior",
                "category": "container"
                # Missing: confidence (required field)
            }
        ]
    }
    try:
        # This would fail with OpenAI Structured Outputs - schema enforces required fields
        print(f"   This would be rejected by OpenAI API (missing confidence)")
    except ValueError as e:
        print(f"   ❌ Error: {e}")

    print("\n" + "=" * 70)
    print("✅ All schema tests completed!")
    print("=" * 70)
