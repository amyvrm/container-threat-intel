# Development Guide

## How It Works

### AI Agent Pipeline

The platform uses a 5-layer AI agent pipeline to process threat intelligence:

**Agent 3: Behavior Extraction** (Most Important Layer):

```
Input: Article about CVE-2024-21626 runc container escape

LLM Prompt: "Extract attacker behaviors with IOCs and CVEs"

Output: {
  "behaviors": [{
    "description": "Exploit CVE-2024-21626 in runc to escape container...",
    "category": "container",
    "confidence": 0.90,
    "iocs": [
      "/proc/self/exe",
      "docker run --rm -v /:/host alpine /bin/sh",
      "nsenter --target 1 --mount --uts --ipc --net --pid -- bash",
      "/etc/shadow",
      "/var/run/docker.sock",
      "chmod 777 /host/tmp/backdoor.sh",
      "/tmp/.hidden-miner",
      "https://evil.example.com/payload.sh",
      "s3://attacker-bucket/stolen-data"
    ],
    "cves": ["CVE-2024-21626"]
  }]
}
```

### Structured Outputs (OpenAI)

The platform uses OpenAI's structured outputs feature for guaranteed JSON schema compliance.

**Before** (manual JSON parsing):
```python
response = llm(prompt)
data = json.loads(response)  # Could fail!
confidence = data.get('confidence', 0.0)  # Could be missing!
```

**After** (schema-enforced):
```python
response = llm(prompt, schema=BEHAVIOR_EXTRACTION_SCHEMA)
# Guaranteed valid JSON with required fields!
confidence = response['confidence']  # ALWAYS present (0.0-1.0)
```

**Benefits**:
- ✅ Zero JSON parsing errors
- ✅ Required fields GUARANTEED present
- ✅ Confidence scores validated (0.0-1.0 range)
- ✅ Category validated (must be: container|kubernetes|host|cloud)

## IOC Extraction

### 5 Types of IOCs Extracted

1. **File Paths**: `/var/run/docker.sock`, `/proc/self/exe`, `/etc/shadow`
2. **Commands**: `docker run`, `kubectl exec`, `nsenter`, `chmod`
3. **Network Indicators**: IPs, domains, URLs, S3 buckets
4. **Process Names**: Malicious binaries, backdoors, miners
5. **Configuration Files**: `/etc/crontab`, systemd services

### Testing IOC Extraction

```bash
python tests/test_ioc_extraction.py
```

**Output**:
```
🔍 IOCs Extracted (12):
   • /proc/self/exe
   • docker run --rm -v /:/host alpine /bin/sh
   • nsenter --target 1 --mount --uts --ipc --net --pid -- bash
   • /etc/shadow
   • /var/run/docker.sock
   • chmod 777 /host/tmp/backdoor.sh
   ... and more

🛡️ CVEs: CVE-2024-21626
📊 Confidence: 0.90
```

## Project Structure

```
agentic-threat-intel/
├── agent_pipeline.py           # Main AI pipeline
├── api_server.py              # FastAPI REST API
├── database.py                # PostgreSQL operations
├── schemas.py                 # Structured output schemas
├── prompts.py                 # Enhanced LLM prompts
├── mitre_mapper.py            # MITRE ATT&CK mapping
├── severity_scorer.py         # Severity calculation
├── core/
│   └── event_bus.py          # Redis pub/sub
├── migrations/
│   ├── add_url_tracking.sql  # URL tracking fields
│   └── add_ioc_storage.sql   # IOC storage arrays
├── tests/
│   ├── test_structured_outputs.py
│   ├── test_ioc_extraction.py
│   └── test_integration.py
├── docs/
│   ├── DEMO_GUIDE.md
│   ├── ARCHITECTURE.md
│   ├── DATABASE.md
│   ├── API.md
│   ├── CONFIGURATION.md
│   ├── USAGE.md
│   ├── TESTING.md
│   ├── TROUBLESHOOTING.md
│   └── DEVELOPMENT.md
├── quick_queries.sql
└── README.md

frontend/
├── src/
│   ├── App.tsx               # Main dashboard
│   ├── components/
│   ├── lib/
│   └── stores/
├── package.json
└── vite.config.ts

docker-compose.yml
requirements.txt
```

## Frontend Features

### Live Behavior Feed

- Real-time display of extracted behaviors
- Hover effects for interactivity
- Color-coded severity badges
- MITRE technique tags
- Confidence score indicators

### Detail Modal (Click Any Behavior)

**Shows**:
- ✅ Full behavior description
- ✅ Category, severity, MITRE technique
- ✅ AI confidence score
- ✅ **IOCs**: All extracted indicators
- ✅ **CVEs**: Clickable links to NVD
- ✅ **Source URL**: Link to original article/POC
- ✅ Source type (GitHub POC vs Blog Article)

## Adding New Features

### Add New IOC Type

1. Update `prompts.py` with new IOC type description
2. Update `schemas.py` if new fields needed
3. Test with `tests/test_ioc_extraction.py`

### Add New Data Source

1. Edit `config.yaml` to add RSS feed URL
2. Run collection: `python agent_pipeline.py`
3. Verify data in database

### Add New API Endpoint

1. Create route in `api/routes/`
2. Update `api/main.py` to include router
3. Test with `curl` or Postman
4. Update `docs/API.md` documentation

## Code Style

- Follow PEP 8 for Python code
- Use type hints for function signatures
- Document complex logic with comments
- Write tests for new features

## Roadmap

### Current Features
- URL tracking (100% coverage)
- Structured outputs (confidence guaranteed)
- IOC extraction (~12 per article)
- Interactive frontend dashboard
- REST API with OpenAPI

### Future Enhancements
- Server-Sent Events (SSE) for real-time streaming
- ReactFlow graph visualization (attack chains)
- Attack surface monitoring (K8s misconfigurations)
- Automatic Falco rule deployment
- STIX/TAXII export
