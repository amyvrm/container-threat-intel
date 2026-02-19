# Container Threat Intelligence Platform

> AI-Powered Behavioral Analysis for Container & Kubernetes Security

An automated threat intelligence platform that uses GPT-4o-mini to extract attacker behaviors, IOCs, and CVEs from security blogs and GitHub POCs. Focused on container/Kubernetes attack techniques with MITRE ATT&CK mapping.

![Platform](https://img.shields.io/badge/Platform-Container%20%7C%20Kubernetes-blue)
![AI](https://img.shields.io/badge/AI-GPT--4o--mini-green)
![Database](https://img.shields.io/badge/Database-PostgreSQL-blue)
![Frontend](https://img.shields.io/badge/Frontend-React%2BTypeScript-61DAFB)
![Backend](https://img.shields.io/badge/Backend-FastAPI-009688)

---

## 🎯 What It Does

**Automated Threat Intelligence Collection**:
- Monitors 6+ security blogs (Unit42, Sysdig, Aquasec, CrowdStrike, etc.)
- Uses AI to extract attacker behaviors from articles
- Automatically extracts IOCs (file paths, commands, IPs, domains)
- Maps behaviors to MITRE ATT&CK framework
- Provides interactive web dashboard with detailed behavior views

**Key Features** (Week 1 Complete):
- ✅ **100% URL Coverage**: Every behavior has direct link to source (GitHub POC or blog article)
- ✅ **Structured Outputs**: OpenAI Nov 2024 feature guarantees confidence scores (0.0-1.0)
- ✅ **IOC Extraction**: Automatically extracts ~12 indicators per article
- ✅ **MITRE Mapping**: Behaviors mapped to techniques (T1611, T1068, etc.)
- ✅ **Interactive Dashboard**: React frontend with click-to-expand behavior details
- ✅ **REST API**: FastAPI backend with OpenAPI documentation

---

## 📊 Architecture

```
┌─────────────────────────────────────────────────────────────┐
│              FRONTEND (React + TypeScript)                   │
│             http://localhost:5173                            │
│   • Live behavior feed with click-to-expand details         │
│   • IOC viewer, CVE links, source URLs                      │
│   • Real-time metrics dashboard                             │
└──────────────────────┬──────────────────────────────────────┘
                       │ REST API
┌──────────────────────┴──────────────────────────────────────┐
│                  BACKEND (FastAPI)                           │
│                http://localhost:8000                         │
│   • GET /api/v1/behaviors (fetch behaviors)                │
│   • GET /api/v1/stats (system metrics)                     │
│   • GET /docs (OpenAPI documentation)                      │
└──────────────────────┬──────────────────────────────────────┘
                       │
┌──────────────────────┴──────────────────────────────────────┐
│              AI AGENT PIPELINE (5 Layers)                    │
│   1. Agent 1: Fetch article content                         │
│   2. Agent 2: Relevance check (container/k8s related?)     │
│   3. Agent 2.5: Attack presence check (has TTPs?)          │
│   4. Agent 3: Behavior extraction with IOCs                │
│   5. Agent 4: Falco/Sigma rule generation                  │
└──────────────────────┬──────────────────────────────────────┘
                       │
┌──────────────────────┴──────────────────────────────────────┐
│                   DATA LAYER                                 │
│   • PostgreSQL: Persistent storage (behaviors, CVEs)        │
│   • Redis: Event bus for real-time streaming               │
│   • Neo4j: Knowledge graph (attack chains)                 │
└─────────────────────────────────────────────────────────────┘
```

---

## 🚀 Quick Start

### Prerequisites

- Python 3.11+
- Node.js 18+
- Docker & Docker Compose
- OpenAI API key (or Trend Micro AI endpoint)

### 1. Set Up Environment

```bash
# Create .env file
cat > .env <<EOF
# OpenAI Configuration (required)
OPENAI_API_KEY=your_api_key_here
OPENAI_BASE_URL=https://api.openai.com/v1

# Database Configuration
POSTGRES_HOST=localhost
POSTGRES_PORT=5432
POSTGRES_USER=postgres
POSTGRES_PASSWORD=your_password
POSTGRES_DB=threat_intel

# Redis Configuration
REDIS_URL=redis://localhost:6379/0
EOF
```

**Note**: If using Trend Micro's internal AI endpoint, set `OPENAI_BASE_URL` accordingly.

### 2. Start Infrastructure

```bash
# Start PostgreSQL + Redis
docker-compose up -d postgres redis

# Run database migrations
docker exec threat-intel-postgres psql -U postgres -d threat_intel -f migrations/add_url_tracking.sql
docker exec threat-intel-postgres psql -U postgres -d threat_intel -f migrations/add_ioc_storage.sql
```

### 3. Install Dependencies

**Backend**:
```bash
pip install -r requirements.txt
```

**Frontend**:
```bash
cd ../frontend
npm install
```

### 4. Run the Platform

**Terminal 1: Start Backend API**
```bash
cd agentic-threat-intel
python api_server.py
# API: http://localhost:8000
# Docs: http://localhost:8000/docs
```

**Terminal 2: Start Frontend**
```bash
cd frontend
npm run dev
# Dashboard: http://localhost:5173
```

**Terminal 3: Run Collection**
```bash
cd agentic-threat-intel
python agent_pipeline.py
```

---

## 📖 How It Works

### AI Agent Pipeline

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

### Structured Outputs (OpenAI Nov 2024)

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

---

## 🔍 IOC Extraction

**5 Types of IOCs Extracted**:

1. **File Paths**: `/var/run/docker.sock`, `/proc/self/exe`, `/etc/shadow`
2. **Commands**: `docker run`, `kubectl exec`, `nsenter`, `chmod`
3. **Network Indicators**: IPs, domains, URLs, S3 buckets
4. **Process Names**: Malicious binaries, backdoors, miners
5. **Configuration Files**: `/etc/crontab`, systemd services

**Test Example**:
```bash
python test_ioc_extraction.py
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

---

## 💻 Usage

### Run Collection

```bash
python agent_pipeline.py
```

### Query Database

**Quick Queries**:
```bash
docker exec threat-intel-postgres psql -U postgres -d threat_intel -f quick_queries.sql
```

**Custom Query**:
```bash
docker exec threat-intel-postgres psql -U postgres -d threat_intel -c "
SELECT
    id,
    LEFT(behavior_text, 80) as behavior,
    category,
    confidence,
    array_length(iocs, 1) as ioc_count,
    source_url
FROM behaviors
WHERE category = 'container'
ORDER BY confidence DESC
LIMIT 10;
"
```

### Use REST API

**Get Behaviors**:
```bash
curl http://localhost:8000/api/v1/behaviors?limit=10
```

**OpenAPI Documentation**:
```
http://localhost:8000/docs
```

### Use Frontend Dashboard

1. Open browser: **http://localhost:5173**
2. View live behavior feed
3. **Click any behavior card** to see detailed modal with:
   - Full description
   - All IOCs (with syntax highlighting)
   - CVE links (clickable to NVD)
   - Source URL (clickable to article/POC)
   - MITRE technique, severity, confidence

---

## 📁 Project Structure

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
│   ├── add_url_tracking.sql  # Days 1-2: URL fields
│   └── add_ioc_storage.sql   # Day 5: IOC arrays
├── test_structured_outputs.py
├── test_ioc_extraction.py
├── quick_queries.sql
├── DEMO_GUIDE.md
├── DAY5_SUMMARY.md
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
.env.example
requirements.txt
```

---

## 🎨 Frontend Features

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

![Detail Modal Example](docs/modal-screenshot.png)

---

## 📊 Database Schema

### `behaviors` Table

| Column | Type | Description |
|--------|------|-------------|
| `id` | SERIAL | Primary key |
| `behavior_text` | TEXT | Attack behavior description |
| `category` | VARCHAR | container \| kubernetes \| host \| cloud |
| `confidence` | FLOAT | AI confidence (0.0-1.0) |
| `mitre_technique` | VARCHAR | e.g., "T1611" |
| `severity` | VARCHAR | LOW \| MEDIUM \| HIGH \| CRITICAL |
| `source_url` | TEXT | Direct URL ✅ |
| `source_type` | VARCHAR | github_poc \| blog_article ✅ |
| `iocs` | TEXT[] | Array of IOCs ✅ |
| `cves` | TEXT[] | Array of CVE IDs ✅ |
| `extracted_at` | TIMESTAMP | When extracted |

✅ **New fields (Week 1)**:
- `source_url`, `source_type` (Days 1-2)
- `iocs`, `cves` (Day 5)

---

## 🔧 Configuration

### RSS Feeds Monitored

Edit `config.yaml`:

```yaml
sources:
  tier1:  # High priority
    - url: https://unit42.paloaltonetworks.com/feed/
      name: Unit 42
    - url: https://sysdig.com/blog/feed/
      name: Sysdig
    - url: https://blog.aquasec.com/rss.xml
      name: Aqua Security

  tier2:  # Medium priority
    - url: https://www.crowdstrike.com/blog/feed/
      name: CrowdStrike
    - url: https://blog.trailofbits.com/feed/
      name: Trail of Bits
```

---

## 🚦 API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/api/v1/health` | Health check |
| `GET` | `/api/v1/stats` | System statistics |
| `GET` | `/api/v1/behaviors` | List behaviors |
| `GET` | `/api/v1/behaviors/{id}` | Get single behavior |
| `GET` | `/docs` | OpenAPI docs |

---

## 📈 Metrics

| Metric | Value |
|--------|-------|
| **Behaviors Collected** | 21+ |
| **URL Coverage** | 100% |
| **Confidence Range** | 0.0 - 0.95 |
| **Average IOCs/Article** | ~12 |
| **MITRE Techniques** | 15+ |
| **Zero Parse Errors** | ✅ |

---

## 🧪 Testing

**Test Structured Outputs**:
```bash
python test_structured_outputs.py
```

**Test IOC Extraction**:
```bash
python test_ioc_extraction.py
```

**Verify Database**:
```bash
docker exec threat-intel-postgres psql -U postgres -d threat_intel -c "
SELECT COUNT(*) as total,
       COUNT(source_url) as with_url
FROM behaviors;
"
```

---

## 🐛 Troubleshooting

### Database Connection Error

```bash
# Check if PostgreSQL is running
docker ps | grep postgres

# Start it
docker-compose up -d postgres
```

### Frontend Not Loading

```bash
# Check API
curl http://localhost:8000/api/v1/health

# Restart frontend
cd frontend && npm run dev
```

---

## 🎯 Roadmap

### Week 1 ✅ (COMPLETE)
- [x] URL tracking (100% coverage)
- [x] Structured outputs (confidence guaranteed)
- [x] IOC extraction (~12 per article)
- [x] Interactive frontend dashboard
- [x] REST API with OpenAPI

### Week 2+ (Future)
- [ ] Server-Sent Events (SSE) for real-time streaming
- [ ] ReactFlow graph visualization (attack chains)
- [ ] Attack surface monitoring (K8s misconfigurations)
- [ ] Automatic Falco rule deployment
- [ ] STIX/TAXII export

---

## 📚 References

- **OpenAI Structured Outputs**: https://platform.openai.com/docs/guides/structured-outputs
- **MITRE ATT&CK**: https://attack.mitre.org/
- **Falco Rules**: https://falco.org/docs/rules/

---

## 📝 License

MIT License

---

## 🤝 Contributing

Contributions welcome! Fork, create feature branch, commit, push, open PR.

---

## 👨‍💻 Author

Container Security Intelligence Team

**Status**: Week 1 Complete ✅
**Last Updated**: February 19, 2026

---

**Made with Claude Code** 🤖
