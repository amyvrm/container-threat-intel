# Architecture

## System Architecture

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

## How This Platform Works

### Data Collection Flow

```
┌─────────────────────────────────────────────────────────────────┐
│                    DATA COLLECTION LAYER                         │
├─────────────────────────────────────────────────────────────────┤
│                                                                  │
│  📰 Security Blogs               🔬 GitHub POC Repositories     │
│  ├─ Unit42                       ├─ Container escape exploits   │
│  ├─ Sysdig                       ├─ Kubernetes attacks          │
│  ├─ Aquasec                      ├─ CVE proof-of-concepts       │
│  ├─ CrowdStrike                  └─ Red team tools              │
│  └─ Trail of Bits                                               │
│                                                                  │
│         ↓ RSS Feeds                      ↓ GitHub API           │
│         ↓                                ↓                       │
│  ┌──────────────────┐           ┌──────────────────┐            │
│  │ agent_pipeline.py│           │github_poc_       │            │
│  │                  │           │  collector.py    │            │
│  └────────┬─────────┘           └────────┬─────────┘            │
│           │                              │                      │
│           └──────────┬───────────────────┘                      │
│                      ↓                                           │
├─────────────────────────────────────────────────────────────────┤
│                   AI PROCESSING PIPELINE                         │
├─────────────────────────────────────────────────────────────────┤
│                                                                  │
│  Layer 1: Content Fetching                                      │
│  ┌─────────────────────────────────────────────────────────┐   │
│  │ • Fetch full article HTML/markdown                       │   │
│  │ • Extract text content (BeautifulSoup)                   │   │
│  │ • Clean and normalize text                               │   │
│  └─────────────────────────────────────────────────────────┘   │
│                      ↓                                           │
│  Layer 2: Relevance Check (AI)                                  │
│  ┌─────────────────────────────────────────────────────────┐   │
│  │ • GPT-4o-mini analyzes content                           │   │
│  │ • Keywords: container, kubernetes, docker, k8s           │   │
│  │ • Returns: {relevant: true/false, confidence: 0.0-1.0}   │   │
│  │ • Filters out: Web app, mobile, non-container topics     │   │
│  └─────────────────────────────────────────────────────────┘   │
│                      ↓ (if relevant)                             │
│  Layer 2.5: Attack Presence Check (AI)                          │
│  ┌─────────────────────────────────────────────────────────┐   │
│  │ • Checks for attacker TTPs (tactics, techniques)         │   │
│  │ • Returns: {attack_present: true/false}                  │   │
│  │ • Filters out: Defensive-only, news, announcements       │   │
│  └─────────────────────────────────────────────────────────┘   │
│                      ↓ (if attack present)                       │
│  Layer 3: Behavior Extraction (AI - Structured Outputs)         │
│  ┌─────────────────────────────────────────────────────────┐   │
│  │ • Extract attacker behaviors with IOCs                   │   │
│  │ • Structured output schema guarantees:                   │   │
│  │   - behavior_text (description)                          │   │
│  │   - category (container|kubernetes|host|cloud)           │   │
│  │   - confidence (0.0-1.0)                                 │   │
│  │   - iocs[] (file paths, commands, network indicators)    │   │
│  │   - cves[] (CVE-2024-XXXXX)                              │   │
│  │ • Average: ~12 IOCs per article                          │   │
│  └─────────────────────────────────────────────────────────┘   │
│                      ↓                                           │
│  Layer 4: MITRE Mapping & Severity Scoring                      │
│  ┌─────────────────────────────────────────────────────────┐   │
│  │ • Map behaviors to MITRE ATT&CK (mitre_mapper.py)        │   │
│  │   - Container Escape → T1611                             │   │
│  │   - Privilege Escalation → T1068                         │   │
│  │   - Credential Access → T1552                            │   │
│  │ • Calculate severity (severity_scorer.py)                │   │
│  │   - Factors: technique, environment, confidence, CVE     │   │
│  │   - Output: LOW | MEDIUM | HIGH | CRITICAL               │   │
│  └─────────────────────────────────────────────────────────┘   │
│                      ↓                                           │
│  Layer 5: Detection Rule Generation                             │
│  ┌─────────────────────────────────────────────────────────┐   │
│  │ • Generate Falco rules (container runtime security)      │   │
│  │ • Generate Sigma rules (SIEM detection)                  │   │
│  │ • Store in detection_rules table                         │   │
│  └─────────────────────────────────────────────────────────┘   │
│                      ↓                                           │
├─────────────────────────────────────────────────────────────────┤
│                      DATA STORAGE                                │
├─────────────────────────────────────────────────────────────────┤
│                                                                  │
│  PostgreSQL                    Redis                 Neo4j       │
│  ├─ articles                   ├─ Event bus          ├─ CVEs    │
│  ├─ behaviors                  ├─ Real-time          ├─ Techniques│
│  ├─ cves                       │   streaming         ├─ Behaviors │
│  ├─ attack_surfaces            └─ Cache              └─ Relationships│
│  └─ detection_rules                                               │
│                                                                  │
│                      ↓                                           │
├─────────────────────────────────────────────────────────────────┤
│                    EVENT STREAMING                               │
├─────────────────────────────────────────────────────────────────┤
│                                                                  │
│  Redis Pub/Sub (core/event_bus.py)                              │
│  ├─ threat_detected: New behavior extracted                     │
│  ├─ cve_published: New container CVE found                      │
│  ├─ attack_surface_changed: New exposure detected               │
│  ├─ rule_generated: New Falco/Sigma rule created                │
│  └─ pipeline_status: Agent pipeline progress                    │
│                                                                  │
│                      ↓                                           │
├─────────────────────────────────────────────────────────────────┤
│                  FRONTEND (Real-time Dashboard)                  │
└─────────────────────────────────────────────────────────────────┘
```

### Collection Schedule

- **agent_pipeline.py**: Runs every 6 hours (configurable in `config.yaml`)
- **github_poc_collector.py**: Runs on-demand or scheduled via cron
- **Real-time**: Frontend receives updates via REST API polling (SSE planned)

### Data Quality Assurance

1. **Deduplication**: URL hashing prevents duplicate articles
2. **Validation**: Structured outputs guarantee schema compliance
3. **Confidence Scoring**: AI assigns 0.0-1.0 confidence to all behaviors
4. **Source Tracking**: 100% URL coverage - every behavior links to source

## Technology Stack

- **Frontend**: React 18 + TypeScript, Vite
- **Backend**: FastAPI (Python 3.11+)
- **AI**: OpenAI GPT-4o-mini with structured outputs
- **Databases**: PostgreSQL, Redis, Neo4j
- **Container Runtime**: Docker & Docker Compose
