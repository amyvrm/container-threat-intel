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

## Technology Stack

- **Frontend**: React 18 + TypeScript, Vite
- **Backend**: FastAPI (Python 3.11+)
- **AI**: OpenAI GPT-4o-mini with structured outputs
- **Databases**: PostgreSQL, Redis, Neo4j
- **Container Runtime**: Docker & Docker Compose
