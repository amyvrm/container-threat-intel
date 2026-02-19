# Usage Guide

## Running Threat Collection

### Collect New Intelligence

```bash
python agent_pipeline.py
```

This will:
1. Fetch articles from configured RSS feeds
2. Check relevance to container/Kubernetes security
3. Extract attacker behaviors, IOCs, and CVEs
4. Store results in PostgreSQL database

## Database Queries

### Quick Queries

Run pre-defined queries:

```bash
docker exec threat-intel-postgres psql -U postgres -d threat_intel -f quick_queries.sql
```

### Custom Queries

Example: Get high-confidence container behaviors:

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

## REST API

### Get Behaviors

```bash
curl http://localhost:8000/api/v1/behaviors?limit=10
```

### OpenAPI Documentation

Browse interactive API docs:

```
http://localhost:8000/docs
```

## Frontend Dashboard

### Access Dashboard

1. Open browser: **http://localhost:5173**
2. View live behavior feed
3. Click any behavior card to see detailed modal

### Dashboard Features

The modal shows:
- Full behavior description
- All extracted IOCs (with syntax highlighting)
- CVE links (clickable to NVD)
- Source URL (clickable to article/POC)
- MITRE technique, severity, confidence score

## Export Data

### Query to JSON

```bash
docker exec threat-intel-postgres psql -U postgres -d threat_intel -t -A -F"," -c "
SELECT json_agg(row_to_json(behaviors)) FROM behaviors;
" > behaviors.json
```

### Query to CSV

```bash
docker exec threat-intel-postgres psql -U postgres -d threat_intel -c "
COPY (SELECT * FROM behaviors) TO STDOUT WITH CSV HEADER;
" > behaviors.csv
```
