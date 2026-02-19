# Database Schema

## `behaviors` Table

| Column | Type | Description |
|--------|------|-------------|
| `id` | SERIAL | Primary key |
| `behavior_text` | TEXT | Attack behavior description |
| `category` | VARCHAR | container \| kubernetes \| host \| cloud |
| `confidence` | FLOAT | AI confidence (0.0-1.0) |
| `mitre_technique` | VARCHAR | e.g., "T1611" |
| `severity` | VARCHAR | LOW \| MEDIUM \| HIGH \| CRITICAL |
| `source_url` | TEXT | Direct URL to source |
| `source_type` | VARCHAR | github_poc \| blog_article |
| `iocs` | TEXT[] | Array of IOCs |
| `cves` | TEXT[] | Array of CVE IDs |
| `extracted_at` | TIMESTAMP | When extracted |

## Enhanced Fields

- **`source_url`, `source_type`**: Direct links to threat sources (GitHub POCs or blog articles)
- **`iocs`, `cves`**: Arrays of extracted indicators and CVE IDs

## Example Query

```sql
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
```

## Metrics

| Metric | Value |
|--------|-------|
| **Behaviors Collected** | 21+ |
| **URL Coverage** | 100% |
| **Confidence Range** | 0.0 - 0.95 |
| **Average IOCs/Article** | ~12 |
| **MITRE Techniques** | 15+ |
| **Zero Parse Errors** | ✅ |
