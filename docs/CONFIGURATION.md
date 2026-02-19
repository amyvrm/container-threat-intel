# Configuration

## Environment Variables

Create a `.env` file with the following configuration:

```bash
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
```

**Note**: If using Trend Micro's internal AI endpoint, set `OPENAI_BASE_URL` accordingly.

## RSS Feeds Configuration

Edit `config.yaml` to configure monitored security blogs:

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

## Model Configuration

The platform uses OpenAI's GPT-4o-mini by default. This is configured in `config.yaml`:

```yaml
openai_endpoint: ${OPENAI_BASE_URL}
model_name: gpt-4o-mini
```

## Collection Settings

```yaml
collection:
  days_back: 30  # How many days of historical data to collect
  timeout: 10  # Request timeout in seconds
  retry_attempts: 3
  user_agent: "Container-Security-Threat-Intel-Platform/1.0"
```
