-- Modern Attacker Behavior Tracking System - PostgreSQL Schema
-- Enhanced for container security and MITRE ATT&CK mapping

-- Core intelligence articles table
CREATE TABLE IF NOT EXISTS articles (
    id SERIAL PRIMARY KEY,
    url_hash VARCHAR(32) UNIQUE NOT NULL,
    title TEXT NOT NULL,
    url TEXT NOT NULL,
    content TEXT,
    source_tier INTEGER DEFAULT 1 CHECK (source_tier BETWEEN 1 AND 4),
    source_name VARCHAR(100),
    fetched_at TIMESTAMP DEFAULT NOW(),
    created_at TIMESTAMP DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_articles_fetched ON articles(fetched_at DESC);
CREATE INDEX IF NOT EXISTS idx_articles_source ON articles(source_tier, source_name);
CREATE INDEX IF NOT EXISTS idx_articles_created ON articles(created_at DESC);

-- Attacker behaviors (TTPs) with MITRE mapping
CREATE TABLE IF NOT EXISTS behaviors (
    id SERIAL PRIMARY KEY,
    article_id INTEGER REFERENCES articles(id) ON DELETE CASCADE,
    behavior_text TEXT NOT NULL,
    category VARCHAR(50) CHECK (category IN ('container', 'kubernetes', 'host', 'cloud', 'network', 'unknown')),
    confidence FLOAT DEFAULT 0.0 CHECK (confidence BETWEEN 0.0 AND 1.0),
    mitre_technique VARCHAR(20),
    mitre_tactic VARCHAR(50),
    severity VARCHAR(20) DEFAULT 'MEDIUM' CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    extracted_at TIMESTAMP DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_behaviors_article ON behaviors(article_id);
CREATE INDEX IF NOT EXISTS idx_behaviors_category ON behaviors(category);
CREATE INDEX IF NOT EXISTS idx_behaviors_mitre ON behaviors(mitre_technique);
CREATE INDEX IF NOT EXISTS idx_behaviors_severity ON behaviors(severity DESC);
CREATE INDEX IF NOT EXISTS idx_behaviors_extracted ON behaviors(extracted_at DESC);

-- CVE tracking (enhanced for container security)
CREATE TABLE IF NOT EXISTS cves (
    id SERIAL PRIMARY KEY,
    cve_id VARCHAR(20) UNIQUE NOT NULL,
    title TEXT,
    description TEXT,
    cvss_score FLOAT CHECK (cvss_score BETWEEN 0.0 AND 10.0),
    severity VARCHAR(20) CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    published_date TIMESTAMP,
    is_container_related BOOLEAN DEFAULT FALSE,
    affected_components TEXT[],
    exploit_available BOOLEAN DEFAULT FALSE,
    created_at TIMESTAMP DEFAULT NOW(),
    updated_at TIMESTAMP DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_cves_severity ON cves(severity DESC, cvss_score DESC);
CREATE INDEX IF NOT EXISTS idx_cves_container ON cves(is_container_related) WHERE is_container_related = TRUE;
CREATE INDEX IF NOT EXISTS idx_cves_published ON cves(published_date DESC);
CREATE INDEX IF NOT EXISTS idx_cves_exploit ON cves(exploit_available) WHERE exploit_available = TRUE;

-- Attack surface monitoring (NEW)
CREATE TABLE IF NOT EXISTS attack_surfaces (
    id SERIAL PRIMARY KEY,
    asset_type VARCHAR(50) CHECK (asset_type IN ('container', 'pod', 'node', 'cluster', 'registry', 'image', 'service', 'ingress')),
    asset_name TEXT NOT NULL,
    exposure_type VARCHAR(50) CHECK (exposure_type IN ('exposed_port', 'public_endpoint', 'misconfiguration', 'vulnerable_component', 'weak_rbac', 'privilege_escalation')),
    risk_level VARCHAR(20) DEFAULT 'MEDIUM' CHECK (risk_level IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    description TEXT,
    metadata JSONB,
    first_detected TIMESTAMP DEFAULT NOW(),
    last_seen TIMESTAMP DEFAULT NOW(),
    is_active BOOLEAN DEFAULT TRUE
);

CREATE INDEX IF NOT EXISTS idx_attack_surface_risk ON attack_surfaces(risk_level DESC);
CREATE INDEX IF NOT EXISTS idx_attack_surface_type ON attack_surfaces(asset_type, is_active);
CREATE INDEX IF NOT EXISTS idx_attack_surface_active ON attack_surfaces(is_active, last_seen DESC);
CREATE INDEX IF NOT EXISTS idx_attack_surface_metadata ON attack_surfaces USING GIN (metadata);

-- Detection rules (Falco, Sigma, YARA)
CREATE TABLE IF NOT EXISTS detection_rules (
    id SERIAL PRIMARY KEY,
    behavior_id INTEGER REFERENCES behaviors(id) ON DELETE SET NULL,
    cve_id INTEGER REFERENCES cves(id) ON DELETE SET NULL,
    rule_type VARCHAR(20) CHECK (rule_type IN ('falco', 'sigma', 'yara', 'custom')),
    rule_name VARCHAR(200) NOT NULL,
    rule_content TEXT NOT NULL,
    enabled BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMP DEFAULT NOW(),
    updated_at TIMESTAMP DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_rules_behavior ON detection_rules(behavior_id);
CREATE INDEX IF NOT EXISTS idx_rules_cve ON detection_rules(cve_id);
CREATE INDEX IF NOT EXISTS idx_rules_type ON detection_rules(rule_type, enabled);

-- Threat events (for real-time streaming)
CREATE TABLE IF NOT EXISTS threat_events (
    id SERIAL PRIMARY KEY,
    event_type VARCHAR(50) CHECK (event_type IN ('behavior_detected', 'cve_published', 'attack_surface_changed', 'rule_generated', 'pipeline_status')),
    event_data JSONB NOT NULL,
    severity VARCHAR(20) CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL', 'INFO')),
    created_at TIMESTAMP DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_threat_events_time ON threat_events(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_threat_events_type ON threat_events(event_type, severity);
CREATE INDEX IF NOT EXISTS idx_threat_events_severity ON threat_events(severity DESC, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_threat_events_data ON threat_events USING GIN (event_data);

-- Behavior-CVE relationships (for correlation)
CREATE TABLE IF NOT EXISTS behavior_cve_links (
    id SERIAL PRIMARY KEY,
    behavior_id INTEGER REFERENCES behaviors(id) ON DELETE CASCADE,
    cve_id INTEGER REFERENCES cves(id) ON DELETE CASCADE,
    confidence FLOAT DEFAULT 0.0 CHECK (confidence BETWEEN 0.0 AND 1.0),
    created_at TIMESTAMP DEFAULT NOW(),
    UNIQUE(behavior_id, cve_id)
);

CREATE INDEX IF NOT EXISTS idx_behavior_cve_links_behavior ON behavior_cve_links(behavior_id);
CREATE INDEX IF NOT EXISTS idx_behavior_cve_links_cve ON behavior_cve_links(cve_id);

-- Create updated_at trigger function
CREATE OR REPLACE FUNCTION update_updated_at_column()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$ language 'plpgsql';

-- Add updated_at triggers
CREATE TRIGGER update_cves_updated_at BEFORE UPDATE ON cves
    FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

CREATE TRIGGER update_detection_rules_updated_at BEFORE UPDATE ON detection_rules
    FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

-- Create view for dashboard statistics
CREATE OR REPLACE VIEW dashboard_stats AS
SELECT
    (SELECT COUNT(*) FROM behaviors) AS total_behaviors,
    (SELECT COUNT(*) FROM behaviors WHERE severity = 'CRITICAL') AS critical_behaviors,
    (SELECT COUNT(*) FROM behaviors WHERE severity = 'HIGH') AS high_behaviors,
    (SELECT COUNT(*) FROM cves) AS total_cves,
    (SELECT COUNT(*) FROM cves WHERE severity = 'CRITICAL') AS critical_cves,
    (SELECT COUNT(*) FROM cves WHERE is_container_related = TRUE) AS container_cves,
    (SELECT COUNT(*) FROM attack_surfaces WHERE is_active = TRUE) AS active_attack_surfaces,
    (SELECT COUNT(*) FROM attack_surfaces WHERE risk_level = 'CRITICAL' AND is_active = TRUE) AS critical_attack_surfaces,
    (SELECT COUNT(*) FROM articles) AS total_articles,
    (SELECT COUNT(*) FROM detection_rules WHERE enabled = TRUE) AS active_rules;

-- Create view for recent threats (last 7 days)
CREATE OR REPLACE VIEW recent_threats AS
SELECT
    b.id,
    b.behavior_text,
    b.category,
    b.severity,
    b.mitre_technique,
    b.mitre_tactic,
    b.confidence,
    b.extracted_at,
    a.title AS article_title,
    a.url AS article_url,
    a.source_name
FROM behaviors b
JOIN articles a ON b.article_id = a.id
WHERE b.extracted_at > NOW() - INTERVAL '7 days'
ORDER BY b.extracted_at DESC;

-- Create view for container-focused intelligence
CREATE OR REPLACE VIEW container_intelligence AS
SELECT
    b.id,
    b.behavior_text,
    b.severity,
    b.mitre_technique,
    a.title,
    a.url,
    a.source_name,
    b.extracted_at
FROM behaviors b
JOIN articles a ON b.article_id = a.id
WHERE b.category IN ('container', 'kubernetes')
ORDER BY b.extracted_at DESC;

COMMENT ON TABLE articles IS 'Threat intelligence articles from various sources';
COMMENT ON TABLE behaviors IS 'Attacker behaviors (TTPs) extracted from articles';
COMMENT ON TABLE cves IS 'CVE tracking with container security focus';
COMMENT ON TABLE attack_surfaces IS 'Active attack surface monitoring and tracking';
COMMENT ON TABLE detection_rules IS 'Generated detection rules (Falco, Sigma, YARA)';
COMMENT ON TABLE threat_events IS 'Real-time threat events for SSE streaming';
COMMENT ON TABLE behavior_cve_links IS 'Correlations between behaviors and CVEs';
