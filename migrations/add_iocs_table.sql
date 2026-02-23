-- ============================================
-- Migration: Add IOCs Table
-- ============================================
-- Date: 2026-02-23
-- Purpose: Create dedicated table for storing IOCs linked to behaviors
-- ============================================

BEGIN;

-- Create IOCs table
CREATE TABLE IF NOT EXISTS iocs (
    id SERIAL PRIMARY KEY,
    behavior_id INTEGER NOT NULL REFERENCES behaviors(id) ON DELETE CASCADE,
    ioc_type VARCHAR(50) DEFAULT 'mixed',  -- file_path, command, ip, domain, hash, mixed
    ioc_value TEXT NOT NULL,
    created_at TIMESTAMP DEFAULT NOW(),
    UNIQUE(behavior_id, ioc_value)  -- Prevent duplicate IOCs per behavior
);

-- Create indexes for fast lookups
CREATE INDEX IF NOT EXISTS idx_iocs_behavior_id ON iocs(behavior_id);
CREATE INDEX IF NOT EXISTS idx_iocs_type ON iocs(ioc_type);
CREATE INDEX IF NOT EXISTS idx_iocs_value ON iocs(ioc_value);

-- Verify table created
SELECT
    table_name,
    column_name,
    data_type
FROM information_schema.columns
WHERE table_name = 'iocs'
ORDER BY ordinal_position;

COMMIT;

\echo '✅ IOCs table created successfully!'
