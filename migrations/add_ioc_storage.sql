-- ============================================
-- Migration: Add IOC and CVE Storage to Behaviors
-- ============================================
-- Date: 2026-02-19
-- Purpose: Store Indicators of Compromise (IOCs) and CVE IDs
--
-- New columns:
-- - iocs: Array of technical indicators (file paths, commands, IPs, domains)
-- - cves: Array of CVE IDs (validated format)
-- ============================================

BEGIN;

-- Add IOC and CVE columns (using TEXT[] for PostgreSQL arrays)
ALTER TABLE behaviors ADD COLUMN IF NOT EXISTS iocs TEXT[];
ALTER TABLE behaviors ADD COLUMN IF NOT EXISTS cves TEXT[];

-- Verify columns added
SELECT column_name, data_type
FROM information_schema.columns
WHERE table_name='behaviors'
  AND column_name IN ('iocs', 'cves');

-- Show statistics
SELECT
    COUNT(*) as total_behaviors,
    COUNT(iocs) as behaviors_with_iocs,
    COUNT(cves) as behaviors_with_cves
FROM behaviors;

COMMIT;

\echo '✅ IOC and CVE storage columns added successfully!'
