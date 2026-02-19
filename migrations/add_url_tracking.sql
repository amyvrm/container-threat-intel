-- ============================================
-- Migration: Add URL Tracking to Behaviors
-- ============================================
-- Date: 2026-02-19
-- Purpose: Enable direct URL access from behaviors without JOIN
--
-- New columns:
-- - source_url: Direct link to GitHub POC or blog article
-- - source_type: 'github_poc' or 'blog_article'
-- - poc_stars: GitHub star count (for POCs only)
-- - poc_repo_name: GitHub repo name (for POCs only)
-- ============================================

BEGIN;

-- Add new columns
ALTER TABLE behaviors ADD COLUMN IF NOT EXISTS source_url TEXT;
ALTER TABLE behaviors ADD COLUMN IF NOT EXISTS source_type VARCHAR(50);
ALTER TABLE behaviors ADD COLUMN IF NOT EXISTS poc_stars INTEGER;
ALTER TABLE behaviors ADD COLUMN IF NOT EXISTS poc_repo_name VARCHAR(200);

-- Backfill existing blog article URLs
UPDATE behaviors b
SET
    source_url = a.url,
    source_type = 'blog_article'
FROM articles a
WHERE b.article_id = a.id
  AND b.source_url IS NULL
  AND a.source_name != 'GitHub';

-- Backfill GitHub POC markers
UPDATE behaviors b
SET source_type = 'github_poc'
FROM articles a
WHERE b.article_id = a.id
  AND a.source_name = 'GitHub'
  AND b.source_type IS NULL;

-- Verify migration
SELECT
    COUNT(*) as total_behaviors,
    COUNT(source_url) as with_url,
    ROUND(COUNT(source_url) * 100.0 / COUNT(*), 1) as url_percentage,
    COUNT(CASE WHEN source_type='github_poc' THEN 1 END) as github_pocs,
    COUNT(CASE WHEN source_type='blog_article' THEN 1 END) as blog_articles
FROM behaviors;

-- Display sample updated record
SELECT
    id,
    LEFT(behavior_text, 60) as behavior,
    source_url,
    source_type
FROM behaviors
WHERE source_url IS NOT NULL
LIMIT 3;

COMMIT;

-- Success message
\echo '✅ URL tracking migration completed successfully!'
