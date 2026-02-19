-- ============================================
-- Quick Queries with Clickable URLs
-- ============================================
-- Usage: docker exec threat-intel-postgres psql -U postgres -d threat_intel -f quick_queries.sql
-- ============================================

\echo '============================================'
\echo 'Query 1: Recent Behaviors with URLs'
\echo '============================================'

SELECT
    b.id,
    LEFT(b.behavior_text, 80) as behavior,
    b.category,
    b.confidence,
    b.mitre_technique,
    b.severity,
    b.source_url as "🔗 Source URL (copy this)",
    b.source_type,
    CASE
        WHEN b.source_type = 'github_poc' THEN '⭐ ' || COALESCE(b.poc_stars::TEXT, '0') || ' stars - ' || COALESCE(b.poc_repo_name, 'Unknown')
        ELSE a.source_name
    END as source_info
FROM behaviors b
LEFT JOIN articles a ON b.article_id = a.id
ORDER BY b.extracted_at DESC
LIMIT 10;

\echo ''
\echo '============================================'
\echo 'Query 2: GitHub POCs (sorted by stars)'
\echo '============================================'

SELECT
    b.id,
    b.poc_repo_name as "GitHub Repo",
    LEFT(b.behavior_text, 60) as behavior,
    b.mitre_technique,
    b.severity,
    b.poc_stars as stars,
    b.source_url as "🔗 GitHub URL"
FROM behaviors b
WHERE b.source_type = 'github_poc'
ORDER BY b.poc_stars DESC NULLS LAST;

\echo ''
\echo '============================================'
\echo 'Query 3: Trail of Bits Articles'
\echo '============================================'

SELECT
    b.id,
    LEFT(b.behavior_text, 80) as behavior,
    b.mitre_technique,
    b.severity,
    b.confidence,
    b.source_url as "🔗 Article URL"
FROM behaviors b
JOIN articles a ON b.article_id = a.id
WHERE a.source_name = 'Trail of Bits'
ORDER BY b.extracted_at DESC;

\echo ''
\echo '============================================'
\echo 'Query 4: Behavior #12 with Full Details'
\echo '============================================'

SELECT
    b.id,
    b.behavior_text as "Behavior Description",
    b.category,
    b.confidence,
    b.mitre_technique,
    b.mitre_tactic,
    b.severity,
    b.source_url as "🔗 Source URL",
    b.source_type,
    a.source_name,
    a.title as "Article Title"
FROM behaviors b
JOIN articles a ON b.article_id = a.id
WHERE b.id = 12;

\echo ''
\echo '============================================'
\echo 'Query 5: URL Coverage Statistics'
\echo '============================================'

SELECT
    COUNT(*) as total_behaviors,
    COUNT(source_url) as with_url,
    ROUND(COUNT(source_url) * 100.0 / COUNT(*), 1) as url_percentage,
    COUNT(CASE WHEN source_type='github_poc' THEN 1 END) as github_pocs,
    COUNT(CASE WHEN source_type='blog_article' THEN 1 END) as blog_articles,
    COUNT(CASE WHEN source_url IS NULL THEN 1 END) as missing_urls
FROM behaviors;

\echo ''
\echo '✅ All queries completed!'
\echo '============================================'
