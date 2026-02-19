#!/usr/bin/env python3
"""
SQLite to PostgreSQL Migration Script
Migrates data from threat_intel.db (SQLite) to PostgreSQL database
"""

import sqlite3
import psycopg2
from psycopg2.extras import execute_batch
import hashlib
import sys
import os
from datetime import datetime

# Configuration
SQLITE_DB_PATH = os.path.join(os.path.dirname(__file__), '..', 'threat_intel.db')
POSTGRES_CONFIG = {
    'host': 'localhost',
    'port': 5432,
    'database': 'threat_intel',
    'user': 'postgres',
    'password': 'threat_intel_password'
}

def connect_sqlite():
    """Connect to SQLite database"""
    try:
        conn = sqlite3.connect(SQLITE_DB_PATH)
        conn.row_factory = sqlite3.Row
        print(f"✅ Connected to SQLite: {SQLITE_DB_PATH}")
        return conn
    except Exception as e:
        print(f"❌ Failed to connect to SQLite: {e}")
        sys.exit(1)

def connect_postgres():
    """Connect to PostgreSQL database"""
    try:
        conn = psycopg2.connect(**POSTGRES_CONFIG)
        print(f"✅ Connected to PostgreSQL: {POSTGRES_CONFIG['database']}")
        return conn
    except Exception as e:
        print(f"❌ Failed to connect to PostgreSQL: {e}")
        print(f"   Make sure PostgreSQL is running: docker-compose up -d postgres")
        sys.exit(1)

def get_sqlite_stats(sqlite_conn):
    """Get statistics from SQLite database"""
    cursor = sqlite_conn.cursor()

    stats = {}

    cursor.execute("SELECT COUNT(*) FROM articles")
    stats['articles'] = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(*) FROM behaviors")
    stats['behaviors'] = cursor.fetchone()[0]

    try:
        cursor.execute("SELECT COUNT(*) FROM rules")
        stats['rules'] = cursor.fetchone()[0]
    except:
        stats['rules'] = 0

    return stats

def migrate_articles(sqlite_conn, postgres_conn):
    """Migrate articles from SQLite to PostgreSQL"""
    print("\n📄 Migrating articles...")

    sqlite_cursor = sqlite_conn.cursor()
    postgres_cursor = postgres_conn.cursor()

    # Fetch all articles from SQLite
    sqlite_cursor.execute("""
        SELECT url_hash, title, url, content, fetched_at
        FROM articles
        ORDER BY id
    """)

    articles = sqlite_cursor.fetchall()

    if not articles:
        print("   No articles to migrate")
        return {}

    # Prepare data for PostgreSQL
    article_mapping = {}  # Maps SQLite ID to PostgreSQL ID
    insert_data = []

    for article in articles:
        insert_data.append((
            article['url_hash'],
            article['title'],
            article['url'],
            article['content'][:10000] if article['content'] else None,  # Limit content
            1,  # source_tier (default)
            'migrated',  # source_name
            article['fetched_at'],
            datetime.now()
        ))

    # Batch insert into PostgreSQL
    insert_query = """
        INSERT INTO articles (url_hash, title, url, content, source_tier, source_name, fetched_at, created_at)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
        ON CONFLICT (url_hash) DO NOTHING
        RETURNING id, url_hash
    """

    try:
        # Insert articles one by one to get the IDs
        sqlite_cursor.execute("SELECT id, url_hash FROM articles ORDER BY id")
        sqlite_articles = sqlite_cursor.fetchall()

        for i, article_data in enumerate(insert_data):
            postgres_cursor.execute(insert_query, article_data)
            result = postgres_cursor.fetchone()

            if result:
                postgres_id, url_hash = result
                sqlite_id = sqlite_articles[i]['id']
                article_mapping[sqlite_id] = postgres_id

        postgres_conn.commit()
        print(f"   ✅ Migrated {len(article_mapping)} articles")

    except Exception as e:
        postgres_conn.rollback()
        print(f"   ❌ Failed to migrate articles: {e}")
        raise

    return article_mapping

def migrate_behaviors(sqlite_conn, postgres_conn, article_mapping):
    """Migrate behaviors from SQLite to PostgreSQL"""
    print("\n🔍 Migrating behaviors...")

    sqlite_cursor = sqlite_conn.cursor()
    postgres_cursor = postgres_conn.cursor()

    # Fetch all behaviors from SQLite
    sqlite_cursor.execute("""
        SELECT article_id, behavior, category, extracted_at
        FROM behaviors
        ORDER BY id
    """)

    behaviors = sqlite_cursor.fetchall()

    if not behaviors:
        print("   No behaviors to migrate")
        return 0

    # Prepare data for PostgreSQL
    insert_data = []
    skipped = 0

    for behavior in behaviors:
        sqlite_article_id = behavior['article_id']

        # Map to PostgreSQL article ID
        if sqlite_article_id not in article_mapping:
            skipped += 1
            continue

        postgres_article_id = article_mapping[sqlite_article_id]

        # Determine category (normalize)
        category = behavior['category'].lower() if behavior['category'] else 'unknown'
        if category not in ['container', 'kubernetes', 'host', 'cloud', 'network', 'unknown']:
            category = 'unknown'

        insert_data.append((
            postgres_article_id,
            behavior['behavior'],
            category,
            0.0,  # confidence (default)
            None,  # mitre_technique (to be filled later)
            None,  # mitre_tactic (to be filled later)
            'MEDIUM',  # severity (default)
            behavior['extracted_at']
        ))

    # Batch insert into PostgreSQL
    insert_query = """
        INSERT INTO behaviors (article_id, behavior_text, category, confidence,
                             mitre_technique, mitre_tactic, severity, extracted_at)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
    """

    try:
        execute_batch(postgres_cursor, insert_query, insert_data, page_size=100)
        postgres_conn.commit()
        print(f"   ✅ Migrated {len(insert_data)} behaviors")
        if skipped > 0:
            print(f"   ⚠️  Skipped {skipped} behaviors (orphaned article references)")

    except Exception as e:
        postgres_conn.rollback()
        print(f"   ❌ Failed to migrate behaviors: {e}")
        raise

    return len(insert_data)

def migrate_rules(sqlite_conn, postgres_conn):
    """Migrate detection rules from SQLite to PostgreSQL"""
    print("\n🛡️  Migrating detection rules...")

    sqlite_cursor = sqlite_conn.cursor()
    postgres_cursor = postgres_conn.cursor()

    # Check if rules table exists in SQLite
    try:
        sqlite_cursor.execute("""
            SELECT behavior_id, rule_type, rule_content, created_at
            FROM rules
            ORDER BY id
        """)
        rules = sqlite_cursor.fetchall()
    except sqlite3.OperationalError:
        print("   No rules table found in SQLite")
        return 0

    if not rules:
        print("   No rules to migrate")
        return 0

    # Prepare data for PostgreSQL
    insert_data = []

    for rule in rules:
        # Generate rule name from rule type and ID
        rule_name = f"{rule['rule_type']}_rule_{rule['behavior_id']}"

        insert_data.append((
            rule['behavior_id'],
            None,  # cve_id
            rule['rule_type'],
            rule_name,
            rule['rule_content'],
            True,  # enabled
            rule['created_at'],
            datetime.now()
        ))

    # Batch insert into PostgreSQL
    insert_query = """
        INSERT INTO detection_rules (behavior_id, cve_id, rule_type, rule_name,
                                    rule_content, enabled, created_at, updated_at)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
    """

    try:
        execute_batch(postgres_cursor, insert_query, insert_data, page_size=100)
        postgres_conn.commit()
        print(f"   ✅ Migrated {len(insert_data)} detection rules")

    except Exception as e:
        postgres_conn.rollback()
        print(f"   ❌ Failed to migrate rules: {e}")
        raise

    return len(insert_data)

def verify_migration(postgres_conn):
    """Verify migration success"""
    print("\n✅ Verifying migration...")

    cursor = postgres_conn.cursor()

    cursor.execute("SELECT COUNT(*) FROM articles")
    articles_count = cursor.fetchone()[0]
    print(f"   Articles: {articles_count}")

    cursor.execute("SELECT COUNT(*) FROM behaviors")
    behaviors_count = cursor.fetchone()[0]
    print(f"   Behaviors: {behaviors_count}")

    cursor.execute("SELECT COUNT(*) FROM detection_rules")
    rules_count = cursor.fetchone()[0]
    print(f"   Rules: {rules_count}")

    cursor.execute("SELECT COUNT(*) FROM behaviors WHERE category = 'container'")
    container_behaviors = cursor.fetchone()[0]
    print(f"   Container-specific behaviors: {container_behaviors}")

    cursor.execute("SELECT * FROM dashboard_stats")
    stats = cursor.fetchone()
    print(f"\n📊 Dashboard stats:")
    print(f"   Total behaviors: {stats[0]}")
    print(f"   Critical behaviors: {stats[1]}")
    print(f"   High behaviors: {stats[2]}")
    print(f"   Total CVEs: {stats[3]}")
    print(f"   Active rules: {stats[9]}")

def main():
    """Main migration function"""
    print("=" * 60)
    print("SQLite → PostgreSQL Migration")
    print("=" * 60)

    # Check if SQLite database exists
    if not os.path.exists(SQLITE_DB_PATH):
        print(f"❌ SQLite database not found: {SQLITE_DB_PATH}")
        sys.exit(1)

    # Connect to databases
    sqlite_conn = connect_sqlite()
    postgres_conn = connect_postgres()

    try:
        # Get SQLite statistics
        sqlite_stats = get_sqlite_stats(sqlite_conn)
        print(f"\n📊 SQLite database stats:")
        print(f"   Articles: {sqlite_stats['articles']}")
        print(f"   Behaviors: {sqlite_stats['behaviors']}")
        print(f"   Rules: {sqlite_stats['rules']}")

        if sqlite_stats['articles'] == 0:
            print("\n⚠️  No data to migrate!")
            return

        # Confirm migration
        response = input("\n🚀 Proceed with migration? (yes/no): ")
        if response.lower() not in ['yes', 'y']:
            print("❌ Migration cancelled")
            return

        # Perform migration
        print("\n" + "=" * 60)
        print("Starting migration...")
        print("=" * 60)

        # Migrate articles first (to get ID mapping)
        article_mapping = migrate_articles(sqlite_conn, postgres_conn)

        # Migrate behaviors (depends on articles)
        migrate_behaviors(sqlite_conn, postgres_conn, article_mapping)

        # Migrate rules (optional, depends on behaviors)
        migrate_rules(sqlite_conn, postgres_conn)

        # Verify migration
        verify_migration(postgres_conn)

        print("\n" + "=" * 60)
        print("✅ Migration completed successfully!")
        print("=" * 60)
        print("\n💡 Next steps:")
        print("   1. Update config.yaml to use PostgreSQL")
        print("   2. Update database.py to use PostgreSQL connection")
        print("   3. Backup SQLite database: mv threat_intel.db threat_intel.db.backup")

    except Exception as e:
        print(f"\n❌ Migration failed: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)

    finally:
        sqlite_conn.close()
        postgres_conn.close()
        print("\n🔌 Database connections closed")

if __name__ == "__main__":
    main()
