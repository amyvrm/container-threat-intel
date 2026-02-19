"""
FastAPI REST API for Threat Intelligence Platform
Provides REST endpoints for behaviors, CVEs, attack surfaces, and real-time streaming
"""

from fastapi import FastAPI, HTTPException, Query, Depends
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from typing import List, Optional
from datetime import datetime
import logging
import sys
import os

# Add parent directory to path for imports
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from database import ThreatIntelDB
from api.streaming import router as streaming_router

# Setup logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Initialize FastAPI app
app = FastAPI(
    title="Threat Intelligence API",
    description="Modern container security threat intelligence platform with real-time streaming",
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc"
)

# CORS Configuration - Allow all origins for development (restrict in production)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # In production: ["http://localhost:5173", "https://yourdomain.com"]
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Include routers
app.include_router(streaming_router)

# Database dependency
def get_db():
    """Dependency to get database connection."""
    db = ThreatIntelDB()
    try:
        yield db
    finally:
        db.close()


# ============================================================================
# HEALTH & STATUS
# ============================================================================

@app.get("/", tags=["Health"])
async def root():
    """Root endpoint."""
    return {
        "service": "Threat Intelligence API",
        "version": "1.0.0",
        "status": "operational",
        "docs": "/docs"
    }


@app.get("/api/v1/health", tags=["Health"])
async def health_check(db: ThreatIntelDB = Depends(get_db)):
    """Health check endpoint."""
    try:
        stats = db.get_stats()
        return {
            "status": "healthy",
            "timestamp": datetime.utcnow().isoformat(),
            "database": "connected",
            "total_behaviors": stats.get('total_behaviors', 0),
            "total_articles": stats.get('total_articles', 0)
        }
    except Exception as e:
        logger.error(f"Health check failed: {e}")
        raise HTTPException(status_code=503, detail="Service unhealthy")


@app.get("/api/v1/stats", tags=["Health"])
async def get_statistics(db: ThreatIntelDB = Depends(get_db)):
    """Get comprehensive system statistics."""
    try:
        stats = db.get_stats()
        summary = db.get_dashboard_summary()

        return {
            "timestamp": datetime.utcnow().isoformat(),
            "basic_stats": stats,
            "dashboard_summary": summary
        }
    except Exception as e:
        logger.error(f"Failed to get stats: {e}")
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================================
# BEHAVIORS (Attacker TTPs)
# ============================================================================

@app.get("/api/v1/behaviors", tags=["Behaviors"])
async def get_behaviors(
    limit: int = Query(100, ge=1, le=1000, description="Maximum results"),
    offset: int = Query(0, ge=0, description="Offset for pagination"),
    category: Optional[str] = Query(None, description="Filter by category (container, kubernetes, cloud, host)"),
    severity: Optional[str] = Query(None, description="Filter by severity (LOW, MEDIUM, HIGH, CRITICAL)"),
    mitre_technique: Optional[str] = Query(None, description="Filter by MITRE technique (e.g., T1611)"),
    db: ThreatIntelDB = Depends(get_db)
):
    """
    Get attacker behaviors with filtering and pagination.

    - **limit**: Maximum number of results (1-1000)
    - **offset**: Pagination offset
    - **category**: Filter by category (container, kubernetes, cloud, host, network)
    - **severity**: Filter by severity level
    - **mitre_technique**: Filter by MITRE ATT&CK technique ID
    """
    try:
        behaviors = db.get_behaviors_enhanced(
            limit=limit,
            offset=offset,
            category=category,
            severity=severity,
            mitre_technique=mitre_technique
        )

        return {
            "total": len(behaviors),
            "limit": limit,
            "offset": offset,
            "filters": {
                "category": category,
                "severity": severity,
                "mitre_technique": mitre_technique
            },
            "behaviors": behaviors
        }
    except Exception as e:
        logger.error(f"Failed to get behaviors: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/v1/behaviors/{behavior_id}", tags=["Behaviors"])
async def get_behavior_by_id(
    behavior_id: int,
    db: ThreatIntelDB = Depends(get_db)
):
    """Get a specific behavior by ID."""
    try:
        behaviors = db.get_behaviors_enhanced(limit=1, offset=0)
        behavior = next((b for b in behaviors if b['id'] == behavior_id), None)

        if not behavior:
            raise HTTPException(status_code=404, detail=f"Behavior {behavior_id} not found")

        return behavior
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to get behavior {behavior_id}: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/v1/behaviors/by-category/{category}", tags=["Behaviors"])
async def get_behaviors_by_category(
    category: str,
    limit: int = Query(100, ge=1, le=1000),
    db: ThreatIntelDB = Depends(get_db)
):
    """Get behaviors filtered by category (container, kubernetes, cloud, host, network)."""
    try:
        behaviors = db.get_behaviors_enhanced(limit=limit, category=category)

        return {
            "category": category,
            "total": len(behaviors),
            "behaviors": behaviors
        }
    except Exception as e:
        logger.error(f"Failed to get behaviors for category {category}: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/v1/behaviors/by-mitre/{technique_id}", tags=["Behaviors"])
async def get_behaviors_by_mitre(
    technique_id: str,
    limit: int = Query(100, ge=1, le=1000),
    db: ThreatIntelDB = Depends(get_db)
):
    """Get behaviors mapped to a specific MITRE ATT&CK technique (e.g., T1611)."""
    try:
        behaviors = db.get_behaviors_enhanced(limit=limit, mitre_technique=technique_id)

        return {
            "mitre_technique": technique_id,
            "total": len(behaviors),
            "behaviors": behaviors
        }
    except Exception as e:
        logger.error(f"Failed to get behaviors for MITRE {technique_id}: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/v1/behaviors/search", tags=["Behaviors"])
async def search_behaviors(
    q: str = Query(..., min_length=3, description="Search query (minimum 3 characters)"),
    limit: int = Query(50, ge=1, le=500),
    db: ThreatIntelDB = Depends(get_db)
):
    """Search behaviors by text query."""
    try:
        # Get all behaviors and filter by text search
        all_behaviors = db.get_behaviors_enhanced(limit=1000)

        # Simple text search (could be enhanced with full-text search in PostgreSQL)
        q_lower = q.lower()
        matching_behaviors = [
            b for b in all_behaviors
            if q_lower in b.get('behavior_text', '').lower()
        ][:limit]

        return {
            "query": q,
            "total": len(matching_behaviors),
            "behaviors": matching_behaviors
        }
    except Exception as e:
        logger.error(f"Failed to search behaviors: {e}")
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================================
# CVEs
# ============================================================================

@app.get("/api/v1/cves", tags=["CVEs"])
async def get_cves(
    limit: int = Query(100, ge=1, le=1000),
    container_only: bool = Query(False, description="Only container-related CVEs"),
    exploitable_only: bool = Query(False, description="Only CVEs with known exploits"),
    min_cvss: Optional[float] = Query(None, ge=0.0, le=10.0, description="Minimum CVSS score"),
    db: ThreatIntelDB = Depends(get_db)
):
    """
    Get CVEs with filtering.

    - **limit**: Maximum number of results
    - **container_only**: Filter to container-related CVEs only
    - **exploitable_only**: Filter to CVEs with known exploits
    - **min_cvss**: Minimum CVSS score (0.0-10.0)
    """
    try:
        cves = db.get_cves(
            limit=limit,
            container_only=container_only,
            exploitable_only=exploitable_only,
            min_cvss=min_cvss
        )

        return {
            "total": len(cves),
            "filters": {
                "container_only": container_only,
                "exploitable_only": exploitable_only,
                "min_cvss": min_cvss
            },
            "cves": cves
        }
    except Exception as e:
        logger.error(f"Failed to get CVEs: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/v1/cves/{cve_id}", tags=["CVEs"])
async def get_cve_by_id(
    cve_id: str,
    db: ThreatIntelDB = Depends(get_db)
):
    """Get a specific CVE by ID (e.g., CVE-2024-1234)."""
    try:
        cves = db.get_cves(limit=1000)
        cve = next((c for c in cves if c['cve_id'] == cve_id), None)

        if not cve:
            raise HTTPException(status_code=404, detail=f"CVE {cve_id} not found")

        return cve
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to get CVE {cve_id}: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/v1/cves/container-related", tags=["CVEs"])
async def get_container_cves(
    limit: int = Query(100, ge=1, le=1000),
    db: ThreatIntelDB = Depends(get_db)
):
    """Get all container/Kubernetes-related CVEs."""
    try:
        cves = db.get_cves(limit=limit, container_only=True)

        return {
            "total": len(cves),
            "cves": cves
        }
    except Exception as e:
        logger.error(f"Failed to get container CVEs: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/v1/cves/exploitable", tags=["CVEs"])
async def get_exploitable_cves(
    limit: int = Query(100, ge=1, le=1000),
    db: ThreatIntelDB = Depends(get_db)
):
    """Get CVEs with known public exploits."""
    try:
        cves = db.get_cves(limit=limit, exploitable_only=True)

        return {
            "total": len(cves),
            "cves": cves
        }
    except Exception as e:
        logger.error(f"Failed to get exploitable CVEs: {e}")
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================================
# ATTACK SURFACE
# ============================================================================

@app.get("/api/v1/attack-surface", tags=["Attack Surface"])
async def get_attack_surfaces(
    active_only: bool = Query(True, description="Only active attack surfaces"),
    risk_level: Optional[str] = Query(None, description="Filter by risk level (LOW, MEDIUM, HIGH, CRITICAL)"),
    asset_type: Optional[str] = Query(None, description="Filter by asset type (container, pod, node, etc.)"),
    db: ThreatIntelDB = Depends(get_db)
):
    """
    Get attack surfaces with filtering.

    - **active_only**: Show only active attack surfaces
    - **risk_level**: Filter by risk level
    - **asset_type**: Filter by asset type (container, pod, node, cluster, registry, image, service, ingress)
    """
    try:
        surfaces = db.get_attack_surfaces(
            active_only=active_only,
            risk_level=risk_level,
            asset_type=asset_type
        )

        return {
            "total": len(surfaces),
            "filters": {
                "active_only": active_only,
                "risk_level": risk_level,
                "asset_type": asset_type
            },
            "attack_surfaces": surfaces
        }
    except Exception as e:
        logger.error(f"Failed to get attack surfaces: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/v1/attack-surface/by-risk/{risk_level}", tags=["Attack Surface"])
async def get_attack_surfaces_by_risk(
    risk_level: str,
    db: ThreatIntelDB = Depends(get_db)
):
    """Get attack surfaces by risk level (LOW, MEDIUM, HIGH, CRITICAL)."""
    try:
        surfaces = db.get_attack_surfaces(risk_level=risk_level)

        return {
            "risk_level": risk_level,
            "total": len(surfaces),
            "attack_surfaces": surfaces
        }
    except Exception as e:
        logger.error(f"Failed to get attack surfaces for risk {risk_level}: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/v1/attack-surface/by-type/{asset_type}", tags=["Attack Surface"])
async def get_attack_surfaces_by_type(
    asset_type: str,
    db: ThreatIntelDB = Depends(get_db)
):
    """Get attack surfaces by asset type (container, pod, node, cluster, etc.)."""
    try:
        surfaces = db.get_attack_surfaces(asset_type=asset_type)

        return {
            "asset_type": asset_type,
            "total": len(surfaces),
            "attack_surfaces": surfaces
        }
    except Exception as e:
        logger.error(f"Failed to get attack surfaces for type {asset_type}: {e}")
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================================
# ARTICLES & INTELLIGENCE
# ============================================================================

@app.get("/api/v1/articles", tags=["Articles"])
async def get_articles(
    limit: int = Query(50, ge=1, le=500),
    db: ThreatIntelDB = Depends(get_db)
):
    """Get recent threat intelligence articles."""
    try:
        articles = db.get_recent_articles(limit=limit)

        return {
            "total": len(articles),
            "articles": articles
        }
    except Exception as e:
        logger.error(f"Failed to get articles: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/v1/articles/{article_id}", tags=["Articles"])
async def get_article_by_id(
    article_id: int,
    db: ThreatIntelDB = Depends(get_db)
):
    """Get a specific article by ID."""
    try:
        articles = db.get_recent_articles(limit=1000)
        article = next((a for a in articles if a['id'] == article_id), None)

        if not article:
            raise HTTPException(status_code=404, detail=f"Article {article_id} not found")

        return article
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to get article {article_id}: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/v1/articles/{article_id}/behaviors", tags=["Articles"])
async def get_article_behaviors(
    article_id: int,
    db: ThreatIntelDB = Depends(get_db)
):
    """Get all behaviors extracted from a specific article."""
    try:
        all_behaviors = db.get_behaviors_enhanced(limit=1000)
        article_behaviors = [b for b in all_behaviors if b.get('article_id') == article_id]

        if not article_behaviors:
            # Check if article exists
            articles = db.get_recent_articles(limit=1000)
            article_exists = any(a['id'] == article_id for a in articles)

            if not article_exists:
                raise HTTPException(status_code=404, detail=f"Article {article_id} not found")

        return {
            "article_id": article_id,
            "total": len(article_behaviors),
            "behaviors": article_behaviors
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to get behaviors for article {article_id}: {e}")
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================================
# DETECTION RULES
# ============================================================================

@app.get("/api/v1/rules", tags=["Detection Rules"])
async def get_rules(
    limit: int = Query(100, ge=1, le=1000),
    db: ThreatIntelDB = Depends(get_db)
):
    """Get detection rules (Falco, Sigma, YARA)."""
    try:
        # Note: Need to implement get_rules method in database.py if not exists
        # For now, return empty list with proper structure
        return {
            "total": 0,
            "rules": [],
            "note": "Detection rules generation coming soon"
        }
    except Exception as e:
        logger.error(f"Failed to get rules: {e}")
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================================
# ANALYTICS & INSIGHTS
# ============================================================================

@app.get("/api/v1/analytics/severity-distribution", tags=["Analytics"])
async def get_severity_distribution(db: ThreatIntelDB = Depends(get_db)):
    """Get distribution of behaviors by severity level."""
    try:
        all_behaviors = db.get_behaviors_enhanced(limit=10000)

        distribution = {
            "CRITICAL": 0,
            "HIGH": 0,
            "MEDIUM": 0,
            "LOW": 0
        }

        for behavior in all_behaviors:
            severity = behavior.get('severity', 'MEDIUM')
            if severity in distribution:
                distribution[severity] += 1

        return {
            "total_behaviors": len(all_behaviors),
            "distribution": distribution,
            "percentages": {
                level: round(count / len(all_behaviors) * 100, 2) if all_behaviors else 0
                for level, count in distribution.items()
            }
        }
    except Exception as e:
        logger.error(f"Failed to get severity distribution: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/v1/analytics/mitre-coverage", tags=["Analytics"])
async def get_mitre_coverage(db: ThreatIntelDB = Depends(get_db)):
    """Get MITRE ATT&CK framework coverage statistics."""
    try:
        all_behaviors = db.get_behaviors_enhanced(limit=10000)

        techniques = {}
        tactics = {}

        for behavior in all_behaviors:
            technique = behavior.get('mitre_technique')
            tactic = behavior.get('mitre_tactic')

            if technique:
                techniques[technique] = techniques.get(technique, 0) + 1
            if tactic:
                tactics[tactic] = tactics.get(tactic, 0) + 1

        return {
            "total_behaviors": len(all_behaviors),
            "unique_techniques": len(techniques),
            "unique_tactics": len(tactics),
            "techniques": techniques,
            "tactics": tactics,
            "top_techniques": sorted(
                techniques.items(),
                key=lambda x: x[1],
                reverse=True
            )[:10]
        }
    except Exception as e:
        logger.error(f"Failed to get MITRE coverage: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/v1/analytics/category-breakdown", tags=["Analytics"])
async def get_category_breakdown(db: ThreatIntelDB = Depends(get_db)):
    """Get breakdown of behaviors by category."""
    try:
        stats = db.get_stats()
        by_category = stats.get('by_category', {})

        total = sum(by_category.values())

        return {
            "total_behaviors": total,
            "categories": by_category,
            "percentages": {
                category: round(count / total * 100, 2) if total > 0 else 0
                for category, count in by_category.items()
            }
        }
    except Exception as e:
        logger.error(f"Failed to get category breakdown: {e}")
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================================
# KNOWLEDGE GRAPH (ReactFlow Visualization)
# ============================================================================

@app.get("/api/v1/graph/attack-chains", tags=["Knowledge Graph"])
async def get_attack_chain_graph(db: ThreatIntelDB = Depends(get_db)):
    """
    Get attack chain graph data for ReactFlow visualization.

    Returns nodes and edges representing relationships between:
    - CVEs → Attack Techniques
    - Threat Patterns → Attack Techniques
    - Attack Techniques → Detection Rules
    """
    try:
        from knowledge_graph import ThreatKnowledgeGraph
        from database import ThreatIntelDB

        # Initialize knowledge graph
        kg = ThreatKnowledgeGraph(
            neo4j_uri=os.getenv('NEO4J_URI', 'neo4j://localhost:7687'),
            user=os.getenv('NEO4J_USER', 'neo4j'),
            password=os.getenv('NEO4J_PASSWORD', 'threat_intel_password')
        )

        # Get data from database
        db_instance = ThreatIntelDB()

        # Get recent behaviors to build graph
        behaviors = db_instance.get_behaviors_enhanced(limit=50)

        # Convert behaviors to threat patterns for graph
        threat_patterns = []
        for behavior in behaviors:
            pattern = {
                'action': behavior.get('behavior_text', ''),
                'description': behavior.get('behavior_text', ''),
                'environment': behavior.get('category', 'unknown'),
                'confidence': behavior.get('confidence', 0.0)
            }
            threat_patterns.append(pattern)

        # Get CVEs (container-related for relevance)
        cves_data = db_instance.get_cves(limit=30, container_only=True)

        # Format CVEs for knowledge graph
        cves = []
        for cve in cves_data:
            cves.append({
                'id': cve.get('cve_id'),
                'title': cve.get('title', ''),
                'severity': cve.get('severity', ''),
                'published_date': str(cve.get('published_date', '')),
                'description': cve.get('description', ''),
                'cvss_score': cve.get('cvss_score', 0.0)
            })

        # Build the knowledge graph
        if cves or threat_patterns:
            kg.build_cve_threat_graph(cves, threat_patterns)

        # Export for ReactFlow
        graph_data = kg.export_for_reactflow()

        db_instance.close()

        return {
            "status": "success",
            "nodes": graph_data['nodes'],
            "edges": graph_data['edges'],
            "stats": {
                "total_nodes": len(graph_data['nodes']),
                "total_edges": len(graph_data['edges']),
                "node_types": len(set(n['type'] for n in graph_data['nodes']))
            }
        }

    except ImportError as e:
        logger.error(f"Knowledge graph dependencies not available: {e}")
        raise HTTPException(
            status_code=503,
            detail="Knowledge graph feature requires Neo4j or NetworkX"
        )
    except Exception as e:
        logger.error(f"Failed to get attack chain graph: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/v1/graph/cve-relationships", tags=["Knowledge Graph"])
async def get_cve_relationships(cve_id: str):
    """Get relationships for a specific CVE."""
    try:
        from knowledge_graph import ThreatKnowledgeGraph

        kg = ThreatKnowledgeGraph()
        relationships = kg.query_threat_relationships(cve_id)

        return {
            "cve_id": cve_id,
            "relationships": relationships,
            "count": len(relationships)
        }
    except Exception as e:
        logger.error(f"Failed to get CVE relationships: {e}")
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================================
# CONTAINER SECURITY (Trivy Integration)
# ============================================================================

@app.post("/api/v1/scan/image", tags=["Container Security"])
async def scan_container_image(
    image_name: str,
    severity: str = "HIGH,CRITICAL",
    db: ThreatIntelDB = Depends(get_db)
):
    """
    Scan a container image for vulnerabilities using Trivy.

    Args:
        image_name: Docker image name (e.g., "nginx:latest", "postgres:15")
        severity: Comma-separated severity levels (default: "HIGH,CRITICAL")

    Returns:
        Scan results with CVE count and details
    """
    try:
        from trivy_integration import TrivyScanner

        scanner = TrivyScanner()
        result = scanner.scan_image(image_name, severity)

        if result:
            return {
                "status": "completed",
                "image": image_name,
                "cve_count": result['cve_count'],
                "critical_count": result['critical_count'],
                "high_count": result['high_count'],
                "cves": result['cves'][:10]  # Return first 10 CVEs
            }
        else:
            raise HTTPException(
                status_code=500,
                detail=f"Scan failed for image: {image_name}"
            )

    except ImportError:
        raise HTTPException(
            status_code=503,
            detail="Trivy scanner not available. Install with: brew install trivy"
        )
    except Exception as e:
        logger.error(f"Failed to scan image {image_name}: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/v1/scan/images", tags=["Container Security"])
async def scan_multiple_images(
    images: List[str],
    severity: str = "HIGH,CRITICAL",
    db: ThreatIntelDB = Depends(get_db)
):
    """
    Scan multiple container images for vulnerabilities.

    Args:
        images: List of Docker image names
        severity: Comma-separated severity levels

    Returns:
        Scan results for all images
    """
    try:
        from trivy_integration import TrivyScanner

        scanner = TrivyScanner()
        results = scanner.scan_multiple_images(images, severity)

        total_cves = sum(r['cve_count'] for r in results)
        total_critical = sum(r['critical_count'] for r in results)
        total_high = sum(r['high_count'] for r in results)

        return {
            "status": "completed",
            "images_scanned": len(results),
            "total_cves": total_cves,
            "total_critical": total_critical,
            "total_high": total_high,
            "results": results
        }

    except ImportError:
        raise HTTPException(
            status_code=503,
            detail="Trivy scanner not available. Install with: brew install trivy"
        )
    except Exception as e:
        logger.error(f"Failed to scan images: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/v1/scan/stats", tags=["Container Security"])
async def get_container_scan_stats(db: ThreatIntelDB = Depends(get_db)):
    """
    Get statistics on container CVEs from Trivy scans.

    Returns:
        Container CVE statistics
    """
    try:
        stats = db.get_container_cve_stats()
        return {
            "status": "success",
            "stats": stats
        }
    except Exception as e:
        logger.error(f"Failed to get container scan stats: {e}")
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================================
# ERROR HANDLERS
# ============================================================================

@app.exception_handler(404)
async def not_found_handler(request, exc):
    return JSONResponse(
        status_code=404,
        content={"detail": "Resource not found"}
    )


@app.exception_handler(500)
async def internal_error_handler(request, exc):
    return JSONResponse(
        status_code=500,
        content={"detail": "Internal server error"}
    )


# ============================================================================
# STARTUP/SHUTDOWN
# ============================================================================

@app.on_event("startup")
async def startup_event():
    """Initialize on startup."""
    logger.info("🚀 Threat Intelligence API starting...")
    logger.info("📖 API documentation available at /docs")


@app.on_event("shutdown")
async def shutdown_event():
    """Cleanup on shutdown."""
    logger.info("👋 Threat Intelligence API shutting down...")


if __name__ == "__main__":
    import uvicorn

    # Run with: python api/main.py
    # Or use: uvicorn api.main:app --reload --host 0.0.0.0 --port 8000
    uvicorn.run(
        "main:app",
        host="0.0.0.0",
        port=8000,
        reload=True,
        log_level="info"
    )
