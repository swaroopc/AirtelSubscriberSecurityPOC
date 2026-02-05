"""PostgreSQL scan results API endpoints."""

import logging
import os
from datetime import datetime
from decimal import Decimal
from typing import Any, Dict, List, Optional

import psycopg2
from psycopg2.extras import RealDictCursor
from fastapi import APIRouter, HTTPException

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/scans", tags=["scans"])

# PostgreSQL configuration
POSTGRES_HOST = os.getenv("POSTGRES_HOST", "postgres")
POSTGRES_PORT = int(os.getenv("POSTGRES_PORT", "5432"))
POSTGRES_USER = os.getenv("POSTGRES_USER", "apkpipeline")
POSTGRES_PASSWORD = os.getenv("POSTGRES_PASSWORD", "apkpipeline123")
POSTGRES_DB = os.getenv("POSTGRES_DB", "apk_scans")


def get_connection():
    """Get a database connection."""
    return psycopg2.connect(
        host=POSTGRES_HOST,
        port=POSTGRES_PORT,
        user=POSTGRES_USER,
        password=POSTGRES_PASSWORD,
        database=POSTGRES_DB,
    )


def serialize_row(row: Dict) -> Dict:
    """Serialize a database row for JSON response."""
    result = {}
    for key, value in row.items():
        if isinstance(value, Decimal):
            result[key] = float(value)
        elif isinstance(value, datetime):
            result[key] = value.isoformat()
        elif isinstance(value, list):
            result[key] = value
        else:
            result[key] = value
    return result


def row_to_scan(row: Dict) -> Dict:
    """Convert a database row to scan result format."""
    return {
        "scanId": row.get("scan_id"),
        "timestamp": row.get("created_at"),
        "sourceEvent": {
            "eventId": row.get("event_id"),
            "srcIp": row.get("src_ip"),
            "destUrl": row.get("dest_url"),
            "destDomain": row.get("dest_domain"),
            "detectedAt": row.get("detected_at"),
        },
        "appName": row.get("app_name"),
        "packageName": row.get("package_name"),
        "fileName": row.get("file_name"),
        "fileSize": row.get("file_size"),
        "fileHash": row.get("file_hash"),
        "storageBucket": row.get("storage_bucket"),
        "storageKey": row.get("storage_key"),
        "riskScore": float(row.get("risk_score") or 0),
        "securityScore": row.get("security_score"),
        "riskRating": row.get("risk_rating", ""),
        "vulnerabilities": {
            "critical": row.get("vuln_critical", 0),
            "high": row.get("vuln_high", 0),
            "medium": row.get("vuln_medium", 0),
            "low": row.get("vuln_low", 0),
        },
        "securityDistribution": {
            "high": row.get("security_high", 0),
            "warning": row.get("security_warning", 0),
            "info": row.get("security_info", 0),
            "secure": row.get("security_secure", 0),
        },
        "permissions": {
            "dangerous": row.get("dangerous_permissions") or [],
            "total": row.get("total_permissions", 0),
        },
        "privacyRisks": {
            "trackers": row.get("trackers") or [],
            "trackerCount": row.get("tracker_count", 0),
            "malwareDetected": row.get("malware_detected", False),
            "maliciousDomains": row.get("malicious_domains") or [],
        },
        "version": row.get("version"),
        "minSdk": row.get("min_sdk"),
        "targetSdk": row.get("target_sdk"),
        "status": row.get("status"),
        "errorMessage": row.get("error_message"),
        "failedStage": row.get("failed_stage"),
        "completedAt": row.get("completed_at"),
    }


@router.get("")
async def get_scan_results(
    limit: int = 50,
    status: Optional[str] = None,
):
    """Get unique scan results from PostgreSQL (deduplicated by file hash)."""
    try:
        conn = get_connection()
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            # Use DISTINCT ON to get only unique APKs based on file_hash
            # Returns the most recent scan for each unique hash
            if status:
                cur.execute(
                    """
                    SELECT DISTINCT ON (file_hash) *
                    FROM scan_results
                    WHERE status = %s AND file_hash IS NOT NULL AND file_hash != ''
                    ORDER BY file_hash, created_at DESC
                    LIMIT %s
                    """,
                    (status, min(limit, 200)),
                )
            else:
                cur.execute(
                    """
                    SELECT DISTINCT ON (file_hash) *
                    FROM scan_results
                    WHERE file_hash IS NOT NULL AND file_hash != ''
                    ORDER BY file_hash, created_at DESC
                    LIMIT %s
                    """,
                    (min(limit, 200),),
                )
            rows = cur.fetchall()

        conn.close()

        # Sort by created_at DESC after deduplication
        scans = [serialize_row(row_to_scan(dict(row))) for row in rows]
        scans.sort(key=lambda x: x.get("timestamp") or "", reverse=True)

        # Get statistics
        stats = await get_stats_internal()

        return {
            "scans": scans,
            "total": len(scans),
            "stats": stats,
        }

    except Exception as e:
        logger.error(f"PostgreSQL error: {e}")
        raise HTTPException(status_code=500, detail="Failed to fetch scan results")


@router.get("/stats")
async def get_stats():
    """Get pipeline statistics."""
    return await get_stats_internal()


async def get_stats_internal() -> Dict[str, Any]:
    """Get statistics from PostgreSQL (unique APKs only)."""
    try:
        conn = get_connection()
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            # Get unique APK statistics (deduplicated by file_hash)
            cur.execute("""
                WITH unique_scans AS (
                    SELECT DISTINCT ON (file_hash) *
                    FROM scan_results
                    WHERE file_hash IS NOT NULL AND file_hash != ''
                    ORDER BY file_hash, created_at DESC
                )
                SELECT
                    COUNT(*) as total_scans,
                    COUNT(CASE WHEN status = 'COMPLETED' THEN 1 END) as completed,
                    COUNT(CASE WHEN status = 'FAILED' THEN 1 END) as failed,
                    COUNT(CASE WHEN status = 'PROCESSING' THEN 1 END) as processing,
                    COALESCE(AVG(risk_score), 0) as avg_risk_score,
                    COALESCE(SUM(vuln_critical), 0) as total_critical,
                    COALESCE(SUM(vuln_high), 0) as total_high,
                    COALESCE(SUM(vuln_medium), 0) as total_medium,
                    COALESCE(SUM(vuln_low), 0) as total_low
                FROM unique_scans
            """)
            row = cur.fetchone()
        conn.close()

        if row:
            return {
                "totalScans": row.get("total_scans", 0),
                "completed": row.get("completed", 0),
                "failed": row.get("failed", 0),
                "processing": row.get("processing", 0),
                "avgRiskScore": float(row.get("avg_risk_score") or 0),
                "vulnerabilities": {
                    "critical": int(row.get("total_critical", 0) or 0),
                    "high": int(row.get("total_high", 0) or 0),
                    "medium": int(row.get("total_medium", 0) or 0),
                    "low": int(row.get("total_low", 0) or 0),
                },
            }
        return {
            "totalScans": 0,
            "completed": 0,
            "failed": 0,
            "processing": 0,
            "avgRiskScore": 0,
            "vulnerabilities": {"critical": 0, "high": 0, "medium": 0, "low": 0},
        }

    except Exception as e:
        logger.error(f"PostgreSQL error: {e}")
        raise HTTPException(status_code=500, detail="Failed to fetch statistics")


@router.get("/{scan_id}")
async def get_scan_by_id(scan_id: str):
    """Get a specific scan result by ID."""
    try:
        conn = get_connection()
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute("SELECT * FROM scan_results WHERE scan_id = %s", (scan_id,))
            row = cur.fetchone()
        conn.close()

        if not row:
            raise HTTPException(status_code=404, detail="Scan not found")

        return serialize_row(row_to_scan(dict(row)))

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"PostgreSQL error: {e}")
        raise HTTPException(status_code=500, detail="Failed to fetch scan result")
