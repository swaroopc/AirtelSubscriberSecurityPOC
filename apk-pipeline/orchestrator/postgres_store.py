"""PostgreSQL storage for APK scan results."""

import logging
import os
from datetime import datetime
from typing import Any, Dict, List, Optional

import psycopg2
from psycopg2.extras import RealDictCursor

logger = logging.getLogger(__name__)


class PostgresStore:
    """Stores APK scan results in PostgreSQL."""

    def __init__(
        self,
        host: str = None,
        port: int = None,
        user: str = None,
        password: str = None,
        database: str = None,
    ):
        self.host = host or os.getenv("POSTGRES_HOST", "postgres")
        self.port = port or int(os.getenv("POSTGRES_PORT", "5432"))
        self.user = user or os.getenv("POSTGRES_USER", "apkpipeline")
        self.password = password or os.getenv("POSTGRES_PASSWORD", "apkpipeline123")
        self.database = database or os.getenv("POSTGRES_DB", "apk_scans")

    def _get_connection(self):
        """Get a database connection."""
        return psycopg2.connect(
            host=self.host,
            port=self.port,
            user=self.user,
            password=self.password,
            database=self.database,
        )

    def store_scan_result(
        self,
        scan_id: str,
        source_event: Dict[str, Any],
        apk_info: Dict[str, Any],
        storage_info: Dict[str, str],
        scan_result: Dict[str, Any],
    ) -> bool:
        """
        Store a complete scan result.

        Args:
            scan_id: Unique scan identifier
            source_event: Original Kafka event that triggered the scan
            apk_info: APK file information
            storage_info: MinIO storage information
            scan_result: MobSF scan results

        Returns:
            True on success, False on failure
        """
        vulns = scan_result.get("vulnerabilities", {})
        permissions = scan_result.get("permissions", {})
        security_dist = scan_result.get("securityDistribution", {})
        privacy_risks = scan_result.get("privacyRisks", {})

        query = """
            INSERT INTO scan_results (
                scan_id, event_id, src_ip, dest_url, dest_domain, detected_at,
                app_name, package_name, file_name, file_size, file_hash,
                storage_bucket, storage_key,
                risk_score, security_score, risk_rating,
                vuln_critical, vuln_high, vuln_medium, vuln_low,
                security_high, security_warning, security_info, security_secure,
                dangerous_permissions, total_permissions,
                tracker_count, malware_detected, trackers, malicious_domains,
                version, min_sdk, target_sdk,
                status, completed_at
            ) VALUES (
                %s, %s, %s, %s, %s, %s,
                %s, %s, %s, %s, %s,
                %s, %s,
                %s, %s, %s,
                %s, %s, %s, %s,
                %s, %s, %s, %s,
                %s, %s,
                %s, %s, %s, %s,
                %s, %s, %s,
                %s, %s
            )
            ON CONFLICT (scan_id) DO UPDATE SET
                status = EXCLUDED.status,
                completed_at = EXCLUDED.completed_at,
                risk_score = EXCLUDED.risk_score,
                security_score = EXCLUDED.security_score,
                risk_rating = EXCLUDED.risk_rating,
                vuln_critical = EXCLUDED.vuln_critical,
                vuln_high = EXCLUDED.vuln_high,
                vuln_medium = EXCLUDED.vuln_medium,
                vuln_low = EXCLUDED.vuln_low,
                security_high = EXCLUDED.security_high,
                security_warning = EXCLUDED.security_warning,
                security_info = EXCLUDED.security_info,
                security_secure = EXCLUDED.security_secure,
                tracker_count = EXCLUDED.tracker_count,
                malware_detected = EXCLUDED.malware_detected,
                trackers = EXCLUDED.trackers,
                malicious_domains = EXCLUDED.malicious_domains
        """

        detected_at = source_event.get("timestamp")
        if detected_at and isinstance(detected_at, str):
            try:
                detected_at = datetime.fromisoformat(detected_at.replace("Z", "+00:00"))
            except ValueError:
                detected_at = None

        values = (
            scan_id,
            source_event.get("eventId", ""),
            source_event.get("srcIp", ""),
            source_event.get("destUrl", ""),
            source_event.get("destDomain", ""),
            detected_at,
            scan_result.get("appName", apk_info.get("fileName", "")),
            scan_result.get("packageName", ""),
            apk_info.get("fileName", ""),
            apk_info.get("fileSize", 0),
            apk_info.get("fileHash", ""),
            storage_info.get("bucket", ""),
            storage_info.get("key", ""),
            scan_result.get("riskScore", 0),
            scan_result.get("securityScore", 0),
            scan_result.get("riskRating", ""),
            vulns.get("critical", 0),
            vulns.get("high", 0),
            vulns.get("medium", 0),
            vulns.get("low", 0),
            security_dist.get("high", 0),
            security_dist.get("warning", 0),
            security_dist.get("info", 0),
            security_dist.get("secure", 0),
            permissions.get("dangerous", []),
            permissions.get("total", 0),
            privacy_risks.get("trackerCount", 0),
            privacy_risks.get("malwareDetected", False),
            privacy_risks.get("trackers", []),
            privacy_risks.get("maliciousDomains", []),
            scan_result.get("version", ""),
            scan_result.get("minSdk", ""),
            scan_result.get("targetSdk", ""),
            "COMPLETED",
            datetime.utcnow(),
        )

        try:
            with self._get_connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(query, values)
                conn.commit()
            logger.info(f"Stored scan result: {scan_id}")
            return True

        except Exception as e:
            logger.error(f"Failed to store scan result: {e}")
            return False

    def store_failed_scan(
        self,
        scan_id: str,
        source_event: Dict[str, Any],
        error_message: str,
        stage: str,
    ) -> bool:
        """Store a failed scan attempt."""
        query = """
            INSERT INTO scan_results (
                scan_id, event_id, src_ip, dest_url, dest_domain, detected_at,
                file_name, status, error_message, failed_stage
            ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            ON CONFLICT (scan_id) DO UPDATE SET
                status = EXCLUDED.status,
                error_message = EXCLUDED.error_message,
                failed_stage = EXCLUDED.failed_stage
        """

        detected_at = source_event.get("timestamp")
        if detected_at and isinstance(detected_at, str):
            try:
                detected_at = datetime.fromisoformat(detected_at.replace("Z", "+00:00"))
            except ValueError:
                detected_at = None

        values = (
            scan_id,
            source_event.get("eventId", ""),
            source_event.get("srcIp", ""),
            source_event.get("destUrl", ""),
            source_event.get("destDomain", ""),
            detected_at,
            source_event.get("fileName", ""),
            "FAILED",
            error_message,
            stage,
        )

        try:
            with self._get_connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(query, values)
                conn.commit()
            logger.info(f"Stored failed scan: {scan_id}")
            return True

        except Exception as e:
            logger.error(f"Failed to store failed scan result: {e}")
            return False

    def get_scan_result(self, scan_id: str) -> Optional[Dict[str, Any]]:
        """Retrieve a scan result by ID."""
        query = "SELECT * FROM scan_results WHERE scan_id = %s"

        try:
            with self._get_connection() as conn:
                with conn.cursor(cursor_factory=RealDictCursor) as cur:
                    cur.execute(query, (scan_id,))
                    row = cur.fetchone()
                    return dict(row) if row else None

        except Exception as e:
            logger.error(f"Failed to get scan result: {e}")
            return None

    def check_hash_exists(self, file_hash: str) -> Optional[Dict[str, Any]]:
        """
        Check if an APK with the given SHA256 hash has already been scanned.

        Args:
            file_hash: SHA256 hash of the APK file

        Returns:
            Existing scan result dict if found, None otherwise
        """
        if not file_hash:
            return None

        query = """
            SELECT * FROM scan_results
            WHERE file_hash = %s
            AND status = 'COMPLETED'
            ORDER BY created_at DESC
            LIMIT 1
        """

        try:
            with self._get_connection() as conn:
                with conn.cursor(cursor_factory=RealDictCursor) as cur:
                    cur.execute(query, (file_hash,))
                    row = cur.fetchone()
                    if row:
                        logger.info(f"Found existing scan for hash {file_hash[:16]}...")
                        return dict(row)
                    return None

        except Exception as e:
            logger.error(f"Failed to check hash existence: {e}")
            return None

    def get_recent_scans(self, limit: int = 50) -> List[Dict[str, Any]]:
        """Get most recent scan results."""
        query = """
            SELECT * FROM scan_results
            ORDER BY created_at DESC
            LIMIT %s
        """

        try:
            with self._get_connection() as conn:
                with conn.cursor(cursor_factory=RealDictCursor) as cur:
                    cur.execute(query, (limit,))
                    rows = cur.fetchall()
                    return [dict(row) for row in rows]

        except Exception as e:
            logger.error(f"Failed to get recent scans: {e}")
            return []

    def get_statistics(self) -> Dict[str, Any]:
        """Get scan statistics."""
        query = "SELECT * FROM scan_statistics"

        try:
            with self._get_connection() as conn:
                with conn.cursor(cursor_factory=RealDictCursor) as cur:
                    cur.execute(query)
                    row = cur.fetchone()
                    return dict(row) if row else {}

        except Exception as e:
            logger.error(f"Failed to get statistics: {e}")
            return {}

    def health_check(self) -> bool:
        """Check if PostgreSQL is reachable."""
        try:
            with self._get_connection() as conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT 1")
            return True
        except Exception as e:
            logger.error(f"PostgreSQL health check failed: {e}")
            return False
