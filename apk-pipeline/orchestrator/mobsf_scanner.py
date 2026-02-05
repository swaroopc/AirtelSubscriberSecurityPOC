"""MobSF API client for APK scanning."""

import logging
import os
import time
from pathlib import Path
from typing import Any, Dict, Optional

import requests

logger = logging.getLogger(__name__)


class MobSFScanner:
    """Client for MobSF REST API to scan APK files."""

    def __init__(
        self,
        mobsf_url: str = None,
        api_key: str = None,
    ):
        self.mobsf_url = (mobsf_url or os.getenv("MOBSF_URL", "http://10.0.1.54:6000")).rstrip("/")
        self.api_key = api_key or os.getenv("MOBSF_API_KEY", "")
        self.headers = {"Authorization": self.api_key} if self.api_key else {}

    def scan_apk(
        self,
        file_path: Path,
        timeout: int = 600,
    ) -> Optional[Dict[str, Any]]:
        """
        Upload and scan an APK file using MobSF.

        Args:
            file_path: Path to the APK file
            timeout: Maximum time to wait for scan completion

        Returns:
            Scan results dict or None on failure
        """
        # Step 1: Upload the APK
        upload_result = self._upload(file_path)
        if not upload_result:
            return None

        file_hash = upload_result.get("hash")
        if not file_hash:
            logger.error("Upload response missing hash")
            return None

        logger.info(f"APK uploaded to MobSF, hash: {file_hash}")

        # Step 2: Trigger the scan
        scan_result = self._scan(file_hash)
        if not scan_result:
            return None

        logger.info(f"Scan triggered for {file_hash}")

        # Step 3: Get the report (with polling)
        report = self._get_report(file_hash, timeout)
        if not report:
            return None

        logger.info(f"Scan complete for {file_path.name}")
        return self._parse_report(report, upload_result)

    def _upload(self, file_path: Path) -> Optional[Dict[str, Any]]:
        """Upload APK to MobSF."""
        url = f"{self.mobsf_url}/api/v1/upload"

        try:
            with open(file_path, "rb") as f:
                files = {"file": (file_path.name, f, "application/octet-stream")}
                response = requests.post(
                    url,
                    files=files,
                    headers=self.headers,
                    timeout=120,
                )
                response.raise_for_status()
                return response.json()

        except requests.RequestException as e:
            logger.error(f"MobSF upload failed: {e}")
            return None

    def _scan(self, file_hash: str) -> Optional[Dict[str, Any]]:
        """Trigger scan for uploaded APK."""
        url = f"{self.mobsf_url}/api/v1/scan"

        try:
            response = requests.post(
                url,
                data={"hash": file_hash},
                headers=self.headers,
                timeout=60,
            )
            response.raise_for_status()
            return response.json()

        except requests.RequestException as e:
            logger.error(f"MobSF scan trigger failed: {e}")
            return None

    def _wait_for_scan_completion(
        self,
        file_hash: str,
        timeout: int,
        poll_interval: int = 5,
    ) -> bool:
        """Poll scan_status until scanCompleted is true."""
        url = f"{self.mobsf_url}/api/v1/scan_status"
        start_time = time.time()

        while time.time() - start_time < timeout:
            try:
                response = requests.post(
                    url,
                    data={"hash": file_hash},
                    headers=self.headers,
                    timeout=30,
                )

                if response.status_code == 200:
                    status = response.json()
                    if status.get("scanCompleted", False):
                        logger.info(f"Scan completed for {file_hash}")
                        return True
                    logger.debug(f"Scan in progress: {status.get('status', 'unknown')}")

            except requests.RequestException as e:
                logger.warning(f"Error checking scan status: {e}")

            time.sleep(poll_interval)

        logger.error(f"Timeout waiting for scan completion: {file_hash}")
        return False

    def _get_scorecard(self, file_hash: str) -> Optional[Dict[str, Any]]:
        """Get security scorecard from MobSF."""
        url = f"{self.mobsf_url}/api/v1/scorecard"

        try:
            response = requests.post(
                url,
                data={"hash": file_hash},
                headers=self.headers,
                timeout=60,
            )

            if response.status_code == 200:
                return response.json()
            else:
                logger.warning(f"Scorecard request returned {response.status_code}")
                return None

        except requests.RequestException as e:
            logger.warning(f"Error getting scorecard: {e}")
            return None

    def _get_report(
        self,
        file_hash: str,
        timeout: int,
        poll_interval: int = 10,
    ) -> Optional[Dict[str, Any]]:
        """Get scan report after ensuring scan is complete."""
        # First, wait for scan to complete
        if not self._wait_for_scan_completion(file_hash, timeout, poll_interval):
            logger.error(f"Scan did not complete in time for {file_hash}")
            return None

        # Now fetch the report
        url = f"{self.mobsf_url}/api/v1/report_json"

        try:
            response = requests.post(
                url,
                data={"hash": file_hash},
                headers=self.headers,
                timeout=60,
            )

            if response.status_code == 200:
                report = response.json()

                # Also fetch scorecard for additional metrics
                scorecard = self._get_scorecard(file_hash)
                if scorecard:
                    report["_scorecard"] = scorecard

                return report
            else:
                logger.error(f"Failed to get report: {response.status_code}")
                return None

        except requests.RequestException as e:
            logger.error(f"Error getting report: {e}")
            return None

    def _parse_report(
        self,
        report: Dict[str, Any],
        upload_info: Dict[str, Any],
    ) -> Dict[str, Any]:
        """Parse MobSF report into standardized format."""
        # Extract scorecard data if available
        scorecard = report.get("_scorecard", {})

        # Security score and risk rating from scorecard
        security_score = scorecard.get("security_score", report.get("security_score", 0))
        risk_rating = scorecard.get("risk_rating", "")

        # Extract security distribution from appsec
        appsec = report.get("appsec", {})
        security_distribution = {
            "high": len(appsec.get("high", [])),
            "warning": len(appsec.get("warning", [])),
            "info": len(appsec.get("info", [])),
            "secure": len(appsec.get("secure", [])),
            "hotspot": len(appsec.get("hotspot", [])),
        }

        # Extract vulnerability counts from findings
        findings = report.get("findings", {})
        vuln_counts = {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
        }

        # Count by severity
        for category in findings.values():
            if isinstance(category, dict):
                for finding in category.values():
                    if isinstance(finding, dict):
                        severity = finding.get("severity", "").lower()
                        if severity in vuln_counts:
                            vuln_counts[severity] += 1

        # Also count from appsec if findings is empty
        if sum(vuln_counts.values()) == 0:
            vuln_counts["high"] = security_distribution.get("high", 0)
            vuln_counts["medium"] = security_distribution.get("warning", 0)
            vuln_counts["low"] = security_distribution.get("info", 0)

        # Extract permissions
        permissions = report.get("permissions", {})
        dangerous_perms = [
            p for p, info in permissions.items()
            if isinstance(info, dict) and info.get("status") == "dangerous"
        ]

        # Extract privacy risks
        trackers = report.get("trackers", {})
        tracker_list = trackers.get("trackers", []) if isinstance(trackers, dict) else []

        malware_analysis = report.get("malware_analysis", {})
        malware_detected = malware_analysis.get("detected", False) if isinstance(malware_analysis, dict) else False

        # Domain analysis
        domains = report.get("domains", {})
        malicious_domains = []
        if isinstance(domains, dict):
            for domain, info in domains.items():
                if isinstance(info, dict) and info.get("bad", False):
                    malicious_domains.append(domain)

        return {
            "hash": report.get("md5", upload_info.get("hash")),
            "appName": report.get("app_name", "Unknown"),
            "packageName": report.get("package_name", ""),
            "version": report.get("version_name", ""),
            "versionCode": report.get("version_code", ""),
            "minSdk": report.get("min_sdk", ""),
            "targetSdk": report.get("target_sdk", ""),
            "riskScore": self._calculate_risk_score(vuln_counts),
            "securityScore": security_score,
            "riskRating": risk_rating,
            "vulnerabilities": vuln_counts,
            "securityDistribution": security_distribution,
            "permissions": {
                "dangerous": dangerous_perms,
                "total": len(permissions),
            },
            "privacyRisks": {
                "trackers": tracker_list,
                "trackerCount": len(tracker_list),
                "malwareDetected": malware_detected,
                "maliciousDomains": malicious_domains,
            },
            "activities": len(report.get("activities", [])),
            "services": len(report.get("services", [])),
            "receivers": len(report.get("receivers", [])),
            "providers": len(report.get("providers", [])),
            "exportedComponents": report.get("exported_count", 0),
        }

    def _calculate_risk_score(self, vuln_counts: Dict[str, int]) -> float:
        """Calculate a 0-10 risk score based on vulnerability counts."""
        weights = {"critical": 4.0, "high": 2.0, "medium": 0.5, "low": 0.1}
        score = sum(vuln_counts[sev] * weights[sev] for sev in vuln_counts)
        return min(10.0, round(score, 1))

    def health_check(self) -> bool:
        """Check if MobSF is reachable."""
        try:
            response = requests.get(f"{self.mobsf_url}/api/v1/", timeout=10)
            return response.status_code in (200, 401, 403)  # 401/403 means it's up
        except requests.RequestException:
            return False
