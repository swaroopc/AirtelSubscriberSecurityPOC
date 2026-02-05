"""DynamoDB storage for APK scan results."""

import logging
import os
from datetime import datetime
from decimal import Decimal
from typing import Any, Dict, List, Optional

import boto3
from botocore.exceptions import ClientError

logger = logging.getLogger(__name__)


class DynamoDBStore:
    """Stores APK scan results in DynamoDB."""

    def __init__(
        self,
        table_name: str = None,
        region: str = None,
    ):
        self.table_name = table_name or os.getenv(
            "DYNAMODB_TABLE", "pc-prod-apk-scan-results"
        )
        self.region = region or os.getenv("AWS_REGION", "ap-south-1")
        self.dynamodb = boto3.resource("dynamodb", region_name=self.region)
        self.table = self.dynamodb.Table(self.table_name)

    def store_scan_result(
        self,
        scan_id: str,
        source_event: Dict[str, Any],
        apk_info: Dict[str, Any],
        s3_info: Dict[str, str],
        scan_result: Dict[str, Any],
    ) -> bool:
        """
        Store a complete scan result.

        Args:
            scan_id: Unique scan identifier
            source_event: Original Kafka event that triggered the scan
            apk_info: APK file information
            s3_info: S3 storage information
            scan_result: MobSF scan results

        Returns:
            True on success, False on failure
        """
        timestamp = int(datetime.utcnow().timestamp() * 1000)

        item = {
            "scanId": scan_id,
            "timestamp": timestamp,
            # Source event info
            "sourceEvent": {
                "eventId": source_event.get("eventId", ""),
                "srcIp": source_event.get("srcIp", ""),
                "destUrl": source_event.get("destUrl", ""),
                "destDomain": source_event.get("destDomain", ""),
                "detectedAt": source_event.get("timestamp", ""),
            },
            # APK info
            "appName": scan_result.get("appName", apk_info.get("fileName", "")),
            "packageName": scan_result.get("packageName", ""),
            "fileName": apk_info.get("fileName", ""),
            "fileSize": apk_info.get("fileSize", 0),
            "fileHash": apk_info.get("fileHash", ""),
            # S3 storage
            "s3Bucket": s3_info.get("bucket", ""),
            "s3Key": s3_info.get("key", ""),
            # MobSF results
            "riskScore": Decimal(str(scan_result.get("riskScore", 0))),
            "securityScore": scan_result.get("securityScore", 0),
            "vulnerabilities": self._convert_to_decimal(
                scan_result.get("vulnerabilities", {})
            ),
            "permissions": scan_result.get("permissions", {}),
            "version": scan_result.get("version", ""),
            "minSdk": scan_result.get("minSdk", ""),
            "targetSdk": scan_result.get("targetSdk", ""),
            # Status
            "status": "COMPLETED",
            "completedAt": datetime.utcnow().isoformat() + "Z",
        }

        try:
            self.table.put_item(Item=item)
            logger.info(f"Stored scan result: {scan_id}")
            return True

        except ClientError as e:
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
        timestamp = int(datetime.utcnow().timestamp() * 1000)

        item = {
            "scanId": scan_id,
            "timestamp": timestamp,
            "sourceEvent": {
                "eventId": source_event.get("eventId", ""),
                "srcIp": source_event.get("srcIp", ""),
                "destUrl": source_event.get("destUrl", ""),
                "detectedAt": source_event.get("timestamp", ""),
            },
            "fileName": source_event.get("fileName", ""),
            "status": "FAILED",
            "errorMessage": error_message,
            "failedStage": stage,
            "failedAt": datetime.utcnow().isoformat() + "Z",
        }

        try:
            self.table.put_item(Item=item)
            logger.info(f"Stored failed scan: {scan_id}")
            return True

        except ClientError as e:
            logger.error(f"Failed to store failed scan result: {e}")
            return False

    def get_scan_result(self, scan_id: str) -> Optional[Dict[str, Any]]:
        """Retrieve a scan result by ID."""
        try:
            response = self.table.get_item(Key={"scanId": scan_id})
            return response.get("Item")
        except ClientError as e:
            logger.error(f"Failed to get scan result: {e}")
            return None

    def get_recent_scans(self, limit: int = 50) -> List[Dict[str, Any]]:
        """Get most recent scan results."""
        try:
            response = self.table.scan(Limit=limit)
            items = response.get("Items", [])
            # Sort by timestamp descending
            return sorted(items, key=lambda x: x.get("timestamp", 0), reverse=True)
        except ClientError as e:
            logger.error(f"Failed to get recent scans: {e}")
            return []

    def _convert_to_decimal(self, obj: Any) -> Any:
        """Convert floats to Decimal for DynamoDB compatibility."""
        if isinstance(obj, float):
            return Decimal(str(obj))
        elif isinstance(obj, dict):
            return {k: self._convert_to_decimal(v) for k, v in obj.items()}
        elif isinstance(obj, list):
            return [self._convert_to_decimal(v) for v in obj]
        return obj
