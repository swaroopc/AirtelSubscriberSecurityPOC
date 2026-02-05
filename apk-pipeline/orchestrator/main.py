"""Main orchestrator for APK detection pipeline."""

import logging
import os
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Dict

from apk_downloader import APKDownloader
from kafka_consumer import FirewallLogConsumer
from minio_uploader import MinIOUploader
from mobsf_scanner import MobSFScanner
from postgres_store import PostgresStore

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)],
)
logger = logging.getLogger(__name__)


class APKOrchestrator:
    """Orchestrates the APK detection and scanning pipeline."""

    def __init__(self):
        self.consumer = FirewallLogConsumer()
        self.downloader = APKDownloader()
        self.minio_uploader = MinIOUploader()
        self.scanner = MobSFScanner()
        self.db_store = PostgresStore()

    def start(self) -> None:
        """Start the orchestrator pipeline."""
        logger.info("Starting APK Detection Pipeline Orchestrator")

        # Wait for services to be ready
        self._wait_for_services()

        # Connect to Kafka
        if not self.consumer.connect():
            logger.error("Failed to connect to Kafka. Exiting.")
            sys.exit(1)

        logger.info("Pipeline ready. Listening for APK detection events...")

        # Start consuming and processing
        try:
            self.consumer.consume(self.process_apk_event)
        except KeyboardInterrupt:
            logger.info("Shutting down orchestrator...")
        finally:
            self.consumer.close()

    def _wait_for_services(self, max_wait: int = 120) -> None:
        """Wait for dependent services to be available."""
        logger.info("Checking service dependencies...")

        # Check MinIO
        start = time.time()
        while time.time() - start < max_wait:
            if self.minio_uploader.health_check():
                logger.info("MinIO service is available")
                break
            logger.warning("MinIO not available, retrying...")
            time.sleep(5)
        else:
            logger.warning("MinIO may not be available, continuing anyway...")

        # Check PostgreSQL
        start = time.time()
        while time.time() - start < max_wait:
            if self.db_store.health_check():
                logger.info("PostgreSQL service is available")
                break
            logger.warning("PostgreSQL not available, retrying...")
            time.sleep(5)
        else:
            logger.warning("PostgreSQL may not be available, continuing anyway...")

        # Check MobSF
        start = time.time()
        while time.time() - start < 30:  # Shorter timeout for MobSF
            if self.scanner.health_check():
                logger.info("MobSF service is available")
                break
            logger.warning("MobSF not available, retrying...")
            time.sleep(5)
        else:
            logger.warning("MobSF may not be available, continuing anyway...")

    def process_apk_event(self, event: Dict[str, Any]) -> None:
        """Process a single APK detection event."""
        event_id = event.get("eventId", "unknown")
        filename = event.get("fileName", "unknown.apk")
        dest_url = event.get("destUrl", "")

        logger.info(f"Processing APK event {event_id}: {filename}")

        # Generate scan ID
        timestamp = int(datetime.utcnow().timestamp() * 1000)
        scan_id = f"scan_{timestamp}_{filename.replace('.apk', '').replace(' ', '_')}"

        try:
            # Step 1: Download APK
            logger.info(f"[{scan_id}] Step 1: Downloading APK from {dest_url}")
            file_path, file_hash = self.downloader.download(dest_url, filename)

            if not file_path:
                self._handle_failure(scan_id, event, "Download failed", "DOWNLOAD")
                return

            apk_info = {
                "fileName": filename,
                "fileSize": file_path.stat().st_size if file_path.exists() else 0,
                "fileHash": file_hash,
            }

            # Step 1.5: Check if APK was previously scanned (SHA deduplication)
            logger.info(f"[{scan_id}] Checking for existing scan with hash {file_hash[:16]}...")
            existing_scan = self.db_store.check_hash_exists(file_hash)

            if existing_scan:
                logger.info(
                    f"[{scan_id}] APK already scanned! "
                    f"Previous scan: {existing_scan.get('scan_id')} "
                    f"(Risk Score: {existing_scan.get('risk_score', 'N/A')}). "
                    f"Skipping re-scan."
                )
                # Cleanup downloaded file since we're skipping
                self.downloader.cleanup(file_path)
                return

            logger.info(f"[{scan_id}] New APK detected. Proceeding with scan...")

            # Step 2: Upload to MinIO
            logger.info(f"[{scan_id}] Step 2: Uploading to MinIO")
            object_key = self.minio_uploader.upload(file_path)

            if not object_key:
                self._handle_failure(scan_id, event, "MinIO upload failed", "MINIO_UPLOAD")
                return

            storage_info = {
                "bucket": self.minio_uploader.bucket,
                "key": object_key,
            }

            # Step 3: Scan with MobSF
            logger.info(f"[{scan_id}] Step 3: Scanning with MobSF")
            scan_result = self.scanner.scan_apk(file_path)

            if not scan_result:
                # MobSF scan failed, but we can still store partial results
                logger.warning(f"[{scan_id}] MobSF scan failed, storing partial result")
                scan_result = {
                    "appName": filename.replace(".apk", ""),
                    "packageName": "",
                    "riskScore": 0,
                    "securityScore": 0,
                    "vulnerabilities": {"critical": 0, "high": 0, "medium": 0, "low": 0},
                    "permissions": {"dangerous": [], "total": 0},
                }

            # Step 4: Store results in PostgreSQL
            logger.info(f"[{scan_id}] Step 4: Storing results in PostgreSQL")
            success = self.db_store.store_scan_result(
                scan_id=scan_id,
                source_event=event,
                apk_info=apk_info,
                storage_info=storage_info,
                scan_result=scan_result,
            )

            if success:
                logger.info(
                    f"[{scan_id}] Pipeline complete! "
                    f"Risk Score: {scan_result.get('riskScore', 'N/A')}"
                )
            else:
                logger.error(f"[{scan_id}] Failed to store results")

            # Cleanup local file
            self.downloader.cleanup(file_path)

        except Exception as e:
            logger.exception(f"[{scan_id}] Unexpected error: {e}")
            self._handle_failure(scan_id, event, str(e), "UNKNOWN")

    def _handle_failure(
        self,
        scan_id: str,
        event: Dict[str, Any],
        error: str,
        stage: str,
    ) -> None:
        """Handle and record a pipeline failure."""
        logger.error(f"[{scan_id}] Pipeline failed at {stage}: {error}")
        self.db_store.store_failed_scan(scan_id, event, error, stage)


def main():
    """Entry point."""
    orchestrator = APKOrchestrator()
    orchestrator.start()


if __name__ == "__main__":
    main()
