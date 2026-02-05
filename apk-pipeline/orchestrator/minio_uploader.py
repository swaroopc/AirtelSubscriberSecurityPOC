"""MinIO uploader for APK files (S3-compatible storage)."""

import logging
import os
from datetime import datetime
from pathlib import Path
from typing import Optional

from minio import Minio
from minio.error import S3Error

logger = logging.getLogger(__name__)


class MinIOUploader:
    """Uploads APK files to MinIO (S3-compatible storage)."""

    def __init__(
        self,
        endpoint: str = None,
        access_key: str = None,
        secret_key: str = None,
        bucket: str = None,
        secure: bool = None,
    ):
        self.endpoint = endpoint or os.getenv("MINIO_ENDPOINT", "minio:9000")
        self.access_key = access_key or os.getenv("MINIO_ACCESS_KEY", "minioadmin")
        self.secret_key = secret_key or os.getenv("MINIO_SECRET_KEY", "minioadmin123")
        self.bucket = bucket or os.getenv("MINIO_BUCKET", "apk-files")

        secure_env = os.getenv("MINIO_SECURE", "false")
        self.secure = secure if secure is not None else secure_env.lower() == "true"

        self.client = Minio(
            self.endpoint,
            access_key=self.access_key,
            secret_key=self.secret_key,
            secure=self.secure,
        )

    def upload(
        self,
        file_path: Path,
        key_prefix: str = "apks",
    ) -> Optional[str]:
        """
        Upload APK file to MinIO.

        Args:
            file_path: Local path to the APK file
            key_prefix: Object key prefix (folder)

        Returns:
            Object key on success, None on failure
        """
        if not file_path.exists():
            logger.error(f"File not found: {file_path}")
            return None

        # Generate object key with date organization
        date_str = datetime.utcnow().strftime("%Y-%m-%d")
        object_key = f"{key_prefix}/{date_str}/{file_path.name}"

        logger.info(f"Uploading {file_path} to minio://{self.bucket}/{object_key}")

        try:
            # Ensure bucket exists
            if not self.client.bucket_exists(self.bucket):
                self.client.make_bucket(self.bucket)
                logger.info(f"Created bucket: {self.bucket}")

            # Upload file
            self.client.fput_object(
                self.bucket,
                object_key,
                str(file_path),
                content_type="application/vnd.android.package-archive",
                metadata={
                    "uploaded-by": "apk-pipeline-orchestrator",
                    "upload-timestamp": datetime.utcnow().isoformat(),
                },
            )

            logger.info(f"Successfully uploaded to minio://{self.bucket}/{object_key}")
            return object_key

        except S3Error as e:
            logger.error(f"Failed to upload to MinIO: {e}")
            return None

    def get_presigned_url(self, object_key: str, expiration: int = 3600) -> Optional[str]:
        """Generate a presigned URL for the uploaded APK."""
        from datetime import timedelta

        try:
            url = self.client.presigned_get_object(
                self.bucket,
                object_key,
                expires=timedelta(seconds=expiration),
            )
            return url
        except S3Error as e:
            logger.error(f"Failed to generate presigned URL: {e}")
            return None

    def health_check(self) -> bool:
        """Check if MinIO is reachable."""
        try:
            self.client.list_buckets()
            return True
        except Exception as e:
            logger.error(f"MinIO health check failed: {e}")
            return False
