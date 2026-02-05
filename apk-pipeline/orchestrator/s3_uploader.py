"""S3 uploader for APK files."""

import logging
import os
from datetime import datetime
from pathlib import Path
from typing import Optional

import boto3
from botocore.exceptions import ClientError

logger = logging.getLogger(__name__)


class S3Uploader:
    """Uploads APK files to AWS S3."""

    def __init__(
        self,
        bucket: str = None,
        region: str = None,
    ):
        self.bucket = bucket or os.getenv("S3_BUCKET", "pc-prod-mobile-apps")
        self.region = region or os.getenv("AWS_REGION", "ap-south-1")
        self.s3_client = boto3.client("s3", region_name=self.region)

    def upload(
        self,
        file_path: Path,
        key_prefix: str = "apks",
    ) -> Optional[str]:
        """
        Upload APK file to S3.

        Args:
            file_path: Local path to the APK file
            key_prefix: S3 key prefix (folder)

        Returns:
            S3 key on success, None on failure
        """
        if not file_path.exists():
            logger.error(f"File not found: {file_path}")
            return None

        # Generate S3 key with date organization
        date_str = datetime.utcnow().strftime("%Y-%m-%d")
        s3_key = f"{key_prefix}/{date_str}/{file_path.name}"

        logger.info(f"Uploading {file_path} to s3://{self.bucket}/{s3_key}")

        try:
            self.s3_client.upload_file(
                str(file_path),
                self.bucket,
                s3_key,
                ExtraArgs={
                    "ContentType": "application/vnd.android.package-archive",
                    "Metadata": {
                        "uploaded-by": "apk-pipeline-orchestrator",
                        "upload-timestamp": datetime.utcnow().isoformat(),
                    },
                },
            )

            logger.info(f"Successfully uploaded to s3://{self.bucket}/{s3_key}")
            return s3_key

        except ClientError as e:
            logger.error(f"Failed to upload to S3: {e}")
            return None

    def get_presigned_url(self, s3_key: str, expiration: int = 3600) -> Optional[str]:
        """Generate a presigned URL for the uploaded APK."""
        try:
            url = self.s3_client.generate_presigned_url(
                "get_object",
                Params={"Bucket": self.bucket, "Key": s3_key},
                ExpiresIn=expiration,
            )
            return url
        except ClientError as e:
            logger.error(f"Failed to generate presigned URL: {e}")
            return None
