"""APK file downloader using wget/curl - simulates real-world APK interception."""

import hashlib
import logging
import os
import subprocess
from pathlib import Path
from typing import Optional, Tuple
from urllib.parse import urlparse

logger = logging.getLogger(__name__)

# Directory for downloaded APKs
APK_DOWNLOAD_DIR = Path("/tmp/apks")


class APKDownloader:
    """
    Downloads APK files from detected URLs using wget/curl.

    This simulates the real-world scenario where:
    1. FTDv firewall detects APK download in network traffic
    2. Syslog is sent to Kafka with the detected URL
    3. This downloader fetches the APK for analysis
    """

    def __init__(self, download_dir: Path = APK_DOWNLOAD_DIR):
        self.download_dir = download_dir
        self.download_dir.mkdir(parents=True, exist_ok=True)

    def download(
        self,
        url: str,
        filename: Optional[str] = None,
        timeout: int = 300,
    ) -> Tuple[Optional[Path], Optional[str]]:
        """
        Download APK from URL using wget (fallback to curl).

        Args:
            url: URL to download from (extracted from FTDv syslog)
            filename: Optional custom filename, otherwise extracted from URL
            timeout: Download timeout in seconds

        Returns:
            Tuple of (file_path, sha256_hash) or (None, None) on failure
        """
        if not filename:
            filename = self._extract_filename(url)

        if not filename:
            filename = f"unknown_{hashlib.md5(url.encode()).hexdigest()[:8]}.apk"

        file_path = self.download_dir / filename

        logger.info(f"[APK-DETECTOR] Detected APK download from: {self._extract_domain(url)}")
        logger.info(f"[APK-DETECTOR] Full URL: {url}")
        logger.info(f"[APK-DETECTOR] Initiating download to: {file_path}")

        # Try wget first, then curl as fallback
        success = self._download_with_wget(url, file_path, timeout)

        if not success:
            logger.warning("[APK-DETECTOR] wget failed, trying curl...")
            success = self._download_with_curl(url, file_path, timeout)

        if not success:
            logger.error(f"[APK-DETECTOR] Failed to download APK from {url}")
            return None, None

        # Calculate SHA256 hash of downloaded file
        file_hash = self._calculate_hash(file_path)
        file_size = file_path.stat().st_size if file_path.exists() else 0

        logger.info(f"[APK-DETECTOR] Download complete!")
        logger.info(f"[APK-DETECTOR]   File: {filename}")
        logger.info(f"[APK-DETECTOR]   Size: {file_size:,} bytes")
        logger.info(f"[APK-DETECTOR]   SHA256: {file_hash[:32]}...")

        return file_path, file_hash

    def _download_with_wget(self, url: str, file_path: Path, timeout: int) -> bool:
        """Download using wget command."""
        try:
            cmd = [
                "wget",
                "--quiet",
                "--timeout", str(timeout),
                "--tries", "3",
                "--user-agent", "Mozilla/5.0 (Linux; Android 12) AppleWebKit/537.36",
                "-O", str(file_path),
                url
            ]

            logger.info(f"[APK-DETECTOR] Executing: wget -O {file_path.name} {url[:50]}...")

            result = subprocess.run(
                cmd,
                capture_output=True,
                timeout=timeout + 30,
            )

            if result.returncode == 0 and file_path.exists() and file_path.stat().st_size > 0:
                return True

            if result.stderr:
                logger.warning(f"[APK-DETECTOR] wget stderr: {result.stderr.decode()[:200]}")

            return False

        except subprocess.TimeoutExpired:
            logger.error("[APK-DETECTOR] wget timed out")
            return False
        except FileNotFoundError:
            logger.warning("[APK-DETECTOR] wget not found, will try curl")
            return False
        except Exception as e:
            logger.error(f"[APK-DETECTOR] wget error: {e}")
            return False

    def _download_with_curl(self, url: str, file_path: Path, timeout: int) -> bool:
        """Download using curl command."""
        try:
            cmd = [
                "curl",
                "--silent",
                "--show-error",
                "--location",  # Follow redirects
                "--max-time", str(timeout),
                "--retry", "3",
                "--user-agent", "Mozilla/5.0 (Linux; Android 12) AppleWebKit/537.36",
                "-o", str(file_path),
                url
            ]

            logger.info(f"[APK-DETECTOR] Executing: curl -o {file_path.name} {url[:50]}...")

            result = subprocess.run(
                cmd,
                capture_output=True,
                timeout=timeout + 30,
            )

            if result.returncode == 0 and file_path.exists() and file_path.stat().st_size > 0:
                return True

            if result.stderr:
                logger.warning(f"[APK-DETECTOR] curl stderr: {result.stderr.decode()[:200]}")

            return False

        except subprocess.TimeoutExpired:
            logger.error("[APK-DETECTOR] curl timed out")
            return False
        except FileNotFoundError:
            logger.error("[APK-DETECTOR] curl not found")
            return False
        except Exception as e:
            logger.error(f"[APK-DETECTOR] curl error: {e}")
            return False

    def _calculate_hash(self, file_path: Path) -> Optional[str]:
        """Calculate SHA256 hash of file."""
        try:
            sha256 = hashlib.sha256()
            with open(file_path, "rb") as f:
                for chunk in iter(lambda: f.read(8192), b""):
                    sha256.update(chunk)
            return sha256.hexdigest()
        except Exception as e:
            logger.error(f"[APK-DETECTOR] Failed to calculate hash: {e}")
            return None

    def _extract_filename(self, url: str) -> Optional[str]:
        """Extract filename from URL."""
        try:
            parsed = urlparse(url)
            path = parsed.path
            if path:
                filename = os.path.basename(path)
                if filename and filename.lower().endswith(".apk"):
                    return filename
        except Exception:
            pass
        return None

    def _extract_domain(self, url: str) -> str:
        """Extract domain from URL."""
        try:
            parsed = urlparse(url)
            return parsed.netloc
        except Exception:
            return "unknown"

    def cleanup(self, file_path: Path) -> None:
        """Remove downloaded file after processing."""
        try:
            if file_path.exists():
                file_path.unlink()
                logger.debug(f"[APK-DETECTOR] Cleaned up: {file_path}")
        except Exception as e:
            logger.warning(f"[APK-DETECTOR] Failed to cleanup {file_path}: {e}")
