"""
mitmproxy addon to capture ALL browsing traffic and publish to Kafka.

This script intercepts all HTTP/HTTPS traffic and:
1. Logs all URLs visited by the browser
2. Publishes ALL traffic events to Kafka
3. Marks APK downloads with fileType="APK" for downstream processing
4. The Kafka consumer will filter and process only APK events
"""

import json
import logging
import os
import sys
import uuid
from datetime import datetime
from urllib.parse import urlparse

from mitmproxy import http, ctx

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)],
)
logger = logging.getLogger("traffic-interceptor")

# Kafka configuration
KAFKA_BROKER = os.getenv("KAFKA_BROKER", "kafka:9092")
KAFKA_TOPIC = os.getenv("KAFKA_TOPIC", "firewall-logs")

# APK detection patterns
APK_CONTENT_TYPES = [
    "application/vnd.android.package-archive",
    "application/octet-stream",  # Sometimes APKs are served with this
]
APK_URL_PATTERNS = [".apk", "download/app", "/apk/"]

# Content-type to fileType mapping
CONTENT_TYPE_MAP = {
    "text/html": "HTML",
    "application/json": "JSON",
    "text/javascript": "JS",
    "application/javascript": "JS",
    "text/css": "CSS",
    "image/png": "IMAGE",
    "image/jpeg": "IMAGE",
    "image/gif": "IMAGE",
    "image/webp": "IMAGE",
    "image/svg+xml": "IMAGE",
    "font/woff": "FONT",
    "font/woff2": "FONT",
    "application/font-woff": "FONT",
    "application/font-woff2": "FONT",
    "video/mp4": "VIDEO",
    "audio/mpeg": "AUDIO",
    "application/pdf": "PDF",
    "application/xml": "XML",
    "text/xml": "XML",
    "application/vnd.android.package-archive": "APK",
}

# Kafka producer (lazy initialization)
_producer = None


def get_producer():
    """Get or create Kafka producer."""
    global _producer
    if _producer is None:
        try:
            from kafka import KafkaProducer
            _producer = KafkaProducer(
                bootstrap_servers=KAFKA_BROKER,
                value_serializer=lambda v: json.dumps(v).encode("utf-8"),
                acks="all",
            )
            logger.info(f"Connected to Kafka broker at {KAFKA_BROKER}")
        except Exception as e:
            logger.error(f"Failed to connect to Kafka: {e}")
            return None
    return _producer


def is_apk_download(flow: http.HTTPFlow) -> bool:
    """Check if the response is an APK file download."""
    if not flow.response:
        return False

    # Check content-type header
    content_type = flow.response.headers.get("content-type", "").lower()
    for apk_type in APK_CONTENT_TYPES:
        if apk_type in content_type:
            # For octet-stream, also check URL pattern
            if apk_type == "application/octet-stream":
                url = flow.request.pretty_url.lower()
                if any(pattern in url for pattern in APK_URL_PATTERNS):
                    return True
            else:
                return True

    # Check content-disposition header for .apk filename
    content_disp = flow.response.headers.get("content-disposition", "").lower()
    if ".apk" in content_disp:
        return True

    # Check URL for .apk extension
    url = flow.request.pretty_url.lower()
    if url.endswith(".apk") or ".apk?" in url:
        return True

    return False


def get_file_type(flow: http.HTTPFlow) -> str:
    """Determine file type from content-type header."""
    if not flow.response:
        return "UNKNOWN"

    # Check if it's an APK first
    if is_apk_download(flow):
        return "APK"

    content_type = flow.response.headers.get("content-type", "").lower()

    # Extract the main content type (before any parameters like charset)
    if ";" in content_type:
        content_type = content_type.split(";")[0].strip()

    # Look up in our mapping
    for ct, ft in CONTENT_TYPE_MAP.items():
        if ct in content_type:
            return ft

    # Default based on content-type category
    if content_type.startswith("text/"):
        return "TEXT"
    elif content_type.startswith("image/"):
        return "IMAGE"
    elif content_type.startswith("video/"):
        return "VIDEO"
    elif content_type.startswith("audio/"):
        return "AUDIO"
    elif content_type.startswith("application/"):
        return "BINARY"

    return "OTHER"


def extract_filename(flow: http.HTTPFlow) -> str:
    """Extract filename from response or URL."""
    if flow.response:
        # Try content-disposition header first
        content_disp = flow.response.headers.get("content-disposition", "")
        if "filename=" in content_disp:
            try:
                filename = content_disp.split("filename=")[1].strip('"\'')
                if filename:
                    return filename
            except Exception:
                pass

    # Extract from URL
    parsed = urlparse(flow.request.pretty_url)
    path = parsed.path
    if path:
        filename = path.split("/")[-1]
        if filename:
            # Remove query parameters
            filename = filename.split("?")[0]
            if filename:
                return filename

    return ""


def publish_event(flow: http.HTTPFlow, file_type: str):
    """Publish traffic event to Kafka."""
    producer = get_producer()
    if producer is None:
        return

    parsed = urlparse(flow.request.pretty_url)
    filename = extract_filename(flow)

    # Get response info
    if flow.response:
        status_code = flow.response.status_code
        content_type = flow.response.headers.get("content-type", "")[:100]
        content_length = flow.response.headers.get("content-length", "0")
        try:
            file_size = int(content_length) if content_length else 0
        except ValueError:
            file_size = len(flow.response.content) if flow.response.content else 0
    else:
        status_code = 0
        content_type = ""
        file_size = 0

    # Get client IP (the Android emulator)
    client_ip = flow.client_conn.peername[0] if flow.client_conn.peername else "unknown"
    client_port = flow.client_conn.peername[1] if flow.client_conn.peername else 0

    # Determine event type and action
    if file_type == "APK":
        event_type = "FILE_DETECTED"
        action = "DETECTED"
    else:
        event_type = "CONNECTION"
        action = "ALLOW" if status_code < 400 else "BLOCKED"

    event = {
        "eventId": f"evt_{uuid.uuid4().hex[:12]}",
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "eventType": event_type,
        "srcIp": client_ip,
        "srcPort": client_port,
        "destDomain": parsed.netloc,
        "destUrl": flow.request.pretty_url,
        "destPort": 443 if flow.request.scheme == "https" else 80,
        "protocol": flow.request.scheme.upper(),
        "method": flow.request.method,
        "statusCode": status_code,
        "contentType": content_type,
        "fileType": file_type,
        "fileName": filename,
        "fileSize": file_size,
        "action": action,
        "userAgent": flow.request.headers.get("user-agent", "")[:200],
        "referer": flow.request.headers.get("referer", "")[:200],
        "sessionId": f"sess_{uuid.uuid4().hex[:8]}",
        "source": "mitmproxy",
    }

    try:
        future = producer.send(KAFKA_TOPIC, value=event)
        future.get(timeout=10)

        if file_type == "APK":
            logger.info(f"[KAFKA] APK EVENT: {filename} from {parsed.netloc}")
        else:
            logger.debug(f"[KAFKA] {file_type} event: {parsed.netloc}{parsed.path[:50]}")

    except Exception as e:
        logger.error(f"Failed to publish to Kafka: {e}")


class TrafficInterceptorAddon:
    """mitmproxy addon for capturing all traffic and publishing to Kafka."""

    def __init__(self):
        self.request_count = 0
        self.event_count = 0
        self.apk_count = 0
        logger.info("=" * 60)
        logger.info("Traffic Interceptor Addon initialized")
        logger.info(f"Kafka Broker: {KAFKA_BROKER}")
        logger.info(f"Kafka Topic: {KAFKA_TOPIC}")
        logger.info("All traffic will be published to Kafka")
        logger.info("APK events will be marked with fileType=APK")
        logger.info("=" * 60)

    def request(self, flow: http.HTTPFlow):
        """Log all requests."""
        self.request_count += 1
        url = flow.request.pretty_url

        # Log the request (truncate long URLs)
        logger.info(f"[REQUEST #{self.request_count}] {flow.request.method} {url[:100]}")

    def response(self, flow: http.HTTPFlow):
        """Process all responses and publish to Kafka."""
        url = flow.request.pretty_url
        status = flow.response.status_code
        content_type = flow.response.headers.get("content-type", "")[:50]
        content_length = flow.response.headers.get("content-length", "?")

        # Determine file type
        file_type = get_file_type(flow)

        # Log the response
        logger.info(f"[RESPONSE] {status} {file_type} ({content_length} bytes) - {url[:80]}")

        # Special logging for APK downloads
        if file_type == "APK" and status == 200:
            self.apk_count += 1
            filename = extract_filename(flow)
            file_size = len(flow.response.content) if flow.response.content else 0

            logger.info("=" * 60)
            logger.info(f"[APK DETECTED #{self.apk_count}]")
            logger.info(f"  URL: {url}")
            logger.info(f"  Filename: {filename}")
            logger.info(f"  Size: {file_size:,} bytes")
            logger.info(f"  Content-Type: {content_type}")
            logger.info("=" * 60)

        # Publish ALL events to Kafka (only successful responses)
        if status == 200:
            self.event_count += 1
            publish_event(flow, file_type)

            # Periodic stats logging
            if self.event_count % 100 == 0:
                logger.info(f"[STATS] Total events: {self.event_count}, APKs: {self.apk_count}")


# Register the addon
addons = [TrafficInterceptorAddon()]
