"""
mitmproxy addon to capture ALL browsing traffic and publish to Kafka.
Marks only .apk file downloads with fileType="APK"
"""

import json
import logging
import os
import sys
import uuid
from datetime import datetime
from urllib.parse import urlparse, unquote

from mitmproxy import http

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
    """Check if the response is an APK file download - only .apk extension."""
    if not flow.response:
        return False

    # Check content-type for APK
    content_type = flow.response.headers.get("content-type", "").lower()
    if "android.package-archive" in content_type:
        return True

    # Check URL for .apk extension
    url = flow.request.pretty_url.lower()
    parsed_path = urlparse(url).path
    if parsed_path.endswith(".apk"):
        return True

    # Check content-disposition for .apk filename
    content_disp = flow.response.headers.get("content-disposition", "").lower()
    if ".apk" in content_disp and ".xapk" not in content_disp:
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

    # Extract the main content type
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
        content_disp = flow.response.headers.get("content-disposition", "")
        if "filename=" in content_disp:
            try:
                filename = content_disp.split("filename=")[1]
                filename = filename.strip().strip('"').strip("'").strip()
                if filename.lower().startswith("utf-8''"):
                    filename = filename.split("''", 1)[1]
                filename = unquote(filename)
                if filename:
                    return filename
            except Exception:
                pass

    # Extract from URL path
    parsed = urlparse(flow.request.pretty_url)
    path = parsed.path
    if path:
        filename = path.split("/")[-1]
        if filename:
            filename = filename.split("?")[0]
            filename = unquote(filename)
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

    client_ip = flow.client_conn.peername[0] if flow.client_conn.peername else "unknown"
    client_port = flow.client_conn.peername[1] if flow.client_conn.peername else 0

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

    except Exception as e:
        logger.error(f"Failed to publish to Kafka: {e}")


class TrafficInterceptorAddon:
    """mitmproxy addon for capturing all traffic and publishing to Kafka."""

    def __init__(self):
        self.request_count = 0
        self.event_count = 0
        self.apk_count = 0
        logger.info("=" * 60)
        logger.info("Traffic Interceptor Addon (v3 - APK only)")
        logger.info(f"Kafka: {KAFKA_BROKER} / {KAFKA_TOPIC}")
        logger.info("Only .apk files will be marked as APK")
        logger.info("=" * 60)

    def request(self, flow: http.HTTPFlow):
        self.request_count += 1
        logger.info(f"[REQUEST #{self.request_count}] {flow.request.method} {flow.request.pretty_url[:100]}")

    def response(self, flow: http.HTTPFlow):
        status = flow.response.status_code
        content_length = flow.response.headers.get("content-length", "?")
        file_type = get_file_type(flow)

        logger.info(f"[RESPONSE] {status} {file_type} ({content_length} bytes) - {flow.request.pretty_url[:80]}")

        if file_type == "APK" and status in (200, 206):
            self.apk_count += 1
            filename = extract_filename(flow)
            logger.info("=" * 60)
            logger.info(f"[APK DETECTED #{self.apk_count}] {filename}")
            logger.info("=" * 60)

        if status in (200, 206):
            self.event_count += 1
            publish_event(flow, file_type)

            if self.event_count % 100 == 0:
                logger.info(f"[STATS] Events: {self.event_count}, APKs: {self.apk_count}")


addons = [TrafficInterceptorAddon()]
