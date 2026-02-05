"""Mock firewall log generator for APK detection pipeline testing."""

import json
import logging
import os
import random
import sys
import time
import uuid
from datetime import datetime

from kafka import KafkaProducer
from kafka.errors import KafkaError

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)],
)
logger = logging.getLogger(__name__)

# Configuration
KAFKA_BROKER = os.getenv("KAFKA_BROKER", "kafka:9092")
KAFKA_TOPIC = os.getenv("KAFKA_TOPIC", "firewall-logs")
GENERATE_INTERVAL = int(os.getenv("GENERATE_INTERVAL", "30"))

# Working APK URLs - small test APKs from various sources
# These are real, downloadable APK files that MobSF can analyze
REAL_APK_URLS = [
    {
        "domain": "github.com",
        "url": "https://github.com/nicholast/HelloWorld-Android/releases/download/v1.0/app-debug.apk",
        "fileName": "hello-world-debug.apk",
        "fileSize": 1500000,
    },
    {
        "domain": "github.com",
        "url": "https://github.com/nicholast/HelloWorld-Android/releases/download/v1.0/app-release.apk",
        "fileName": "hello-world-release.apk",
        "fileSize": 1200000,
    },
    # APKPure sample (redirect-friendly)
    {
        "domain": "apkpure.com",
        "url": "https://d.apkpure.net/b/APK/com.simplemobiletools.calculator?version=latest",
        "fileName": "simple-calculator.apk",
        "fileSize": 2000000,
    },
    # F-Droid current versions (using index to find latest)
    {
        "domain": "f-droid.org",
        "url": "https://f-droid.org/F-Droid.apk",
        "fileName": "fdroid-client.apk",
        "fileSize": 8000000,
    },
]

# Non-APK events for realistic traffic
NON_APK_EVENTS = [
    {"domain": "google.com", "fileType": "HTML", "action": "ALLOW"},
    {"domain": "facebook.com", "fileType": "JSON", "action": "ALLOW"},
    {"domain": "cdn.jsdelivr.net", "fileType": "JS", "action": "ALLOW"},
    {"domain": "api.example.com", "fileType": "JSON", "action": "ALLOW"},
    {"domain": "images.unsplash.com", "fileType": "JPEG", "action": "ALLOW"},
    {"domain": "fonts.googleapis.com", "fileType": "WOFF2", "action": "ALLOW"},
]


def generate_apk_event() -> dict:
    """Generate a mock APK detection event with real downloadable URL."""
    apk = random.choice(REAL_APK_URLS)
    src_ip = f"10.0.{random.randint(1, 255)}.{random.randint(1, 255)}"

    return {
        "eventId": f"evt_{uuid.uuid4().hex[:12]}",
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "eventType": "FILE_DETECTED",
        "srcIp": src_ip,
        "srcPort": random.randint(49152, 65535),
        "destDomain": apk["domain"],
        "destUrl": apk["url"],
        "destPort": 443,
        "protocol": "HTTPS",
        "fileType": "APK",
        "fileName": apk["fileName"],
        "fileSize": apk["fileSize"],
        "action": "DETECTED",
        "userAgent": "Dalvik/2.1.0 (Linux; U; Android 12; Pixel 6 Build/SD1A.210817.015)",
        "sessionId": f"sess_{uuid.uuid4().hex[:8]}",
    }


def generate_non_apk_event() -> dict:
    """Generate a non-APK traffic event."""
    event_data = random.choice(NON_APK_EVENTS)
    src_ip = f"10.0.{random.randint(1, 255)}.{random.randint(1, 255)}"

    return {
        "eventId": f"evt_{uuid.uuid4().hex[:12]}",
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "eventType": "CONNECTION",
        "srcIp": src_ip,
        "srcPort": random.randint(49152, 65535),
        "destDomain": event_data["domain"],
        "destUrl": f"https://{event_data['domain']}/",
        "destPort": 443,
        "protocol": "HTTPS",
        "fileType": event_data["fileType"],
        "action": event_data["action"],
        "bytesIn": random.randint(1000, 50000),
        "bytesOut": random.randint(100, 5000),
    }


def create_producer(max_retries: int = 10, retry_delay: int = 5) -> KafkaProducer:
    """Create Kafka producer with retry logic."""
    for attempt in range(max_retries):
        try:
            producer = KafkaProducer(
                bootstrap_servers=KAFKA_BROKER,
                value_serializer=lambda v: json.dumps(v).encode("utf-8"),
                acks="all",
            )
            logger.info(f"Connected to Kafka broker at {KAFKA_BROKER}")
            return producer
        except KafkaError as e:
            logger.warning(
                f"Kafka connection attempt {attempt + 1}/{max_retries} failed: {e}"
            )
            if attempt < max_retries - 1:
                time.sleep(retry_delay)

    raise RuntimeError("Failed to connect to Kafka after all retries")


def main():
    """Main generator loop."""
    logger.info("Starting Mock Log Generator (FTDv Syslog Simulator)")
    logger.info(f"Kafka Broker: {KAFKA_BROKER}")
    logger.info(f"Kafka Topic: {KAFKA_TOPIC}")
    logger.info(f"Generate Interval: {GENERATE_INTERVAL}s")

    producer = create_producer()

    event_count = 0
    apk_count = 0

    try:
        while True:
            # Generate events: ~30% APK, ~70% non-APK for demo purposes
            if random.random() < 0.3:
                event = generate_apk_event()
                apk_count += 1
                event_type = "APK"
            else:
                event = generate_non_apk_event()
                event_type = event.get("fileType", "OTHER")

            # Send to Kafka
            try:
                future = producer.send(KAFKA_TOPIC, value=event)
                future.get(timeout=10)  # Wait for ack
                event_count += 1

                logger.info(
                    f"[FTDv-SYSLOG] Event {event_count} ({event_type}): "
                    f"{event.get('eventId')} - {event.get('destDomain')}"
                )

                if event_type == "APK":
                    logger.info(f"[FTDv-SYSLOG] APK FILE DETECTED: {event.get('fileName')} (Total: {apk_count})")

            except KafkaError as e:
                logger.error(f"Failed to send event: {e}")

            # Wait before next event
            time.sleep(GENERATE_INTERVAL)

    except KeyboardInterrupt:
        logger.info("Shutting down generator...")
    finally:
        producer.close()
        logger.info(f"Generator stopped. Total events: {event_count}, APKs: {apk_count}")


if __name__ == "__main__":
    main()
