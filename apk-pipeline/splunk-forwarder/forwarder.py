"""Kafka to Splunk forwarder for firewall logs."""

import json
import logging
import os
import sys
import time
from datetime import datetime
from typing import Optional

import requests
from kafka import KafkaConsumer
from kafka.errors import KafkaError

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)],
)
logger = logging.getLogger(__name__)

# Kafka configuration
KAFKA_BROKER = os.getenv("KAFKA_BROKER", "kafka:9092")
KAFKA_TOPIC = os.getenv("KAFKA_TOPIC", "firewall-logs")
KAFKA_GROUP_ID = os.getenv("KAFKA_GROUP_ID", "splunk-forwarder-group")

# Splunk configuration
SPLUNK_HEC_URL = os.getenv("SPLUNK_HEC_URL", "http://splunk:8088/services/collector/event")
SPLUNK_HEC_TOKEN = os.getenv("SPLUNK_HEC_TOKEN", "apk-pipeline-hec-token-2024")
SPLUNK_INDEX = os.getenv("SPLUNK_INDEX", "firewall_logs")
SPLUNK_SOURCETYPE = os.getenv("SPLUNK_SOURCETYPE", "apk_pipeline_event")

# Batching configuration
BATCH_SIZE = int(os.getenv("BATCH_SIZE", "10"))
BATCH_TIMEOUT_SECONDS = int(os.getenv("BATCH_TIMEOUT_SECONDS", "5"))


def create_consumer(max_retries: int = 10, retry_delay: int = 5) -> KafkaConsumer:
    """Create Kafka consumer with retry logic."""
    for attempt in range(max_retries):
        try:
            consumer = KafkaConsumer(
                KAFKA_TOPIC,
                bootstrap_servers=KAFKA_BROKER,
                group_id=KAFKA_GROUP_ID,
                auto_offset_reset="earliest",
                enable_auto_commit=True,
                value_deserializer=lambda m: json.loads(m.decode("utf-8")),
                consumer_timeout_ms=BATCH_TIMEOUT_SECONDS * 1000,
            )
            logger.info(f"Connected to Kafka broker at {KAFKA_BROKER}")
            return consumer
        except KafkaError as e:
            logger.warning(
                f"Kafka connection attempt {attempt + 1}/{max_retries} failed: {e}"
            )
            if attempt < max_retries - 1:
                time.sleep(retry_delay)

    raise RuntimeError("Failed to connect to Kafka after all retries")


def parse_timestamp(event: dict) -> Optional[float]:
    """Parse ISO timestamp to epoch seconds for Splunk."""
    timestamp_str = event.get("timestamp")
    if not timestamp_str:
        return None

    try:
        # Handle ISO format with Z suffix
        if timestamp_str.endswith("Z"):
            timestamp_str = timestamp_str[:-1] + "+00:00"
        dt = datetime.fromisoformat(timestamp_str)
        return dt.timestamp()
    except (ValueError, TypeError) as e:
        logger.warning(f"Failed to parse timestamp '{timestamp_str}': {e}")
        return None


def send_to_splunk(events: list, max_retries: int = 3) -> bool:
    """Send batch of events to Splunk HEC."""
    if not events:
        return True

    headers = {
        "Authorization": f"Splunk {SPLUNK_HEC_TOKEN}",
        "Content-Type": "application/json",
    }

    # Build HEC payload - one JSON object per event, newline-separated
    payload_parts = []
    for event in events:
        hec_event = {
            "event": event,
            "index": SPLUNK_INDEX,
            "sourcetype": SPLUNK_SOURCETYPE,
            "source": "kafka:firewall-logs",
        }

        # Add timestamp if available
        epoch_time = parse_timestamp(event)
        if epoch_time:
            hec_event["time"] = epoch_time

        payload_parts.append(json.dumps(hec_event))

    payload = "\n".join(payload_parts)

    for attempt in range(max_retries):
        try:
            response = requests.post(
                SPLUNK_HEC_URL,
                headers=headers,
                data=payload,
                timeout=30,
            )

            if response.status_code == 200:
                logger.info(f"Successfully sent {len(events)} events to Splunk")
                return True
            else:
                logger.warning(
                    f"Splunk HEC returned {response.status_code}: {response.text}"
                )

        except requests.RequestException as e:
            logger.warning(
                f"Splunk connection attempt {attempt + 1}/{max_retries} failed: {e}"
            )

        if attempt < max_retries - 1:
            time.sleep(2 ** attempt)  # Exponential backoff

    logger.error(f"Failed to send {len(events)} events to Splunk after {max_retries} attempts")
    return False


def wait_for_splunk(max_retries: int = 30, retry_delay: int = 10) -> bool:
    """Wait for Splunk HEC to be available."""
    logger.info("Waiting for Splunk HEC to be available...")

    headers = {
        "Authorization": f"Splunk {SPLUNK_HEC_TOKEN}",
        "Content-Type": "application/json",
    }

    for attempt in range(max_retries):
        try:
            # Send a test event to check HEC availability
            test_payload = json.dumps({
                "event": {"test": "connection", "forwarder": "startup"},
                "index": SPLUNK_INDEX,
                "sourcetype": SPLUNK_SOURCETYPE,
            })

            response = requests.post(
                SPLUNK_HEC_URL,
                headers=headers,
                data=test_payload,
                timeout=10,
            )

            if response.status_code == 200:
                logger.info("Splunk HEC is available")
                return True
            else:
                logger.warning(
                    f"Splunk HEC check {attempt + 1}/{max_retries}: "
                    f"status {response.status_code}"
                )

        except requests.RequestException as e:
            logger.warning(
                f"Splunk HEC check {attempt + 1}/{max_retries} failed: {e}"
            )

        time.sleep(retry_delay)

    logger.error("Splunk HEC not available after all retries")
    return False


def main():
    """Main forwarder loop."""
    logger.info("Starting Kafka to Splunk Forwarder")
    logger.info(f"Kafka Broker: {KAFKA_BROKER}")
    logger.info(f"Kafka Topic: {KAFKA_TOPIC}")
    logger.info(f"Kafka Group: {KAFKA_GROUP_ID}")
    logger.info(f"Splunk HEC URL: {SPLUNK_HEC_URL}")
    logger.info(f"Splunk Index: {SPLUNK_INDEX}")
    logger.info(f"Batch Size: {BATCH_SIZE}, Timeout: {BATCH_TIMEOUT_SECONDS}s")

    # Wait for Splunk to be ready
    if not wait_for_splunk():
        logger.error("Exiting: Splunk HEC not available")
        sys.exit(1)

    consumer = create_consumer()

    event_count = 0
    batch = []
    batch_start_time = time.time()

    try:
        while True:
            try:
                # Poll for messages with timeout
                for message in consumer:
                    event = message.value
                    batch.append(event)
                    event_count += 1

                    logger.debug(
                        f"Buffered event {event_count}: {event.get('eventId', 'unknown')}"
                    )

                    # Send batch if full
                    if len(batch) >= BATCH_SIZE:
                        send_to_splunk(batch)
                        batch = []
                        batch_start_time = time.time()

            except StopIteration:
                # Consumer timeout - check if we need to flush
                pass

            # Flush batch on timeout if there are pending events
            if batch and (time.time() - batch_start_time) >= BATCH_TIMEOUT_SECONDS:
                logger.info(f"Flushing {len(batch)} events on timeout")
                send_to_splunk(batch)
                batch = []
                batch_start_time = time.time()

    except KeyboardInterrupt:
        logger.info("Shutting down forwarder...")
    finally:
        # Flush remaining events
        if batch:
            logger.info(f"Flushing final {len(batch)} events")
            send_to_splunk(batch)

        consumer.close()
        logger.info(f"Forwarder stopped. Total events forwarded: {event_count}")


if __name__ == "__main__":
    main()
