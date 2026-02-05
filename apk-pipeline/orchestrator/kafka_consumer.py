"""Kafka consumer for firewall logs with APK filtering."""

import json
import logging
import os
from typing import Callable, Optional

from kafka import KafkaConsumer
from kafka.errors import KafkaError

logger = logging.getLogger(__name__)


class FirewallLogConsumer:
    """Consumes firewall log events from Kafka and filters for APK detections."""

    def __init__(
        self,
        broker: str = None,
        topic: str = None,
        group_id: str = "apk-orchestrator-group",
    ):
        self.broker = broker or os.getenv("KAFKA_BROKER", "kafka:9092")
        self.topic = topic or os.getenv("KAFKA_TOPIC", "firewall-logs")
        self.group_id = group_id
        self.consumer: Optional[KafkaConsumer] = None

    def connect(self, max_retries: int = 10, retry_delay: int = 5) -> bool:
        """Connect to Kafka broker with retry logic."""
        import time

        for attempt in range(max_retries):
            try:
                self.consumer = KafkaConsumer(
                    self.topic,
                    bootstrap_servers=self.broker,
                    group_id=self.group_id,
                    auto_offset_reset="earliest",
                    enable_auto_commit=True,
                    value_deserializer=lambda m: json.loads(m.decode("utf-8")),
                    consumer_timeout_ms=1000,
                )
                logger.info(f"Connected to Kafka broker at {self.broker}")
                return True
            except KafkaError as e:
                logger.warning(
                    f"Kafka connection attempt {attempt + 1}/{max_retries} failed: {e}"
                )
                if attempt < max_retries - 1:
                    time.sleep(retry_delay)

        logger.error("Failed to connect to Kafka after all retries")
        return False

    def consume(self, callback: Callable[[dict], None]) -> None:
        """Consume messages and invoke callback for APK events only."""
        if not self.consumer:
            raise RuntimeError("Consumer not connected. Call connect() first.")

        logger.info(f"Starting to consume from topic: {self.topic}")

        while True:
            try:
                # Poll for messages
                for message in self.consumer:
                    event = message.value
                    logger.debug(f"Received event: {event.get('eventId', 'unknown')}")

                    # Filter for APK file type only
                    if self._is_apk_event(event):
                        logger.info(
                            f"APK detected: {event.get('fileName', 'unknown')} "
                            f"from {event.get('destDomain', 'unknown')}"
                        )
                        try:
                            callback(event)
                        except Exception as e:
                            logger.error(f"Error processing APK event: {e}")
                    else:
                        logger.debug(
                            f"Skipping non-APK event: {event.get('fileType', 'unknown')}"
                        )

            except KafkaError as e:
                logger.error(f"Kafka error while consuming: {e}")
                import time

                time.sleep(5)

    def _is_apk_event(self, event: dict) -> bool:
        """Check if event is an APK detection event."""
        file_type = event.get("fileType", "").upper()
        action = event.get("action", "").upper()
        dest_url = event.get("destUrl", "")

        # Check file type or URL extension
        is_apk = file_type == "APK" or dest_url.lower().endswith(".apk")
        is_detected = action in ("DETECTED", "ALLOW", "DOWNLOAD")

        return is_apk and is_detected

    def close(self) -> None:
        """Close the consumer connection."""
        if self.consumer:
            self.consumer.close()
            logger.info("Kafka consumer closed")
