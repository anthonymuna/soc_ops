"""Lightweight NGAO collector.

Ships syslog lines or a watched log file to Kafka when a full Wazuh agent
is not available. One process, one site id, one topic.
"""
import json
import os
import socket
import time
from datetime import datetime, timezone
from pathlib import Path

from confluent_kafka import Producer

SITE_ID = os.getenv("NGAO_SITE_ID", "unit-unknown")
KAFKA = os.getenv("KAFKA_BOOTSTRAP_SERVERS", "kafka:9092")
TOPIC = os.getenv("NGAO_LOG_TOPIC", "soc.logs.collector")
SYSLOG_PORT = int(os.getenv("SYSLOG_UDP_PORT", "5514"))
WATCH_FILE = os.getenv("WATCH_FILE", "")
POLL_SECONDS = int(os.getenv("POLL_SECONDS", "5"))


def now():
    return datetime.now(timezone.utc).isoformat()


def envelope(event_type, message, extra=None):
    doc = {
        "@timestamp": now(),
        "ingested_at": now(),
        "source": "ngao_collector",
        "connector": "collector",
        "site_id": SITE_ID,
        "event_type": event_type,
        "message": message,
        "severity": "info",
        "threat_category": "normal",
        "protocol": "udp" if event_type == "syslog" else "other",
        "bytes": len(message.encode("utf-8", errors="replace")),
        "src_port": 0,
        "dst_port": SYSLOG_PORT if event_type == "syslog" else 0,
        "connection_count": 1,
    }
    if extra:
        doc.update(extra)
    return doc


def main():
    producer = Producer({"bootstrap.servers": KAFKA, "acks": 1, "linger.ms": 50})
    print(f"ngao-collector site={SITE_ID} kafka={KAFKA} topic={TOPIC}")

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("0.0.0.0", SYSLOG_PORT))
    sock.settimeout(1.0)
    offset = 0
    if WATCH_FILE and Path(WATCH_FILE).exists():
        offset = Path(WATCH_FILE).stat().st_size

    while True:
        try:
            data, addr = sock.recvfrom(65535)
            line = data.decode("utf-8", errors="replace").strip()
            doc = envelope("syslog", line, {"src_ip": addr[0]})
            producer.produce(TOPIC, key=SITE_ID.encode(), value=json.dumps(doc).encode())
        except socket.timeout:
            pass

        if WATCH_FILE:
            path = Path(WATCH_FILE)
            if path.exists():
                size = path.stat().st_size
                if size < offset:
                    offset = 0
                if size > offset:
                    with path.open("r", errors="replace") as fh:
                        fh.seek(offset)
                        for line in fh:
                            line = line.strip()
                            if not line:
                                continue
                            producer.produce(
                                TOPIC,
                                key=SITE_ID.encode(),
                                value=json.dumps(envelope("file_tail", line, {"path": str(path)})).encode(),
                            )
                        offset = fh.tell()
        producer.poll(0)
        time.sleep(0.05 if WATCH_FILE else POLL_SECONDS)


if __name__ == "__main__":
    main()
