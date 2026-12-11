#!/bin/bash
set -e

# Start the Kafka broker in the background
/etc/confluent/docker/run &
KAFKA_PID=$!

echo "Waiting for Kafka to start listening on 9092..."
while ! nc -z localhost 9092; do
  sleep 1
done

echo "Kafka is up. Creating topics..."

for topic in soc.logs.wazuh soc.logs.fortisiem soc.logs.umbrella soc.logs.collector; do
  kafka-topics --create \
    --bootstrap-server localhost:9092 \
    --topic "$topic" \
    --partitions 1 \
    --replication-factor 1 \
    --if-not-exists
done

echo "Topics created. Waiting for Kafka to finish."

wait $KAFKA_PID
