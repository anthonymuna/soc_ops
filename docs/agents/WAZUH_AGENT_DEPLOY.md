# Deploy NGAO collection to another military unit

Each unit runs its own Wazuh agent (preferred) or the lightweight NGAO collector. Logs land in the central Kafka topic and are analyzed by the existing ML service.

## 1. Preferred: Wazuh agent

On the unit endpoint (Linux):

```bash
curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH | sudo gpg --dearmor -o /usr/share/keyrings/wazuh.gpg
echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" | sudo tee /etc/apt/sources.list.d/wazuh.list
sudo apt update && sudo apt install -y wazuh-agent
sudo sed -i "s/MANAGER_IP/<wazuh-manager-ip>/" /var/ossec/etc/ossec.conf
sudo systemctl enable --now wazuh-agent
```

Set the agent name to the unit, for example `unit-bravo-fw`. The existing `wazuh_connector` already polls the manager API and indexer and publishes to `soc.logs.wazuh`.

Windows: install the official Wazuh agent MSI and set `WAZUH_MANAGER` to the same manager address before the service starts.

## 2. Fallback: lightweight collector

Use this when the unit cannot run a full Wazuh agent but can ship syslog or a local log file.

```bash
cd collectors/ngao_collector
docker build -t ngao-collector .
docker run -d --name ngao-collector \
  -e NGAO_SITE_ID=unit-bravo \
  -e KAFKA_BOOTSTRAP_SERVERS=<soc-host>:9092 \
  -e WATCH_FILE=/var/log/auth.log \
  -p 5514:5514/udp \
  -v /var/log/auth.log:/var/log/auth.log:ro \
  ngao-collector
```

Point the unit firewall or syslog-ng at `udp://<collector-host>:5514`.

## 3. Site identity

`NGAO_SITE_ID` must match a site registered in the Django reports/sites API. The analyst dashboard site selector then filters that unit.

## 4. Verify

```bash
docker logs ngao-wazuh-connector --tail 20
curl -s http://localhost:8000/health
```

New documents should appear in Elasticsearch under the `ngao-logs-*` indices within one scan cycle (15 seconds).
