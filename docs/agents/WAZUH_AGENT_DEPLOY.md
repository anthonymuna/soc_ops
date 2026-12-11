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

Set `NGAO_SITE_ID` to the site **name** shown in the dashboard site list (or that site's numeric id). The wazuh connector stamps the same value on every event it publishes. The analyst site filter matches either that stamp or agents already linked to the site in the asset registry.

One collector process is one unit. Run another container with a different `NGAO_SITE_ID` for the next unit. Point it at the central Kafka broker.

## 4. Verify

```bash
docker logs ngao-wazuh-connector --tail 20
curl -s http://localhost:8000/health
```

New documents should appear in Elasticsearch under the `ngao-logs-*` indices within one scan cycle (15 seconds).

## 5. Agent status, rule push, active response

The connector publishes each agent's status to `soc.status.wazuh` every poll. The Campaigns view reads `ngao-wazuh-agents`.

To push a custom rule once at connector start, drop XML in `wazuh_connector/rules/` and set:

```bash
WAZUH_RULE_FILE=/rules/local_rules.xml
WAZUH_RESTART_ON_RULE_PUSH=false
```

Leave restart false unless you accept a manager restart. Active response stays off unless you set `WAZUH_ACTIVE_RESPONSE=true` on the responder and `DRY_RUN=false`. The command defaults to `firewall-drop` against all agents.

## 6. Campaigns and TAXII

Correlated source-IP campaigns are written to `ngao-campaigns` and shown on the Campaigns tab and the executive dashboard. To pull a STIX 2.1 collection, set `TAXII_SERVER_URL` and `TAXII_COLLECTION_ID`, then use Sync TAXII on the Campaigns tab or `python manage.py ingest_taxii`.
