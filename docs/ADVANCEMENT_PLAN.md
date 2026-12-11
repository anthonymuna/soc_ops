# NGAO SOC Advancement Plan

## Phase 1: Futuristic UI + Predictive Hardening
- Enhanced cyber/military visual theme (scanlines, neon glows, holographic panels, Orbitron typography)
- Hybrid predictive analysis: statistical forecasting (alert volume, severity trends, MITRE technique progression) + LLM executive narrative
- Dedicated Command Brief view for senior officers with risk heatmaps, 24-72h predictions, and recommended focus areas

## Phase 2: Agent & Multi-Unit Collection
- Wazuh agent deployment templates and documentation per military unit
- Lightweight collector agent (Python) for syslog/Windows events/FIM shipping directly to Kafka
- Site-aware dashboards, alerting, and data partitioning so each unit is a distinct operational domain

## Phase 3: Deeper SIEM & Threat Intelligence
- Correlation rules engine building on existing Sigma + ML detections
- Campaign and threat-actor tracking with persistence
- Optional STIX/TAXII ingest for external threat intel feeds
- Improved bidirectional Wazuh integration (agent status, rule push, active response)

Implementation proceeds in this order with incremental commits.


## Status

- Phase 1 is on master: cyber theme, hybrid forecast, Command Brief on the analyst tab and the executive dashboard.
- Phase 2: `soc.logs.collector` is created with the other topics, the ML service consumes it, and `ngao_collector` is a compose service. Site filters match `site_id` or assets linked to that site.
- Phase 3: alerts that share a source IP inside an hour are stored as campaigns, joined to existing threat-actor profiles, and shown to analysts and commanders. Stored TAXII indicators are matched against live alert source and destination IPs. Wazuh agent status is published every poll. Rule push and active response are off until their env flags are set.
