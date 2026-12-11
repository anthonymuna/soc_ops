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
