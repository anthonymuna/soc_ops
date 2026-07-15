export function getAgentName(log) {
  if (!log) return 'N/A';
  return log.agent_name || log.agent?.name || log.hostname || log.computer_name || 'N/A';
}

export function getSrcIp(log) {
  if (!log) return null;
  return log.src_ip || log.source_ip || log.source?.ip || log.data?.srcip || log.data?.src_ip || log.data?.source_ip || null;
}

export function getDstIp(log) {
  if (!log) return null;
  return (
    log.dst_ip ||
    log.dest_ip ||
    log.destination_ip ||
    log.asset_ip ||
    log.agent_ip ||
    log.agent?.ip ||
    log.agent?.ip_address ||
    log.agent?.address ||
    log.host?.ip ||
    log.host_ip ||
    log.computer_ip ||
    log.data?.destip ||
    log.data?.dstip ||
    log.data?.dst_ip ||
    log.data?.destination_ip ||
    log.data?.agent?.ip ||
    log.data?.agent_ip ||
    null
  );
}

export function getMessage(log) {
  if (!log) return '';
  return log.wazuh_description || log.rule?.description || log.message || log.full_log || JSON.stringify(log.raw || log.data || log);
}

export function getEventType(log) {
  if (!log) return 'syslog';
  return log.event_type || log.rule?.description || log.decoder?.name || 'syslog';
}

export function getAlertId(log) {
  if (!log) return Math.random().toString();
  return log.id || log._id || `${log.ml_detected_at || log['@timestamp']}-${getSrcIp(log)}-${getEventType(log)}`;
}
