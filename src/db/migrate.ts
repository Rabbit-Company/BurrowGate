import { config } from "../config.ts";
import { DEFAULT_ERROR_HTML_TEMPLATE, DEFAULT_ERROR_JSON_FIELDS } from "../services/error-response-service.ts";
import { DEFAULT_CHALLENGE_HTML_TEMPLATE } from "../services/challenge-page-service.ts";
import { db } from "./client.ts";

const schema = `
CREATE TABLE IF NOT EXISTS sites (
  id VARCHAR(64) PRIMARY KEY,
  name VARCHAR(255) NOT NULL,
  public_host VARCHAR(255) NOT NULL UNIQUE,
  origin_type VARCHAR(16) NOT NULL DEFAULT 'proxy',
  origin_url TEXT NOT NULL,
  origin_signing_secret TEXT NOT NULL,
  ip_extraction_preset VARCHAR(32) NOT NULL DEFAULT 'direct',
  enabled INTEGER NOT NULL DEFAULT 1,
  session_ttl_seconds INTEGER NOT NULL,
  challenge_policy_json TEXT NOT NULL,
  challenge_auto_ban_enabled INTEGER NOT NULL DEFAULT 0,
  challenge_auto_ban_max_failures INTEGER NOT NULL DEFAULT 5,
  challenge_auto_ban_seconds INTEGER NOT NULL DEFAULT 3600,
  default_access_mode VARCHAR(32) NOT NULL DEFAULT 'challenge',
  event_retention_days INTEGER NOT NULL DEFAULT 7,
  default_ip_action VARCHAR(32) NOT NULL DEFAULT 'inherit',
  default_country_action VARCHAR(32) NOT NULL DEFAULT 'inherit',
  error_response_mode VARCHAR(16) NOT NULL DEFAULT 'json',
  error_html_template TEXT NULL,
  error_json_fields_json TEXT NULL,
	challenge_html_template TEXT NULL,
  challenge_html_templates_json TEXT NULL,
  challenge_text_overrides_json TEXT NULL,
  challenge_csp_overrides_json TEXT NULL,
  health_check_enabled INTEGER NOT NULL DEFAULT 0,
  health_check_path VARCHAR(2048) NOT NULL DEFAULT '/health',
  health_check_interval_seconds INTEGER NOT NULL DEFAULT 10,
  health_check_timeout_ms INTEGER NOT NULL DEFAULT 3000,
  health_check_failure_threshold INTEGER NOT NULL DEFAULT 3,
  health_check_recovery_threshold INTEGER NOT NULL DEFAULT 2,
  health_check_failure_mode VARCHAR(16) NOT NULL DEFAULT 'monitor',
  health_alert_enabled INTEGER NOT NULL DEFAULT 0,
  health_alert_provider VARCHAR(16) NOT NULL DEFAULT 'generic',
  health_alert_webhook_url TEXT NULL,
  health_alert_webhook_secret TEXT NULL,
  load_balancing_algorithm VARCHAR(32) NOT NULL DEFAULT 'failover',
  load_balancing_affinity INTEGER NOT NULL DEFAULT 1,
  outbound_fetch_protocol VARCHAR(16) NOT NULL DEFAULT 'http1',
  websocket_policy_json TEXT NULL,
  http_policy_json TEXT NULL,
	bot_policy_json TEXT NULL,
  network_privacy_policy_json TEXT NULL,
  crowdsec_policy_json TEXT NULL,
  created_at BIGINT NOT NULL,
  updated_at BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS route_policies (
  id VARCHAR(64) PRIMARY KEY,
  site_id VARCHAR(64) NOT NULL,
  name VARCHAR(255) NOT NULL,
  path_pattern TEXT NOT NULL,
  methods_json TEXT NOT NULL,
  access_mode VARCHAR(32) NOT NULL,
  challenge_policy_json TEXT NULL,
  rate_limit_enabled INTEGER NOT NULL DEFAULT 0,
  rate_limit_algorithm VARCHAR(32) NOT NULL DEFAULT 'sliding-window',
  rate_limit_window_ms BIGINT NOT NULL DEFAULT 60000,
  rate_limit_max INTEGER NOT NULL DEFAULT 60,
  rate_limit_refill_rate INTEGER NOT NULL DEFAULT 1,
  rate_limit_refill_interval_ms BIGINT NOT NULL DEFAULT 1000,
  rate_limit_precision_ms INTEGER NOT NULL DEFAULT 100,
  rate_limit_key_mode VARCHAR(32) NOT NULL DEFAULT 'ip',
  rate_limit_key_header VARCHAR(255) NULL,
  rate_limit_scope VARCHAR(32) NOT NULL DEFAULT 'policy',
  websocket_policy_json TEXT NULL,
  http_policy_json TEXT NULL,
	bot_policy_json TEXT NULL,
  network_privacy_policy_json TEXT NULL,
  crowdsec_policy_json TEXT NULL,
  priority INTEGER NOT NULL DEFAULT 0,
  enabled INTEGER NOT NULL DEFAULT 1,
  created_at BIGINT NOT NULL,
  updated_at BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS access_sessions (
  id VARCHAR(64) PRIMARY KEY,
  site_id VARCHAR(64) NOT NULL,
  token_hash VARCHAR(64) NOT NULL UNIQUE,
  initial_ip VARCHAR(128) NOT NULL,
  last_ip VARCHAR(128) NOT NULL,
  user_agent_hash VARCHAR(64) NOT NULL,
  created_at BIGINT NOT NULL,
  last_seen_at BIGINT NOT NULL,
  expires_at BIGINT NOT NULL,
  revoked_at BIGINT NULL,
  verification_summary_json TEXT NOT NULL,
  request_count BIGINT NOT NULL DEFAULT 0,
  country_code VARCHAR(2) NULL,
  asn BIGINT NULL,
  asn_org VARCHAR(255) NULL,
  access_user_id VARCHAR(64) NULL,
  authenticated_at BIGINT NULL,
  origin_id VARCHAR(64) NULL
);
CREATE TABLE IF NOT EXISTS access_users (
  id VARCHAR(64) PRIMARY KEY,
  username VARCHAR(255) NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  created_at BIGINT NOT NULL,
  updated_at BIGINT NOT NULL,
  totp_required INTEGER NOT NULL DEFAULT 0,
  totp_secret_encrypted TEXT NULL,
  totp_enrolled_at BIGINT NULL,
  api_token_hash VARCHAR(64) NULL,
  api_token_created_at BIGINT NULL
);
CREATE TABLE IF NOT EXISTS site_access_settings (
  site_id VARCHAR(64) PRIMARY KEY,
  enabled INTEGER NOT NULL DEFAULT 0,
  send_username_to_upstream INTEGER NOT NULL DEFAULT 0,
  session_verification_token_hash VARCHAR(64) NULL,
  session_verification_token_created_at BIGINT NULL,
  created_at BIGINT NOT NULL,
  updated_at BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS site_access_users (
  site_id VARCHAR(64) NOT NULL,
  user_id VARCHAR(64) NOT NULL,
  created_at BIGINT NOT NULL,
  PRIMARY KEY (site_id, user_id)
);
CREATE TABLE IF NOT EXISTS access_webauthn_credentials (
  id VARCHAR(64) PRIMARY KEY,
  user_id VARCHAR(64) NOT NULL,
  site_id VARCHAR(64) NOT NULL,
  rp_id VARCHAR(255) NOT NULL,
  credential_id TEXT NOT NULL,
  credential_id_hash VARCHAR(64) NOT NULL UNIQUE,
  public_key TEXT NOT NULL,
  sign_count BIGINT NOT NULL DEFAULT 0,
  transports_json TEXT NULL,
  aaguid VARCHAR(64) NULL,
  device_type VARCHAR(16) NULL,
  backed_up INTEGER NOT NULL DEFAULT 0,
  nickname VARCHAR(255) NULL,
  created_at BIGINT NOT NULL,
  last_used_at BIGINT NULL,
  updated_at BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS challenge_flows (
  id VARCHAR(64) PRIMARY KEY,
  site_id VARCHAR(64) NOT NULL,
  return_path TEXT NOT NULL,
  client_ip VARCHAR(128) NOT NULL,
  user_agent_hash VARCHAR(64) NOT NULL,
  current_step INTEGER NOT NULL DEFAULT 0,
  policy_json TEXT NOT NULL,
  status VARCHAR(32) NOT NULL,
  created_at BIGINT NOT NULL,
  expires_at BIGINT NOT NULL,
  completed_at BIGINT NULL
);
CREATE TABLE IF NOT EXISTS challenge_steps (
  id VARCHAR(64) PRIMARY KEY,
  flow_id VARCHAR(64) NOT NULL,
  step_index INTEGER NOT NULL,
  provider VARCHAR(128) NOT NULL,
  config_json TEXT NOT NULL,
  private_data_json TEXT NOT NULL,
  public_data_json TEXT NOT NULL,
  status VARCHAR(32) NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  created_at BIGINT NOT NULL,
  expires_at BIGINT NOT NULL,
  completed_at BIGINT NULL,
  UNIQUE(flow_id, step_index)
);
CREATE TABLE IF NOT EXISTS challenge_consumptions (
  step_id VARCHAR(64) PRIMARY KEY,
  consumed_at BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS ip_rules (
  id VARCHAR(64) PRIMARY KEY,
  site_id VARCHAR(64) NOT NULL,
  network_cidr VARCHAR(160) NOT NULL,
  action VARCHAR(32) NOT NULL,
  reason TEXT NOT NULL,
  created_at BIGINT NOT NULL,
  expires_at BIGINT NULL
);
CREATE TABLE IF NOT EXISTS country_rules (
  id VARCHAR(64) PRIMARY KEY,
  site_id VARCHAR(64) NOT NULL,
  country_code VARCHAR(2) NOT NULL,
  action VARCHAR(32) NOT NULL,
  reason TEXT NOT NULL,
  created_at BIGINT NOT NULL,
  expires_at BIGINT NULL,
  UNIQUE(site_id, country_code)
);
CREATE TABLE IF NOT EXISTS asn_rules (
  id VARCHAR(64) PRIMARY KEY,
  site_id VARCHAR(64) NOT NULL,
  asn BIGINT NOT NULL,
  action VARCHAR(32) NOT NULL,
  reason TEXT NOT NULL,
  created_at BIGINT NOT NULL,
  expires_at BIGINT NULL,
  UNIQUE(site_id, asn)
);
CREATE TABLE IF NOT EXISTS route_ip_rules (
  id VARCHAR(64) PRIMARY KEY,
  route_policy_id VARCHAR(64) NOT NULL,
  network_cidr VARCHAR(160) NOT NULL,
  action VARCHAR(32) NOT NULL,
  reason TEXT NOT NULL,
  created_at BIGINT NOT NULL,
  expires_at BIGINT NULL
);
CREATE TABLE IF NOT EXISTS route_country_rules (
  id VARCHAR(64) PRIMARY KEY,
  route_policy_id VARCHAR(64) NOT NULL,
  country_code VARCHAR(2) NOT NULL,
  action VARCHAR(32) NOT NULL,
  reason TEXT NOT NULL,
  created_at BIGINT NOT NULL,
  expires_at BIGINT NULL,
  UNIQUE(route_policy_id, country_code)
);
CREATE TABLE IF NOT EXISTS route_asn_rules (
  id VARCHAR(64) PRIMARY KEY,
  route_policy_id VARCHAR(64) NOT NULL,
  asn BIGINT NOT NULL,
  action VARCHAR(32) NOT NULL,
  reason TEXT NOT NULL,
  created_at BIGINT NOT NULL,
  expires_at BIGINT NULL,
  UNIQUE(route_policy_id, asn)
);
CREATE TABLE IF NOT EXISTS stream_ip_rules (
  id VARCHAR(64) PRIMARY KEY,
  stream_id VARCHAR(64) NOT NULL,
  network_cidr VARCHAR(160) NOT NULL,
  action VARCHAR(32) NOT NULL,
  reason TEXT NOT NULL,
  created_at BIGINT NOT NULL,
  expires_at BIGINT NULL
);
CREATE TABLE IF NOT EXISTS stream_country_rules (
  id VARCHAR(64) PRIMARY KEY,
  stream_id VARCHAR(64) NOT NULL,
  country_code VARCHAR(2) NOT NULL,
  action VARCHAR(32) NOT NULL,
  reason TEXT NOT NULL,
  created_at BIGINT NOT NULL,
  expires_at BIGINT NULL,
  UNIQUE(stream_id, country_code)
);
CREATE TABLE IF NOT EXISTS stream_asn_rules (
  id VARCHAR(64) PRIMARY KEY,
  stream_id VARCHAR(64) NOT NULL,
  asn BIGINT NOT NULL,
  action VARCHAR(32) NOT NULL,
  reason TEXT NOT NULL,
  created_at BIGINT NOT NULL,
  expires_at BIGINT NULL,
  UNIQUE(stream_id, asn)
);
CREATE TABLE IF NOT EXISTS request_events (
  id VARCHAR(64) PRIMARY KEY,
  site_id VARCHAR(64) NOT NULL,
  session_id VARCHAR(64) NULL,
  ip VARCHAR(128) NOT NULL,
  method VARCHAR(16) NOT NULL,
  path TEXT NOT NULL,
  path_only VARCHAR(2048) NULL,
  status INTEGER NOT NULL,
  decision VARCHAR(64) NOT NULL,
  latency_ms INTEGER NOT NULL,
  country_code VARCHAR(2) NULL,
  asn BIGINT NULL,
  asn_org VARCHAR(255) NULL,
  origin_id VARCHAR(64) NULL,
	cache_status VARCHAR(16) NULL,
	protection_status VARCHAR(16) NULL,
	protection_rule_id VARCHAR(128) NULL,
	protection_category VARCHAR(64) NULL,
	protection_severity VARCHAR(16) NULL,
	protection_ruleset_id VARCHAR(128) NULL,
	protection_ruleset_version VARCHAR(64) NULL,
	protection_matches_json TEXT NULL,
	access_username VARCHAR(255) NULL,
	origin_username VARCHAR(255) NULL,
	referer TEXT NULL,
	referer_host VARCHAR(255) NULL,
	bot_id VARCHAR(64) NULL,
	bot_name VARCHAR(128) NULL,
	bot_category VARCHAR(32) NULL,
	bot_verified INTEGER NULL,
	network_privacy_json TEXT NULL,
	crowdsec_json TEXT NULL,
  created_at BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS bandwidth_minutes (
  site_id VARCHAR(64) NOT NULL,
  bucket_start BIGINT NOT NULL,
  ip VARCHAR(128) NOT NULL,
  country_code VARCHAR(2) NOT NULL DEFAULT 'ZZ',
  protocol VARCHAR(16) NOT NULL,
  client_received_bytes BIGINT NOT NULL DEFAULT 0,
  client_sent_bytes BIGINT NOT NULL DEFAULT 0,
  upstream_sent_bytes BIGINT NOT NULL DEFAULT 0,
  upstream_received_bytes BIGINT NOT NULL DEFAULT 0,
  PRIMARY KEY (site_id, bucket_start, ip, country_code, protocol)
);
CREATE TABLE IF NOT EXISTS api_tokens (
  id VARCHAR(64) PRIMARY KEY,
  user_id VARCHAR(64) NOT NULL,
  name VARCHAR(100) NOT NULL,
  token_hash VARCHAR(64) NOT NULL UNIQUE,
  token_prefix VARCHAR(16) NOT NULL,
  created_at BIGINT NOT NULL,
  expires_at BIGINT NULL
);
CREATE TABLE IF NOT EXISTS admin_sessions (
  id VARCHAR(64) PRIMARY KEY,
  token_hash VARCHAR(64) NOT NULL UNIQUE,
  username VARCHAR(255) NOT NULL,
  created_at BIGINT NOT NULL,
  expires_at BIGINT NOT NULL,
  last_seen_at BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS admin_users (
  id VARCHAR(64) PRIMARY KEY,
  username VARCHAR(255) NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  role VARCHAR(32) NOT NULL DEFAULT 'member',
  totp_secret_encrypted TEXT NULL,
  totp_enrolled_at BIGINT NULL,
  must_enroll_totp INTEGER NOT NULL DEFAULT 1,
  enabled INTEGER NOT NULL DEFAULT 1,
  created_at BIGINT NOT NULL,
  updated_at BIGINT NOT NULL,
  created_by_user_id VARCHAR(64) NULL
);
CREATE TABLE IF NOT EXISTS admin_recovery_codes (
  id VARCHAR(64) PRIMARY KEY,
  user_id VARCHAR(64) NOT NULL,
  code_hash VARCHAR(64) NOT NULL,
  created_at BIGINT NOT NULL,
  used_at BIGINT NULL
);
CREATE TABLE IF NOT EXISTS admin_webauthn_credentials (
  id VARCHAR(64) PRIMARY KEY,
  user_id VARCHAR(64) NOT NULL,
  rp_id VARCHAR(255) NOT NULL,
  credential_id TEXT NOT NULL,
  credential_id_hash VARCHAR(64) NOT NULL UNIQUE,
  public_key TEXT NOT NULL,
  sign_count BIGINT NOT NULL DEFAULT 0,
  transports_json TEXT NULL,
  aaguid VARCHAR(64) NULL,
  device_type VARCHAR(16) NULL,
  backed_up INTEGER NOT NULL DEFAULT 0,
  nickname VARCHAR(255) NULL,
  created_at BIGINT NOT NULL,
  last_used_at BIGINT NULL,
  updated_at BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS admin_user_site_permissions (
  user_id VARCHAR(64) NOT NULL,
  site_id VARCHAR(64) NOT NULL,
  level VARCHAR(16) NOT NULL,
  created_at BIGINT NOT NULL,
  updated_at BIGINT NOT NULL,
  PRIMARY KEY (user_id, site_id)
);
CREATE TABLE IF NOT EXISTS admin_user_stream_permissions (
  user_id VARCHAR(64) NOT NULL,
  stream_id VARCHAR(64) NOT NULL,
  level VARCHAR(16) NOT NULL,
  created_at BIGINT NOT NULL,
  updated_at BIGINT NOT NULL,
  PRIMARY KEY (user_id, stream_id)
);
CREATE TABLE IF NOT EXISTS admin_audit_log (
  id VARCHAR(64) PRIMARY KEY,
  actor_user_id VARCHAR(64) NULL,
  actor_username VARCHAR(255) NOT NULL,
  action VARCHAR(64) NOT NULL,
  resource_type VARCHAR(32) NULL,
  resource_id VARCHAR(64) NULL,
  summary TEXT NOT NULL,
  detail_json TEXT NULL,
  ip VARCHAR(128) NOT NULL,
  created_at BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS site_tls_settings (
  site_id VARCHAR(64) PRIMARY KEY,
  mode VARCHAR(32) NOT NULL DEFAULT 'disabled',
  force_https INTEGER NOT NULL DEFAULT 0,
  acme_email VARCHAR(512) NULL,
  acme_directory_url TEXT NULL,
  acme_challenge_type VARCHAR(16) NOT NULL DEFAULT 'http-01',
  acme_dns_provider_id VARCHAR(64) NULL,
  created_at BIGINT NOT NULL,
  updated_at BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS certificates (
  id VARCHAR(64) PRIMARY KEY,
  site_id VARCHAR(64) NOT NULL UNIQUE,
  source VARCHAR(32) NOT NULL,
  status VARCHAR(32) NOT NULL,
  primary_domain VARCHAR(255) NOT NULL,
  alternative_names_json TEXT NOT NULL,
  certificate_pem TEXT NULL,
  encrypted_private_key TEXT NULL,
  issuer TEXT NULL,
  serial_number VARCHAR(255) NULL,
  valid_from BIGINT NULL,
  expires_at BIGINT NULL,
  next_renewal_at BIGINT NULL,
  last_attempt_at BIGINT NULL,
  last_error TEXT NULL,
  created_at BIGINT NOT NULL,
  updated_at BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS acme_accounts (
  id VARCHAR(64) PRIMARY KEY,
  directory_url TEXT NOT NULL UNIQUE,
  email VARCHAR(512) NULL,
  account_url TEXT NULL,
  encrypted_account_key TEXT NOT NULL,
  terms_accepted_at BIGINT NOT NULL,
  created_at BIGINT NOT NULL,
  updated_at BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS acme_http_challenges (
  token VARCHAR(512) PRIMARY KEY,
  site_id VARCHAR(64) NOT NULL,
  hostname VARCHAR(255) NOT NULL,
  key_authorization TEXT NOT NULL,
  created_at BIGINT NOT NULL,
  expires_at BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS certificate_events (
  id VARCHAR(64) PRIMARY KEY,
  site_id VARCHAR(64) NOT NULL,
  certificate_id VARCHAR(64) NULL,
  level VARCHAR(32) NOT NULL,
  message TEXT NOT NULL,
  details_json TEXT NOT NULL,
  created_at BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS streams (
  id VARCHAR(64) PRIMARY KEY,
  name VARCHAR(255) NOT NULL DEFAULT '',
  incoming_port INTEGER NOT NULL,
  forward_host VARCHAR(255) NOT NULL,
  forward_port INTEGER NOT NULL,
  tcp_enabled INTEGER NOT NULL DEFAULT 1,
  udp_enabled INTEGER NOT NULL DEFAULT 0,
  proxy_protocol VARCHAR(16) NOT NULL DEFAULT 'disabled',
  incoming_proxy_protocol INTEGER NOT NULL DEFAULT 0,
  proxy_protocol_trusted_cidrs_json TEXT NULL,
  certificate_id VARCHAR(64) NULL,
  event_retention_days INTEGER NOT NULL DEFAULT 7,
  default_ip_action VARCHAR(32) NOT NULL DEFAULT 'inherit',
  default_country_action VARCHAR(32) NOT NULL DEFAULT 'inherit',
  max_connections_per_ip INTEGER NOT NULL DEFAULT 0,
  connection_rate_limit_enabled INTEGER NOT NULL DEFAULT 0,
  connection_rate_limit_algorithm VARCHAR(32) NOT NULL DEFAULT 'sliding-window',
  connection_rate_limit_window_ms BIGINT NOT NULL DEFAULT 60000,
  connection_rate_limit_max INTEGER NOT NULL DEFAULT 60,
  connection_rate_limit_refill_rate INTEGER NOT NULL DEFAULT 10,
  connection_rate_limit_refill_interval_ms BIGINT NOT NULL DEFAULT 1000,
  connection_rate_limit_precision_ms INTEGER NOT NULL DEFAULT 100,
  udp_amplification_max_ratio INTEGER NOT NULL DEFAULT 0,
  protection_policy_json TEXT NULL,
  network_privacy_policy_json TEXT NULL,
  crowdsec_policy_json TEXT NULL,
  created_at BIGINT NOT NULL,
  updated_at BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS stream_bindings (
  stream_id VARCHAR(64) NOT NULL,
  protocol VARCHAR(8) NOT NULL,
  incoming_port INTEGER NOT NULL,
  PRIMARY KEY (protocol, incoming_port),
  UNIQUE (stream_id, protocol)
);
CREATE TABLE IF NOT EXISTS stream_events (
  id VARCHAR(64) PRIMARY KEY,
  stream_id VARCHAR(64) NOT NULL,
  incoming_port INTEGER NOT NULL,
  connection_id VARCHAR(64) NULL,
  protocol VARCHAR(8) NOT NULL,
  event_type VARCHAR(32) NOT NULL,
  client_ip VARCHAR(128) NULL,
  client_port INTEGER NULL,
  country_code VARCHAR(2) NULL,
  asn BIGINT NULL,
  asn_org VARCHAR(255) NULL,
  network_privacy_json TEXT NULL,
  crowdsec_json TEXT NULL,
  reason VARCHAR(255) NULL,
  error TEXT NULL,
  protection_rule_id VARCHAR(128) NULL,
  client_to_upstream_bytes BIGINT NOT NULL DEFAULT 0,
  upstream_to_client_bytes BIGINT NOT NULL DEFAULT 0,
  duration_ms BIGINT NULL,
  username VARCHAR(255) NULL,
  created_at BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS stream_bandwidth_minutes (
  stream_id VARCHAR(64) NOT NULL,
  incoming_port INTEGER NOT NULL,
  bucket_start BIGINT NOT NULL,
  ip VARCHAR(128) NOT NULL,
  country_code VARCHAR(2) NOT NULL,
  protocol VARCHAR(8) NOT NULL,
  client_to_upstream_bytes BIGINT NOT NULL DEFAULT 0,
  upstream_to_client_bytes BIGINT NOT NULL DEFAULT 0,
  PRIMARY KEY (stream_id, incoming_port, bucket_start, ip, country_code, protocol)
);
CREATE TABLE IF NOT EXISTS site_origins (
  id VARCHAR(64) PRIMARY KEY,
  site_id VARCHAR(64) NOT NULL,
  name VARCHAR(255) NOT NULL,
  origin_type VARCHAR(16) NOT NULL DEFAULT 'proxy',
  origin_url TEXT NOT NULL,
  static_index_file VARCHAR(255) NULL,
  static_spa_fallback INTEGER NOT NULL DEFAULT 0,
  enabled INTEGER NOT NULL DEFAULT 1,
  draining INTEGER NOT NULL DEFAULT 0,
  priority INTEGER NOT NULL DEFAULT 0,
  weight INTEGER NOT NULL DEFAULT 1,
  health_check_path VARCHAR(2048) NULL,
  is_primary INTEGER NOT NULL DEFAULT 0,
  created_at BIGINT NOT NULL,
  updated_at BIGINT NOT NULL,
  UNIQUE(site_id, name)
);
CREATE TABLE IF NOT EXISTS origin_backend_health_status (
  origin_id VARCHAR(64) PRIMARY KEY,
  site_id VARCHAR(64) NOT NULL,
  state VARCHAR(16) NOT NULL,
  consecutive_failures INTEGER NOT NULL DEFAULT 0,
  consecutive_successes INTEGER NOT NULL DEFAULT 0,
  last_checked_at BIGINT NULL,
  last_healthy_at BIGINT NULL,
  last_unhealthy_at BIGINT NULL,
  last_status INTEGER NULL,
  last_latency_ms INTEGER NULL,
  last_error TEXT NULL,
  updated_at BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS origin_backend_health_events (
  id VARCHAR(64) PRIMARY KEY,
  site_id VARCHAR(64) NOT NULL,
  origin_id VARCHAR(64) NOT NULL,
  from_state VARCHAR(16) NOT NULL,
  to_state VARCHAR(16) NOT NULL,
  status INTEGER NULL,
  latency_ms INTEGER NULL,
  error TEXT NULL,
  created_at BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS origin_health_status (
  site_id VARCHAR(64) PRIMARY KEY,
  state VARCHAR(16) NOT NULL,
  consecutive_failures INTEGER NOT NULL DEFAULT 0,
  consecutive_successes INTEGER NOT NULL DEFAULT 0,
  last_checked_at BIGINT NULL,
  last_healthy_at BIGINT NULL,
  last_unhealthy_at BIGINT NULL,
  last_status INTEGER NULL,
  last_latency_ms INTEGER NULL,
  last_error TEXT NULL,
  updated_at BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS origin_health_events (
  id VARCHAR(64) PRIMARY KEY,
  site_id VARCHAR(64) NOT NULL,
  from_state VARCHAR(16) NOT NULL,
  to_state VARCHAR(16) NOT NULL,
  status INTEGER NULL,
  latency_ms INTEGER NULL,
  error TEXT NULL,
  created_at BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS admin_sso_settings (
  id VARCHAR(16) PRIMARY KEY,
  enabled INTEGER NOT NULL DEFAULT 0,
  enforce_sso INTEGER NOT NULL DEFAULT 0,
  issuer_url TEXT NULL,
  client_id TEXT NULL,
  client_secret_encrypted TEXT NULL,
  scopes VARCHAR(512) NOT NULL DEFAULT 'openid email profile',
  button_label VARCHAR(255) NOT NULL DEFAULT 'Single sign-on',
  created_at BIGINT NOT NULL,
  updated_at BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS site_sso_settings (
  site_id VARCHAR(64) PRIMARY KEY,
  enabled INTEGER NOT NULL DEFAULT 0,
  enforce_sso INTEGER NOT NULL DEFAULT 0,
  issuer_url TEXT NULL,
  client_id TEXT NULL,
  client_secret_encrypted TEXT NULL,
  scopes VARCHAR(512) NOT NULL DEFAULT 'openid email profile',
  button_label VARCHAR(255) NOT NULL DEFAULT 'Single sign-on',
  auto_provision INTEGER NOT NULL DEFAULT 1,
  allowed_email_domains TEXT NULL,
  allowed_groups TEXT NULL,
  created_at BIGINT NOT NULL,
  updated_at BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS health_alert_outbox (
  id VARCHAR(64) PRIMARY KEY,
  site_id VARCHAR(64) NOT NULL,
  event_id VARCHAR(64) NOT NULL,
  event_type VARCHAR(32) NOT NULL,
  payload_json TEXT NOT NULL,
  status VARCHAR(16) NOT NULL DEFAULT 'pending',
  attempts INTEGER NOT NULL DEFAULT 0,
  next_attempt_at BIGINT NOT NULL,
  last_error TEXT NULL,
  created_at BIGINT NOT NULL,
  delivered_at BIGINT NULL
);
CREATE TABLE IF NOT EXISTS notification_events (
  id VARCHAR(64) PRIMARY KEY,
  site_id VARCHAR(64) NULL,
  stream_id VARCHAR(64) NULL,
  type VARCHAR(32) NOT NULL,
  severity VARCHAR(16) NOT NULL,
  summary TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  occurred_at BIGINT NOT NULL,
  created_at BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS notification_outbox (
  id VARCHAR(64) PRIMARY KEY,
  event_id VARCHAR(64) NOT NULL,
  site_id VARCHAR(64) NULL,
  stream_id VARCHAR(64) NULL,
  status VARCHAR(16) NOT NULL DEFAULT 'pending',
  attempts INTEGER NOT NULL DEFAULT 0,
  next_attempt_at BIGINT NOT NULL,
  last_error TEXT NULL,
  created_at BIGINT NOT NULL,
  delivered_at BIGINT NULL
);
CREATE TABLE IF NOT EXISTS pending_changes (
  id VARCHAR(64) PRIMARY KEY,
  entity_type VARCHAR(16) NOT NULL,
  entity_id VARCHAR(64) NOT NULL,
  changes_json TEXT NOT NULL,
  summary TEXT NOT NULL,
  apply_at BIGINT NOT NULL,
  status VARCHAR(16) NOT NULL DEFAULT 'pending',
  attempts INTEGER NOT NULL DEFAULT 0,
  last_error TEXT NULL,
  created_by VARCHAR(255) NULL,
  created_at BIGINT NOT NULL,
  applied_at BIGINT NULL
);
CREATE TABLE IF NOT EXISTS connectivity_ping_minutes (
  target VARCHAR(64) NOT NULL,
  bucket_start BIGINT NOT NULL,
  min_latency_ms INTEGER NULL,
  max_latency_ms INTEGER NULL,
  sum_latency_ms BIGINT NOT NULL DEFAULT 0,
  total_count INTEGER NOT NULL DEFAULT 0,
  timeout_count INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (target, bucket_start)
);
CREATE TABLE IF NOT EXISTS system_metrics_minutes (
  bucket_start BIGINT PRIMARY KEY,
  cpu_min_pct DOUBLE PRECISION NULL,
  cpu_max_pct DOUBLE PRECISION NULL,
  cpu_sum_pct DOUBLE PRECISION NOT NULL DEFAULT 0,
  memory_min_bytes BIGINT NULL,
  memory_max_bytes BIGINT NULL,
  memory_sum_bytes BIGINT NOT NULL DEFAULT 0,
  memory_total_bytes BIGINT NOT NULL DEFAULT 0,
  disk_min_bytes BIGINT NULL,
  disk_max_bytes BIGINT NULL,
  disk_sum_bytes BIGINT NOT NULL DEFAULT 0,
  disk_total_bytes BIGINT NOT NULL DEFAULT 0,
  network_rx_min_bps DOUBLE PRECISION NULL,
  network_rx_max_bps DOUBLE PRECISION NULL,
  network_rx_sum_bps DOUBLE PRECISION NOT NULL DEFAULT 0,
  network_tx_min_bps DOUBLE PRECISION NULL,
  network_tx_max_bps DOUBLE PRECISION NULL,
  network_tx_sum_bps DOUBLE PRECISION NOT NULL DEFAULT 0,
  sample_count INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS stream_origin_latency_minutes (
  stream_id VARCHAR(64) NOT NULL,
  bucket_start BIGINT NOT NULL,
  min_latency_ms INTEGER NULL,
  max_latency_ms INTEGER NULL,
  sum_latency_ms BIGINT NOT NULL DEFAULT 0,
  total_count INTEGER NOT NULL DEFAULT 0,
  timeout_count INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (stream_id, bucket_start)
);
CREATE TABLE IF NOT EXISTS origin_latency_minutes (
  origin_id VARCHAR(64) NOT NULL,
  site_id VARCHAR(64) NOT NULL,
  bucket_start BIGINT NOT NULL,
  min_latency_ms INTEGER NULL,
  max_latency_ms INTEGER NULL,
  sum_latency_ms BIGINT NOT NULL DEFAULT 0,
  total_count INTEGER NOT NULL DEFAULT 0,
  timeout_count INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (origin_id, bucket_start)
);
CREATE TABLE IF NOT EXISTS firewall_sync_providers (
  id VARCHAR(64) PRIMARY KEY,
  name VARCHAR(255) NOT NULL,
  type VARCHAR(16) NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  max_entries INTEGER NOT NULL DEFAULT 2000,
  config_json TEXT NOT NULL,
  acknowledged_no_whitelist INTEGER NOT NULL DEFAULT 0,
  last_checked_at BIGINT NULL,
  last_synced_at BIGINT NULL,
  last_sync_status VARCHAR(16) NULL,
  last_sync_error TEXT NULL,
  last_applied_count INTEGER NOT NULL DEFAULT 0,
  last_applied_hash VARCHAR(64) NULL,
  created_at BIGINT NOT NULL,
  updated_at BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS firewall_sync_whitelist_cidrs (
  id VARCHAR(64) PRIMARY KEY,
  network_cidr VARCHAR(160) NOT NULL,
  note TEXT NULL,
  created_at BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS crowdsec_settings (
  id VARCHAR(64) PRIMARY KEY,
  enabled INTEGER NOT NULL DEFAULT 0,
  lapi_url TEXT NULL,
  api_key_encrypted TEXT NULL,
  verify_tls INTEGER NOT NULL DEFAULT 1,
  poll_interval_seconds INTEGER NOT NULL DEFAULT 10,
  full_sync_interval_seconds INTEGER NOT NULL DEFAULT 1800,
  request_timeout_ms INTEGER NOT NULL DEFAULT 5000,
  scopes VARCHAR(128) NOT NULL DEFAULT 'ip,range',
  unknown_remediation VARCHAR(16) NOT NULL DEFAULT 'ban',
  alert_after_minutes INTEGER NOT NULL DEFAULT 15,
  last_polled_at BIGINT NULL,
  last_success_at BIGINT NULL,
  last_poll_status VARCHAR(16) NULL,
  last_poll_error TEXT NULL,
  last_decision_count INTEGER NOT NULL DEFAULT 0,
  appsec_url TEXT NULL,
  appsec_timeout_ms INTEGER NOT NULL DEFAULT 200,
  appsec_fail_open INTEGER NOT NULL DEFAULT 1,
  appsec_max_body_bytes INTEGER NOT NULL DEFAULT 65536,
  created_at BIGINT NOT NULL,
  updated_at BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS dns_providers (
  id VARCHAR(64) PRIMARY KEY,
  name VARCHAR(255) NOT NULL,
  type VARCHAR(16) NOT NULL,
  config_json TEXT NOT NULL,
  created_at BIGINT NOT NULL,
  updated_at BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS tunnels (
  id VARCHAR(64) PRIMARY KEY,
  name VARCHAR(255) NOT NULL,
  token_hash VARCHAR(64) NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  to_home_bps BIGINT NOT NULL DEFAULT 0,
  from_home_bps BIGINT NOT NULL DEFAULT 0,
  addresses_json TEXT NOT NULL,
  speed_test_json TEXT NULL,
  speed_test_at BIGINT NULL,
  created_at BIGINT NOT NULL,
  updated_at BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS tunnel_settings (
  id VARCHAR(16) PRIMARY KEY,
  certificate_pem TEXT NOT NULL,
  encrypted_private_key TEXT NOT NULL,
  fingerprint VARCHAR(64) NOT NULL,
  created_at BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS tunnel_bandwidth_minutes (
  tunnel_id VARCHAR(64) NOT NULL,
  bucket_start BIGINT NOT NULL,
  route_key VARCHAR(96) NOT NULL,
  protocol VARCHAR(8) NOT NULL,
  to_home_bytes BIGINT NOT NULL DEFAULT 0,
  from_home_bytes BIGINT NOT NULL DEFAULT 0,
  PRIMARY KEY (tunnel_id, bucket_start, route_key, protocol)
);
CREATE TABLE IF NOT EXISTS tunnel_link_minutes (
  tunnel_id VARCHAR(64) NOT NULL,
  bucket_start BIGINT NOT NULL,
  rtt_sum_us BIGINT NOT NULL DEFAULT 0,
  rtt_samples INTEGER NOT NULL DEFAULT 0,
  udp_probes_sent INTEGER NOT NULL DEFAULT 0,
  udp_probes_lost INTEGER NOT NULL DEFAULT 0,
  disconnects INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (tunnel_id, bucket_start)
);
CREATE TABLE IF NOT EXISTS replication_cursor (
  id INTEGER PRIMARY KEY,
  last_applied_seq BIGINT NOT NULL,
  bootstrapped INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS replication_changelog_state (
  id INTEGER PRIMARY KEY,
  high_watermark BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS replication_relay_watermarks (
  node_id VARCHAR(64) PRIMARY KEY,
  last_relay_id BIGINT NOT NULL,
  updated_at BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS ha_node_identity (
  id INTEGER PRIMARY KEY,
  node_uuid VARCHAR(64) NOT NULL UNIQUE
);
CREATE TABLE IF NOT EXISTS replication_snapshot_staging (
  snapshot_id VARCHAR(64) NOT NULL,
  row_num BIGINT NOT NULL,
  entity_type VARCHAR(32) NOT NULL,
  entity_id VARCHAR(255) NOT NULL,
  payload_json TEXT NOT NULL,
  PRIMARY KEY (snapshot_id, row_num)
);
CREATE TABLE IF NOT EXISTS dead_lettered_relays (
  id VARCHAR(64) PRIMARY KEY,
  node_id VARCHAR(64) NOT NULL,
  relay_id BIGINT NOT NULL,
  entity_type VARCHAR(32) NOT NULL,
  entity_id VARCHAR(255) NOT NULL,
  op VARCHAR(16) NOT NULL,
  payload_json TEXT NULL,
  reason TEXT NOT NULL,
  occurred_at BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS ha_cluster_config (
  id INTEGER PRIMARY KEY,
  enabled INTEGER NOT NULL DEFAULT 0,
  role VARCHAR(16) NULL,
  node_name VARCHAR(255) NOT NULL,
  primary_url TEXT NULL,
  primary_admin_url TEXT NULL,
  shared_token_encrypted TEXT NULL,
  self_admin_url TEXT NULL,
  cluster_epoch INTEGER NOT NULL DEFAULT 0,
  authority_fenced INTEGER NOT NULL DEFAULT 0,
  authority_fence_epoch INTEGER NULL,
  authority_fence_node_id VARCHAR(64) NULL,
  authority_fenced_at BIGINT NULL,
  voted_for_term INTEGER NULL,
  voted_for_node_id VARCHAR(64) NULL,
  quorum_fenced INTEGER NOT NULL DEFAULT 0,
  quorum_fenced_at BIGINT NULL,
  recent_max_member_count INTEGER NULL,
  recent_max_member_count_at BIGINT NULL,
  updated_at BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS ha_enrollment_codes (
  code_hash VARCHAR(64) PRIMARY KEY,
  created_at BIGINT NOT NULL,
  expires_at BIGINT NOT NULL,
  used_at BIGINT NULL
);
CREATE TABLE IF NOT EXISTS site_migration_requests (
  id VARCHAR(64) PRIMARY KEY,
  secret_encrypted TEXT NOT NULL,
  private_key_encrypted TEXT NOT NULL,
  public_key VARCHAR(255) NOT NULL,
  receive_url TEXT NOT NULL,
  created_by VARCHAR(255) NOT NULL,
  created_at BIGINT NOT NULL,
  expires_at BIGINT NOT NULL,
  failed_attempts INTEGER NOT NULL DEFAULT 0,
  used_at BIGINT NULL,
  revoked_at BIGINT NULL
);
CREATE TABLE IF NOT EXISTS site_migration_offers (
  id VARCHAR(64) PRIMARY KEY,
  request_id VARCHAR(64) NOT NULL,
  source_name VARCHAR(255) NOT NULL,
  source_version VARCHAR(64) NOT NULL,
  source_ip VARCHAR(128) NOT NULL,
  manifest_json TEXT NOT NULL,
  bundle_path TEXT NULL,
  bundle_sha256 VARCHAR(64) NOT NULL,
  bundle_bytes BIGINT NOT NULL,
  status VARCHAR(32) NOT NULL,
  received_at BIGINT NOT NULL,
  expires_at BIGINT NOT NULL,
  decided_by VARCHAR(255) NULL,
  decided_at BIGINT NULL,
  result_json TEXT NULL
);
CREATE TABLE IF NOT EXISTS ha_promotion_intent (
  id INTEGER PRIMARY KEY,
  promotion_id VARCHAR(64) NOT NULL UNIQUE,
  target_node_id VARCHAR(64) NOT NULL,
  target_url TEXT NOT NULL,
  target_admin_url TEXT NOT NULL,
  new_epoch INTEGER NOT NULL,
  created_at BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS ha_cluster_members (
  node_id VARCHAR(64) PRIMARY KEY,
  name VARCHAR(255) NOT NULL,
  version VARCHAR(64) NOT NULL,
  admin_url TEXT NULL,
  first_seen_at BIGINT NOT NULL,
  last_seen_at BIGINT NOT NULL,
  credential_hash VARCHAR(64) NULL,
  activated_at BIGINT NULL,
  revoked_at BIGINT NULL
);
`;

const indexes = [
	"CREATE INDEX IF NOT EXISTS idx_sites_enabled_name ON sites (enabled, name)",
	"CREATE INDEX IF NOT EXISTS idx_route_policies_site_priority ON route_policies (site_id, enabled, priority)",
	"CREATE INDEX IF NOT EXISTS idx_route_policies_site_updated ON route_policies (site_id, updated_at)",
	"CREATE INDEX IF NOT EXISTS idx_request_events_site_created ON request_events (site_id, created_at)",
	"CREATE INDEX IF NOT EXISTS idx_request_events_created ON request_events (created_at)",
	"CREATE INDEX IF NOT EXISTS idx_request_events_site_decision_created ON request_events (site_id, decision, created_at)",
	"CREATE INDEX IF NOT EXISTS idx_request_events_site_status_created ON request_events (site_id, status, created_at)",
	"CREATE INDEX IF NOT EXISTS idx_request_events_site_method_created ON request_events (site_id, method, created_at)",
	"CREATE INDEX IF NOT EXISTS idx_request_events_site_ip_created ON request_events (site_id, ip, created_at)",
	"CREATE INDEX IF NOT EXISTS idx_request_events_site_country_created ON request_events (site_id, country_code, created_at)",
	"CREATE INDEX IF NOT EXISTS idx_request_events_site_asn_created ON request_events (site_id, asn, created_at)",
	"CREATE INDEX IF NOT EXISTS idx_request_events_site_origin_created ON request_events (site_id, origin_id, created_at)",
	"CREATE INDEX IF NOT EXISTS idx_request_events_site_cache_created ON request_events (site_id, cache_status, created_at)",
	"CREATE INDEX IF NOT EXISTS idx_request_events_site_protection_created ON request_events (site_id, protection_status, created_at)",
	"CREATE INDEX IF NOT EXISTS idx_request_events_site_protection_rule_created ON request_events (site_id, protection_rule_id, created_at)",
	"CREATE INDEX IF NOT EXISTS idx_request_events_site_referer_host_created ON request_events (site_id, referer_host, created_at)",
	"CREATE INDEX IF NOT EXISTS idx_request_events_site_bot_created ON request_events (site_id, bot_id, created_at)",
	"CREATE INDEX IF NOT EXISTS idx_request_events_site_path_created ON request_events (site_id, path_only, created_at)",
	"CREATE INDEX IF NOT EXISTS idx_bandwidth_site_bucket ON bandwidth_minutes (site_id, bucket_start)",
	"CREATE INDEX IF NOT EXISTS idx_bandwidth_site_ip_bucket ON bandwidth_minutes (site_id, ip, bucket_start)",
	"CREATE INDEX IF NOT EXISTS idx_bandwidth_site_country_bucket ON bandwidth_minutes (site_id, country_code, bucket_start)",
	"CREATE INDEX IF NOT EXISTS idx_access_sessions_site_created ON access_sessions (site_id, created_at)",
	"CREATE INDEX IF NOT EXISTS idx_access_sessions_site_last_seen ON access_sessions (site_id, last_seen_at)",
	"CREATE INDEX IF NOT EXISTS idx_access_sessions_site_revoked ON access_sessions (site_id, revoked_at)",
	"CREATE INDEX IF NOT EXISTS idx_access_sessions_site_expires ON access_sessions (site_id, expires_at)",
	"CREATE INDEX IF NOT EXISTS idx_access_sessions_site_state ON access_sessions (site_id, revoked_at, expires_at)",
	"CREATE INDEX IF NOT EXISTS idx_access_sessions_site_ip ON access_sessions (site_id, last_ip)",
	"CREATE INDEX IF NOT EXISTS idx_access_sessions_access_user ON access_sessions (access_user_id, revoked_at, expires_at)",
	"CREATE INDEX IF NOT EXISTS idx_access_users_enabled_username ON access_users (enabled, username)",
	"CREATE INDEX IF NOT EXISTS idx_access_users_api_token ON access_users (api_token_hash)",
	"CREATE INDEX IF NOT EXISTS idx_site_access_users_user ON site_access_users (user_id, site_id)",
	"CREATE INDEX IF NOT EXISTS idx_access_sessions_site_country_created ON access_sessions (site_id, country_code, created_at)",
	"CREATE INDEX IF NOT EXISTS idx_access_sessions_site_asn_created ON access_sessions (site_id, asn, created_at)",
	"CREATE INDEX IF NOT EXISTS idx_access_sessions_site_terminal ON access_sessions (site_id, expires_at, revoked_at)",
	"CREATE INDEX IF NOT EXISTS idx_ip_rules_site_created ON ip_rules (site_id, created_at)",
	"CREATE INDEX IF NOT EXISTS idx_ip_rules_site_action_created ON ip_rules (site_id, action, created_at)",
	"CREATE INDEX IF NOT EXISTS idx_ip_rules_site_expiry ON ip_rules (site_id, expires_at)",
	"CREATE INDEX IF NOT EXISTS idx_ip_rules_site_rule_id ON ip_rules (site_id, rule_id)",
	"CREATE INDEX IF NOT EXISTS idx_country_rules_site_created ON country_rules (site_id, created_at)",
	"CREATE INDEX IF NOT EXISTS idx_country_rules_site_action ON country_rules (site_id, action, country_code)",
	"CREATE INDEX IF NOT EXISTS idx_asn_rules_site_created ON asn_rules (site_id, created_at)",
	"CREATE INDEX IF NOT EXISTS idx_asn_rules_site_action ON asn_rules (site_id, action, asn)",
	"CREATE INDEX IF NOT EXISTS idx_route_ip_rules_route_created ON route_ip_rules (route_policy_id, created_at)",
	"CREATE INDEX IF NOT EXISTS idx_route_ip_rules_route_action_created ON route_ip_rules (route_policy_id, action, created_at)",
	"CREATE INDEX IF NOT EXISTS idx_route_ip_rules_route_expiry ON route_ip_rules (route_policy_id, expires_at)",
	"CREATE INDEX IF NOT EXISTS idx_route_country_rules_route_created ON route_country_rules (route_policy_id, created_at)",
	"CREATE INDEX IF NOT EXISTS idx_route_country_rules_route_action ON route_country_rules (route_policy_id, action, country_code)",
	"CREATE INDEX IF NOT EXISTS idx_route_asn_rules_route_created ON route_asn_rules (route_policy_id, created_at)",
	"CREATE INDEX IF NOT EXISTS idx_route_asn_rules_route_action ON route_asn_rules (route_policy_id, action, asn)",
	"CREATE INDEX IF NOT EXISTS idx_stream_ip_rules_stream_created ON stream_ip_rules (stream_id, created_at)",
	"CREATE INDEX IF NOT EXISTS idx_stream_ip_rules_stream_action_created ON stream_ip_rules (stream_id, action, created_at)",
	"CREATE INDEX IF NOT EXISTS idx_stream_ip_rules_stream_expiry ON stream_ip_rules (stream_id, expires_at)",
	"CREATE INDEX IF NOT EXISTS idx_stream_country_rules_stream_created ON stream_country_rules (stream_id, created_at)",
	"CREATE INDEX IF NOT EXISTS idx_stream_country_rules_stream_action ON stream_country_rules (stream_id, action, country_code)",
	"CREATE INDEX IF NOT EXISTS idx_stream_asn_rules_stream_created ON stream_asn_rules (stream_id, created_at)",
	"CREATE INDEX IF NOT EXISTS idx_stream_asn_rules_stream_action ON stream_asn_rules (stream_id, action, asn)",
	"CREATE INDEX IF NOT EXISTS idx_challenge_flows_site_created ON challenge_flows (site_id, created_at)",
	"CREATE INDEX IF NOT EXISTS idx_challenge_steps_expiry ON challenge_steps (expires_at)",
	"CREATE INDEX IF NOT EXISTS idx_challenge_consumptions_created ON challenge_consumptions (consumed_at)",
	"CREATE INDEX IF NOT EXISTS idx_api_tokens_user ON api_tokens (user_id)",
	"CREATE INDEX IF NOT EXISTS idx_admin_sessions_expires ON admin_sessions (expires_at)",
	"CREATE INDEX IF NOT EXISTS idx_tls_settings_mode ON site_tls_settings (mode, force_https)",
	"CREATE INDEX IF NOT EXISTS idx_certificates_status_expiry ON certificates (status, expires_at)",
	"CREATE INDEX IF NOT EXISTS idx_certificates_source_renewal ON certificates (source, next_renewal_at)",
	"CREATE INDEX IF NOT EXISTS idx_acme_challenges_site_expiry ON acme_http_challenges (site_id, expires_at)",
	"CREATE INDEX IF NOT EXISTS idx_acme_challenges_expiry ON acme_http_challenges (expires_at)",
	"CREATE INDEX IF NOT EXISTS idx_certificate_events_site_created ON certificate_events (site_id, created_at)",
	"CREATE INDEX IF NOT EXISTS idx_streams_port ON streams (incoming_port)",
	"CREATE INDEX IF NOT EXISTS idx_streams_certificate ON streams (certificate_id)",
	"CREATE INDEX IF NOT EXISTS idx_stream_events_stream_created ON stream_events (stream_id, created_at)",
	"CREATE INDEX IF NOT EXISTS idx_stream_events_client_created ON stream_events (client_ip, created_at)",
	"CREATE INDEX IF NOT EXISTS idx_stream_events_port_created ON stream_events (incoming_port, created_at)",
	"CREATE INDEX IF NOT EXISTS idx_stream_events_protection_rule_id ON stream_events (protection_rule_id)",
	"CREATE INDEX IF NOT EXISTS idx_stream_events_type_duration ON stream_events (event_type, duration_ms)",
	"CREATE INDEX IF NOT EXISTS idx_stream_bandwidth_stream_bucket ON stream_bandwidth_minutes (stream_id, bucket_start)",
	"CREATE INDEX IF NOT EXISTS idx_stream_bandwidth_ip_bucket ON stream_bandwidth_minutes (ip, bucket_start)",
	"CREATE INDEX IF NOT EXISTS idx_origin_health_events_site_created ON origin_health_events (site_id, created_at)",
	"CREATE INDEX IF NOT EXISTS idx_health_alert_outbox_due ON health_alert_outbox (status, next_attempt_at)",
	"CREATE INDEX IF NOT EXISTS idx_health_alert_outbox_site_created ON health_alert_outbox (site_id, created_at)",
	"CREATE INDEX IF NOT EXISTS idx_notification_events_site_created ON notification_events (site_id, created_at)",
	"CREATE INDEX IF NOT EXISTS idx_notification_events_stream_created ON notification_events (stream_id, created_at)",
	"CREATE INDEX IF NOT EXISTS idx_notification_events_type_created ON notification_events (type, created_at)",
	"CREATE INDEX IF NOT EXISTS idx_notification_outbox_due ON notification_outbox (status, next_attempt_at)",
	"CREATE INDEX IF NOT EXISTS idx_notification_outbox_site_created ON notification_outbox (site_id, created_at)",
	"CREATE INDEX IF NOT EXISTS idx_notification_outbox_stream_created ON notification_outbox (stream_id, created_at)",
	"CREATE INDEX IF NOT EXISTS idx_notification_outbox_event ON notification_outbox (event_id)",
	"CREATE INDEX IF NOT EXISTS idx_pending_changes_due ON pending_changes (status, apply_at)",
	"CREATE INDEX IF NOT EXISTS idx_pending_changes_entity ON pending_changes (entity_type, entity_id)",
	"CREATE INDEX IF NOT EXISTS idx_site_origins_site_priority ON site_origins (site_id, enabled, priority)",
	"CREATE INDEX IF NOT EXISTS idx_origin_backend_health_site_state ON origin_backend_health_status (site_id, state)",
	"CREATE INDEX IF NOT EXISTS idx_origin_backend_health_events_origin_created ON origin_backend_health_events (origin_id, created_at)",
	"CREATE INDEX IF NOT EXISTS idx_admin_users_enabled_username ON admin_users (enabled, username)",
	"CREATE INDEX IF NOT EXISTS idx_admin_recovery_codes_user ON admin_recovery_codes (user_id, used_at)",
	"CREATE INDEX IF NOT EXISTS idx_admin_user_site_permissions_site ON admin_user_site_permissions (site_id, user_id)",
	"CREATE INDEX IF NOT EXISTS idx_admin_user_stream_permissions_stream ON admin_user_stream_permissions (stream_id, user_id)",
	"CREATE INDEX IF NOT EXISTS idx_admin_audit_log_created ON admin_audit_log (created_at)",
	"CREATE INDEX IF NOT EXISTS idx_admin_audit_log_actor_created ON admin_audit_log (actor_user_id, created_at)",
	"CREATE INDEX IF NOT EXISTS idx_admin_audit_log_resource ON admin_audit_log (resource_type, resource_id, created_at)",
	"CREATE INDEX IF NOT EXISTS idx_admin_sessions_user ON admin_sessions (user_id, expires_at)",
	"CREATE INDEX IF NOT EXISTS idx_admin_users_sso_subject ON admin_users (sso_subject)",
	"CREATE INDEX IF NOT EXISTS idx_access_users_sso_subject ON access_users (sso_subject)",
	"CREATE INDEX IF NOT EXISTS idx_admin_sessions_sso_sid ON admin_sessions (sso_sid)",
	"CREATE INDEX IF NOT EXISTS idx_access_sessions_sso_sid ON access_sessions (site_id, sso_sid)",
	"CREATE INDEX IF NOT EXISTS idx_admin_webauthn_user ON admin_webauthn_credentials (user_id)",
	"CREATE INDEX IF NOT EXISTS idx_access_webauthn_user_site ON access_webauthn_credentials (user_id, site_id)",
	"CREATE INDEX IF NOT EXISTS idx_access_webauthn_site ON access_webauthn_credentials (site_id)",
	"CREATE INDEX IF NOT EXISTS idx_connectivity_ping_bucket ON connectivity_ping_minutes (bucket_start)",
	"CREATE INDEX IF NOT EXISTS idx_stream_origin_latency_stream_bucket ON stream_origin_latency_minutes (stream_id, bucket_start)",
	"CREATE INDEX IF NOT EXISTS idx_origin_latency_site_bucket ON origin_latency_minutes (site_id, bucket_start)",
	"CREATE INDEX IF NOT EXISTS idx_firewall_sync_providers_enabled ON firewall_sync_providers (enabled)",
	"CREATE INDEX IF NOT EXISTS idx_tunnel_bandwidth_bucket ON tunnel_bandwidth_minutes (bucket_start)",
	"CREATE INDEX IF NOT EXISTS idx_tunnel_link_bucket ON tunnel_link_minutes (bucket_start)",
	"CREATE INDEX IF NOT EXISTS idx_replication_changelog_entity ON replication_changelog (entity_type, entity_id)",
];

function isMySql(): boolean {
	return config.databaseUrl.startsWith("mysql://") || config.databaseUrl.startsWith("mariadb://");
}

function duplicateColumnError(error: unknown): boolean {
	const message = error instanceof Error ? error.message.toLowerCase() : String(error).toLowerCase();
	return message.includes("duplicate column") || message.includes("already exists") || (message.includes("column name") && message.includes("duplicate"));
}

async function ensureSiteColumns(): Promise<void> {
	const statements = [
		"ALTER TABLE sites ADD COLUMN ip_extraction_preset VARCHAR(32) NULL",
		"ALTER TABLE sites ADD COLUMN default_access_mode VARCHAR(32) NOT NULL DEFAULT 'challenge'",
		"ALTER TABLE sites ADD COLUMN event_retention_days INTEGER NULL",
		"ALTER TABLE sites ADD COLUMN default_ip_action VARCHAR(32) NOT NULL DEFAULT 'inherit'",
		"ALTER TABLE sites ADD COLUMN default_country_action VARCHAR(32) NOT NULL DEFAULT 'inherit'",
		"ALTER TABLE sites ADD COLUMN error_response_mode VARCHAR(16) NOT NULL DEFAULT 'json'",
		"ALTER TABLE sites ADD COLUMN error_html_template TEXT NULL",
		"ALTER TABLE sites ADD COLUMN error_json_fields_json TEXT NULL",
		"ALTER TABLE sites ADD COLUMN challenge_html_template TEXT NULL",
		"ALTER TABLE sites ADD COLUMN challenge_html_templates_json TEXT NULL",
		"ALTER TABLE sites ADD COLUMN challenge_text_overrides_json TEXT NULL",
		"ALTER TABLE sites ADD COLUMN challenge_csp_overrides_json TEXT NULL",
		"ALTER TABLE sites ADD COLUMN health_check_enabled INTEGER NOT NULL DEFAULT 0",
		"ALTER TABLE sites ADD COLUMN health_check_path VARCHAR(2048) NOT NULL DEFAULT '/health'",
		"ALTER TABLE sites ADD COLUMN health_check_interval_seconds INTEGER NOT NULL DEFAULT 10",
		"ALTER TABLE sites ADD COLUMN health_check_timeout_ms INTEGER NOT NULL DEFAULT 3000",
		"ALTER TABLE sites ADD COLUMN health_check_failure_threshold INTEGER NOT NULL DEFAULT 3",
		"ALTER TABLE sites ADD COLUMN health_check_recovery_threshold INTEGER NOT NULL DEFAULT 2",
		"ALTER TABLE sites ADD COLUMN health_check_failure_mode VARCHAR(16) NOT NULL DEFAULT 'monitor'",
		"ALTER TABLE sites ADD COLUMN health_alert_enabled INTEGER NOT NULL DEFAULT 0",
		"ALTER TABLE sites ADD COLUMN health_alert_provider VARCHAR(16) NOT NULL DEFAULT 'generic'",
		"ALTER TABLE sites ADD COLUMN health_alert_webhook_url TEXT NULL",
		"ALTER TABLE sites ADD COLUMN health_alert_webhook_secret TEXT NULL",
		"ALTER TABLE sites ADD COLUMN load_balancing_algorithm VARCHAR(32) NOT NULL DEFAULT 'failover'",
		"ALTER TABLE sites ADD COLUMN load_balancing_affinity INTEGER NOT NULL DEFAULT 1",
		"ALTER TABLE sites ADD COLUMN outbound_fetch_protocol VARCHAR(16) NOT NULL DEFAULT 'http1'",
		"ALTER TABLE sites ADD COLUMN websocket_policy_json TEXT NULL",
		"ALTER TABLE sites ADD COLUMN http_policy_json TEXT NULL",
		"ALTER TABLE sites ADD COLUMN bot_policy_json TEXT NULL",
		"ALTER TABLE sites ADD COLUMN network_privacy_policy_json TEXT NULL",
		"ALTER TABLE sites ADD COLUMN notification_event_types_json TEXT NULL",
		"ALTER TABLE sites ADD COLUMN origin_type VARCHAR(16) NOT NULL DEFAULT 'proxy'",
		"ALTER TABLE sites ADD COLUMN challenge_auto_ban_enabled INTEGER NOT NULL DEFAULT 0",
		"ALTER TABLE sites ADD COLUMN challenge_auto_ban_max_failures INTEGER NOT NULL DEFAULT 5",
		"ALTER TABLE sites ADD COLUMN challenge_auto_ban_seconds INTEGER NOT NULL DEFAULT 3600",
		"ALTER TABLE sites ADD COLUMN crowdsec_policy_json TEXT NULL",
	];
	for (const statement of statements) {
		try {
			await db.unsafe(statement);
		} catch (error) {
			if (!duplicateColumnError(error)) throw error;
		}
	}
	await db`UPDATE sites SET ip_extraction_preset=${config.dashboardProxyPreset} WHERE ip_extraction_preset IS NULL`;
	await db`UPDATE sites SET event_retention_days=${config.eventRetentionDays} WHERE event_retention_days IS NULL`;
	await db`UPDATE sites SET error_html_template=${DEFAULT_ERROR_HTML_TEMPLATE} WHERE error_html_template IS NULL`;
	await db`UPDATE sites SET error_json_fields_json=${JSON.stringify(DEFAULT_ERROR_JSON_FIELDS)} WHERE error_json_fields_json IS NULL`;
	await db`UPDATE sites SET challenge_html_template=${DEFAULT_CHALLENGE_HTML_TEMPLATE} WHERE challenge_html_template IS NULL`;
	await db`UPDATE sites SET notification_event_types_json='{}' WHERE notification_event_types_json IS NULL`;
}

async function ensureCrowdSecSettingsColumns(): Promise<void> {
	for (const statement of [
		"ALTER TABLE crowdsec_settings ADD COLUMN appsec_url TEXT NULL",
		"ALTER TABLE crowdsec_settings ADD COLUMN appsec_timeout_ms INTEGER NOT NULL DEFAULT 200",
		"ALTER TABLE crowdsec_settings ADD COLUMN appsec_fail_open INTEGER NOT NULL DEFAULT 1",
		"ALTER TABLE crowdsec_settings ADD COLUMN appsec_max_body_bytes INTEGER NOT NULL DEFAULT 65536",
	]) {
		try {
			await db.unsafe(statement);
		} catch (error) {
			if (!duplicateColumnError(error)) throw error;
		}
	}
}

async function ensureRoutePolicyColumns(): Promise<void> {
	for (const statement of [
		"ALTER TABLE route_policies ADD COLUMN websocket_policy_json TEXT NULL",
		"ALTER TABLE route_policies ADD COLUMN http_policy_json TEXT NULL",
		"ALTER TABLE route_policies ADD COLUMN bot_policy_json TEXT NULL",
		"ALTER TABLE route_policies ADD COLUMN network_privacy_policy_json TEXT NULL",
		"ALTER TABLE route_policies ADD COLUMN default_ip_action VARCHAR(32) NOT NULL DEFAULT 'inherit'",
		"ALTER TABLE route_policies ADD COLUMN default_country_action VARCHAR(32) NOT NULL DEFAULT 'inherit'",
		"ALTER TABLE route_policies ADD COLUMN crowdsec_policy_json TEXT NULL",
	]) {
		try {
			await db.unsafe(statement);
		} catch (error) {
			if (!duplicateColumnError(error)) throw error;
		}
	}
}

async function ensureNotificationSchema(): Promise<void> {
	try {
		await db.unsafe("ALTER TABLE notification_events ADD COLUMN stream_id VARCHAR(64) NULL");
	} catch (error) {
		if (!duplicateColumnError(error)) throw error;
	}
	if (isMySql()) {
		try {
			await db.unsafe("ALTER TABLE notification_outbox MODIFY COLUMN site_id VARCHAR(64) NULL");
		} catch (error) {
			if (!duplicateColumnError(error)) throw error;
		}
		try {
			await db.unsafe("ALTER TABLE notification_outbox ADD COLUMN stream_id VARCHAR(64) NULL");
		} catch (error) {
			if (!duplicateColumnError(error)) throw error;
		}
		return;
	}
	const sqlite = config.databaseUrl.startsWith("sqlite") || config.databaseUrl.startsWith("file") || config.databaseUrl === ":memory:";
	if (!sqlite) {
		try {
			await db.unsafe("ALTER TABLE notification_outbox ALTER COLUMN site_id DROP NOT NULL");
		} catch (error) {
			if (!duplicateColumnError(error)) throw error;
		}
		try {
			await db.unsafe("ALTER TABLE notification_outbox ADD COLUMN stream_id VARCHAR(64) NULL");
		} catch (error) {
			if (!duplicateColumnError(error)) throw error;
		}
		return;
	}
	const columns = (await db.unsafe("PRAGMA table_info(notification_outbox)")) as Array<{ name: string; notnull: number }>;
	const siteIdColumn = columns.find((column) => column.name === "site_id");
	if (siteIdColumn && siteIdColumn.notnull === 1) {
		await db.unsafe(`CREATE TABLE notification_outbox_migrated (
			  id VARCHAR(64) PRIMARY KEY,
			  event_id VARCHAR(64) NOT NULL,
			  site_id VARCHAR(64) NULL,
			  stream_id VARCHAR(64) NULL,
			  status VARCHAR(16) NOT NULL DEFAULT 'pending',
			  attempts INTEGER NOT NULL DEFAULT 0,
			  next_attempt_at BIGINT NOT NULL,
			  last_error TEXT NULL,
			  created_at BIGINT NOT NULL,
			  delivered_at BIGINT NULL
			)`);
		await db.unsafe(
			`INSERT INTO notification_outbox_migrated (id,event_id,site_id,status,attempts,next_attempt_at,last_error,created_at,delivered_at)
			SELECT id,event_id,site_id,status,attempts,next_attempt_at,last_error,created_at,delivered_at FROM notification_outbox`,
		);
		await db.unsafe("DROP TABLE notification_outbox");
		await db.unsafe("ALTER TABLE notification_outbox_migrated RENAME TO notification_outbox");
	} else if (!columns.some((column) => column.name === "stream_id")) {
		await db.unsafe("ALTER TABLE notification_outbox ADD COLUMN stream_id VARCHAR(64) NULL");
	}
}

async function ensureIpRuleColumns(): Promise<void> {
	try {
		await db.unsafe("ALTER TABLE ip_rules ADD COLUMN rule_id VARCHAR(128) NULL");
	} catch (error) {
		if (!duplicateColumnError(error)) throw error;
	}
}

async function ensureOriginColumns(): Promise<void> {
	const statements = [
		"ALTER TABLE site_origins ADD COLUMN mtls_enabled INTEGER NOT NULL DEFAULT 0",
		"ALTER TABLE site_origins ADD COLUMN mtls_certificate_pem TEXT NULL",
		"ALTER TABLE site_origins ADD COLUMN mtls_encrypted_private_key TEXT NULL",
		"ALTER TABLE site_origins ADD COLUMN mtls_ca_pem TEXT NULL",
		"ALTER TABLE site_origins ADD COLUMN origin_type VARCHAR(16) NOT NULL DEFAULT 'proxy'",
		"ALTER TABLE site_origins ADD COLUMN static_index_file VARCHAR(255) NULL",
		"ALTER TABLE site_origins ADD COLUMN static_spa_fallback INTEGER NOT NULL DEFAULT 0",
		"ALTER TABLE site_origins ADD COLUMN tunnel_id VARCHAR(64) NULL",
		"ALTER TABLE site_origins ADD COLUMN tunnel_to_home_bps BIGINT NOT NULL DEFAULT 0",
		"ALTER TABLE site_origins ADD COLUMN tunnel_from_home_bps BIGINT NOT NULL DEFAULT 0",
	];
	for (const statement of statements) {
		try {
			await db.unsafe(statement);
		} catch (error) {
			if (!duplicateColumnError(error)) throw error;
		}
	}
}

async function ensureStreamColumns(): Promise<void> {
	const statements = [
		"ALTER TABLE streams ADD COLUMN name VARCHAR(255) NOT NULL DEFAULT ''",
		"ALTER TABLE streams ADD COLUMN default_ip_action VARCHAR(32) NOT NULL DEFAULT 'inherit'",
		"ALTER TABLE streams ADD COLUMN default_country_action VARCHAR(32) NOT NULL DEFAULT 'inherit'",
		"ALTER TABLE streams ADD COLUMN max_connections_per_ip INTEGER NOT NULL DEFAULT 0",
		"ALTER TABLE streams ADD COLUMN connection_rate_limit_enabled INTEGER NOT NULL DEFAULT 0",
		"ALTER TABLE streams ADD COLUMN connection_rate_limit_algorithm VARCHAR(32) NOT NULL DEFAULT 'sliding-window'",
		"ALTER TABLE streams ADD COLUMN connection_rate_limit_window_ms BIGINT NOT NULL DEFAULT 60000",
		"ALTER TABLE streams ADD COLUMN connection_rate_limit_max INTEGER NOT NULL DEFAULT 60",
		"ALTER TABLE streams ADD COLUMN connection_rate_limit_refill_rate INTEGER NOT NULL DEFAULT 10",
		"ALTER TABLE streams ADD COLUMN connection_rate_limit_refill_interval_ms BIGINT NOT NULL DEFAULT 1000",
		"ALTER TABLE streams ADD COLUMN connection_rate_limit_precision_ms INTEGER NOT NULL DEFAULT 100",
		"ALTER TABLE streams ADD COLUMN udp_amplification_max_ratio INTEGER NOT NULL DEFAULT 0",
		"ALTER TABLE streams ADD COLUMN protection_policy_json TEXT NULL",
		"ALTER TABLE streams ADD COLUMN network_privacy_policy_json TEXT NULL",
		"ALTER TABLE streams ADD COLUMN crowdsec_policy_json TEXT NULL",
		"ALTER TABLE streams ADD COLUMN proxy_protocol VARCHAR(16) NOT NULL DEFAULT 'disabled'",
		"ALTER TABLE streams ADD COLUMN incoming_proxy_protocol INTEGER NOT NULL DEFAULT 0",
		"ALTER TABLE streams ADD COLUMN proxy_protocol_trusted_cidrs_json TEXT NULL",
		"ALTER TABLE streams ADD COLUMN bandwidth_policy_json TEXT NULL",
		"ALTER TABLE streams ADD COLUMN origin_health_check_enabled INTEGER NOT NULL DEFAULT 0",
		"ALTER TABLE streams ADD COLUMN origin_health_check_interval_seconds INTEGER NOT NULL DEFAULT 10",
		"ALTER TABLE streams ADD COLUMN origin_health_check_timeout_ms INTEGER NOT NULL DEFAULT 3000",
		"ALTER TABLE streams ADD COLUMN origin_health_check_failure_threshold INTEGER NOT NULL DEFAULT 3",
		"ALTER TABLE streams ADD COLUMN origin_health_check_recovery_threshold INTEGER NOT NULL DEFAULT 2",
		"ALTER TABLE streams ADD COLUMN notification_policy_json TEXT NULL",
		"ALTER TABLE streams ADD COLUMN tunnel_id VARCHAR(64) NULL",
		"ALTER TABLE streams ADD COLUMN tunnel_to_home_bps BIGINT NOT NULL DEFAULT 0",
		"ALTER TABLE streams ADD COLUMN tunnel_from_home_bps BIGINT NOT NULL DEFAULT 0",
	];
	for (const statement of statements) {
		try {
			await db.unsafe(statement);
		} catch (error) {
			if (!duplicateColumnError(error)) throw error;
		}
	}
}

async function ensureGeoIpColumns(): Promise<void> {
	const statements = [
		"ALTER TABLE request_events ADD COLUMN country_code VARCHAR(2) NULL",
		"ALTER TABLE access_sessions ADD COLUMN country_code VARCHAR(2) NULL",
	];
	for (const statement of statements) {
		try {
			await db.unsafe(statement);
		} catch (error) {
			if (!duplicateColumnError(error)) throw error;
		}
	}
}

async function ensureAsnColumns(): Promise<void> {
	const statements = [
		"ALTER TABLE request_events ADD COLUMN asn BIGINT NULL",
		"ALTER TABLE request_events ADD COLUMN asn_org VARCHAR(255) NULL",
		"ALTER TABLE access_sessions ADD COLUMN asn BIGINT NULL",
		"ALTER TABLE access_sessions ADD COLUMN asn_org VARCHAR(255) NULL",
		"ALTER TABLE stream_events ADD COLUMN asn BIGINT NULL",
		"ALTER TABLE stream_events ADD COLUMN asn_org VARCHAR(255) NULL",
	];
	for (const statement of statements) {
		try {
			await db.unsafe(statement);
		} catch (error) {
			if (!duplicateColumnError(error)) throw error;
		}
	}
}

async function ensureAccessSessionColumns(): Promise<void> {
	const statements = [
		"ALTER TABLE access_sessions ADD COLUMN access_user_id VARCHAR(64) NULL",
		"ALTER TABLE access_sessions ADD COLUMN authenticated_at BIGINT NULL",
		"ALTER TABLE access_sessions ADD COLUMN origin_id VARCHAR(64) NULL",
	];
	for (const statement of statements) {
		try {
			await db.unsafe(statement);
		} catch (error) {
			if (!duplicateColumnError(error)) throw error;
		}
	}
}

async function ensureAccessUserColumns(): Promise<void> {
	const statements = [
		"ALTER TABLE access_users ADD COLUMN totp_required INTEGER NOT NULL DEFAULT 0",
		"ALTER TABLE access_users ADD COLUMN totp_secret_encrypted TEXT NULL",
		"ALTER TABLE access_users ADD COLUMN totp_enrolled_at BIGINT NULL",
		"ALTER TABLE access_users ADD COLUMN api_token_hash VARCHAR(64) NULL",
		"ALTER TABLE access_users ADD COLUMN api_token_created_at BIGINT NULL",
	];
	for (const statement of statements) {
		try {
			await db.unsafe(statement);
		} catch (error) {
			if (!duplicateColumnError(error)) throw error;
		}
	}
}

async function ensureApiTokenColumns(): Promise<void> {
	const statements = ["ALTER TABLE api_tokens ADD COLUMN scope TEXT NOT NULL DEFAULT 'monitoring'"];
	for (const statement of statements) {
		try {
			await db.unsafe(statement);
		} catch (error) {
			if (!duplicateColumnError(error)) throw error;
		}
	}
}

async function ensureAccessSettingsColumns(): Promise<void> {
	for (const statement of [
		"ALTER TABLE site_access_settings ADD COLUMN session_verification_token_hash VARCHAR(64) NULL",
		"ALTER TABLE site_access_settings ADD COLUMN session_verification_token_created_at BIGINT NULL",
	]) {
		try {
			await db.unsafe(statement);
		} catch (error) {
			if (!duplicateColumnError(error)) throw error;
		}
	}
}

async function ensureSsoSessionColumns(): Promise<void> {
	const statements = ["ALTER TABLE admin_sessions ADD COLUMN sso_sid VARCHAR(255) NULL", "ALTER TABLE access_sessions ADD COLUMN sso_sid VARCHAR(255) NULL"];
	for (const statement of statements) {
		try {
			await db.unsafe(statement);
		} catch (error) {
			if (!duplicateColumnError(error)) throw error;
		}
	}
}

async function ensureAdminUserSsoColumns(): Promise<void> {
	const statements = [
		"ALTER TABLE admin_users ADD COLUMN sso_subject VARCHAR(512) NULL",
		"ALTER TABLE admin_users ADD COLUMN auth_source VARCHAR(16) NOT NULL DEFAULT 'password'",
	];
	for (const statement of statements) {
		try {
			await db.unsafe(statement);
		} catch (error) {
			if (!duplicateColumnError(error)) throw error;
		}
	}
}

async function ensureAccessUserSsoColumns(): Promise<void> {
	const statements = [
		"ALTER TABLE access_users ADD COLUMN sso_subject VARCHAR(512) NULL",
		"ALTER TABLE access_users ADD COLUMN auth_source VARCHAR(16) NOT NULL DEFAULT 'password'",
		"ALTER TABLE access_users ADD COLUMN sso_issuer TEXT NULL",
	];
	for (const statement of statements) {
		try {
			await db.unsafe(statement);
		} catch (error) {
			if (!duplicateColumnError(error)) throw error;
		}
	}
}

async function ensureSiteSsoFilterColumns(): Promise<void> {
	for (const statement of [
		"ALTER TABLE site_sso_settings ADD COLUMN auto_provision INTEGER NOT NULL DEFAULT 1",
		"ALTER TABLE site_sso_settings ADD COLUMN allowed_email_domains TEXT NULL",
		"ALTER TABLE site_sso_settings ADD COLUMN allowed_groups TEXT NULL",
	]) {
		try {
			await db.unsafe(statement);
		} catch (error) {
			if (!duplicateColumnError(error)) throw error;
		}
	}
}

async function ensureLoginAllowlistColumns(): Promise<void> {
	for (const statement of ["ALTER TABLE admin_users ADD COLUMN allowed_ips TEXT NULL", "ALTER TABLE access_users ADD COLUMN allowed_ips TEXT NULL"]) {
		try {
			await db.unsafe(statement);
		} catch (error) {
			if (!duplicateColumnError(error)) throw error;
		}
	}
}

async function ensureTlsSettingsColumns(): Promise<void> {
	for (const statement of [
		"ALTER TABLE site_tls_settings ADD COLUMN acme_challenge_type VARCHAR(16) NOT NULL DEFAULT 'http-01'",
		"ALTER TABLE site_tls_settings ADD COLUMN acme_dns_provider_id VARCHAR(64) NULL",
	]) {
		try {
			await db.unsafe(statement);
		} catch (error) {
			if (!duplicateColumnError(error)) throw error;
		}
	}
}

async function ensureAdminSessionColumns(): Promise<void> {
	try {
		await db.unsafe("ALTER TABLE admin_sessions ADD COLUMN user_id VARCHAR(64) NULL");
	} catch (error) {
		if (!duplicateColumnError(error)) throw error;
	}
}

async function ensureStreamEventColumns(): Promise<void> {
	for (const statement of [
		"ALTER TABLE stream_events ADD COLUMN protection_rule_id VARCHAR(128) NULL",
		"ALTER TABLE stream_events ADD COLUMN duration_ms BIGINT NULL",
		"ALTER TABLE stream_events ADD COLUMN username VARCHAR(255) NULL",
		"ALTER TABLE stream_events ADD COLUMN network_privacy_json TEXT NULL",
		"ALTER TABLE stream_events ADD COLUMN crowdsec_json TEXT NULL",
	]) {
		try {
			await db.unsafe(statement);
		} catch (error) {
			if (!duplicateColumnError(error)) throw error;
		}
	}
}

async function ensureRequestEventColumns(): Promise<void> {
	const largeTextType = isMySql() ? "LONGTEXT" : "TEXT";
	for (const statement of [
		"ALTER TABLE request_events ADD COLUMN path_only VARCHAR(2048) NULL",
		"ALTER TABLE request_events ADD COLUMN origin_id VARCHAR(64) NULL",
		"ALTER TABLE request_events ADD COLUMN cache_status VARCHAR(16) NULL",
		"ALTER TABLE request_events ADD COLUMN protection_status VARCHAR(16) NULL",
		"ALTER TABLE request_events ADD COLUMN protection_rule_id VARCHAR(128) NULL",
		"ALTER TABLE request_events ADD COLUMN protection_category VARCHAR(64) NULL",
		"ALTER TABLE request_events ADD COLUMN protection_severity VARCHAR(16) NULL",
		"ALTER TABLE request_events ADD COLUMN protection_ruleset_id VARCHAR(128) NULL",
		"ALTER TABLE request_events ADD COLUMN protection_ruleset_version VARCHAR(64) NULL",
		"ALTER TABLE request_events ADD COLUMN protection_matches_json TEXT NULL",
		"ALTER TABLE request_events ADD COLUMN access_username VARCHAR(255) NULL",
		"ALTER TABLE request_events ADD COLUMN origin_username VARCHAR(255) NULL",
		"ALTER TABLE request_events ADD COLUMN referer TEXT NULL",
		"ALTER TABLE request_events ADD COLUMN referer_host VARCHAR(255) NULL",
		"ALTER TABLE request_events ADD COLUMN bot_id VARCHAR(64) NULL",
		"ALTER TABLE request_events ADD COLUMN bot_name VARCHAR(128) NULL",
		"ALTER TABLE request_events ADD COLUMN bot_category VARCHAR(32) NULL",
		"ALTER TABLE request_events ADD COLUMN bot_verified INTEGER NULL",
		"ALTER TABLE request_events ADD COLUMN network_privacy_json TEXT NULL",
		"ALTER TABLE request_events ADD COLUMN crowdsec_json TEXT NULL",
		`ALTER TABLE request_events ADD COLUMN request_body ${largeTextType} NULL`,
		"ALTER TABLE request_events ADD COLUMN request_body_truncated INTEGER NULL",
		"ALTER TABLE request_events ADD COLUMN request_content_type VARCHAR(255) NULL",
		`ALTER TABLE request_events ADD COLUMN response_body ${largeTextType} NULL`,
		"ALTER TABLE request_events ADD COLUMN response_body_truncated INTEGER NULL",
		"ALTER TABLE request_events ADD COLUMN response_content_type VARCHAR(255) NULL",
		"ALTER TABLE request_events ADD COLUMN request_headers TEXT NULL",
		"ALTER TABLE request_events ADD COLUMN request_headers_truncated INTEGER NULL",
		"ALTER TABLE request_events ADD COLUMN response_headers TEXT NULL",
		"ALTER TABLE request_events ADD COLUMN response_headers_truncated INTEGER NULL",
	]) {
		try {
			await db.unsafe(statement);
		} catch (error) {
			if (!duplicateColumnError(error)) throw error;
		}
	}
}

async function ensurePrimaryOrigins(): Promise<void> {
	const sites = (await db`SELECT id,name,origin_url,created_at,updated_at FROM sites`) as Array<{
		id: string;
		name: string;
		origin_url: string;
		created_at: number;
		updated_at: number;
	}>;
	for (const site of sites) {
		const existing = (await db`SELECT id FROM site_origins WHERE site_id=${site.id} AND is_primary=1 LIMIT 1`) as Array<{ id: string }>;
		if (existing.length > 0) continue;
		const id = `origin_${crypto.randomUUID()}`;
		await db`INSERT INTO site_origins (id,site_id,name,origin_url,enabled,draining,priority,weight,health_check_path,is_primary,created_at,updated_at) VALUES (${id},${site.id},${`${site.name} primary`},${site.origin_url},1,0,0,1,${null},1,${site.created_at},${site.updated_at})`;
	}
}

async function ensureStreamNames(): Promise<void> {
	const streams = (await db`SELECT id,incoming_port FROM streams WHERE name=''`) as Array<{ id: string; incoming_port: number }>;
	for (const stream of streams) {
		await db`UPDATE streams SET name=${`Stream on port ${stream.incoming_port}`} WHERE id=${stream.id}`;
	}
}

function isSqlite(): boolean {
	return config.databaseUrl.startsWith("sqlite") || config.databaseUrl.startsWith("file") || config.databaseUrl === ":memory:";
}

async function ensureReplicationChangelogTable(): Promise<void> {
	const largeTextType = isMySql() ? "LONGTEXT" : "TEXT";
	const seqColumn = isMySql() ? "seq BIGINT PRIMARY KEY AUTO_INCREMENT" : isSqlite() ? "seq INTEGER PRIMARY KEY AUTOINCREMENT" : "seq BIGSERIAL PRIMARY KEY";
	await db.unsafe(`CREATE TABLE IF NOT EXISTS replication_changelog (
  ${seqColumn},
  entity_type VARCHAR(32) NOT NULL,
  entity_id VARCHAR(255) NOT NULL,
  op VARCHAR(16) NOT NULL,
  payload_json ${largeTextType} NULL,
  created_at BIGINT NOT NULL
)`);
}

async function ensureSessionRelayOutboxTable(): Promise<void> {
	const largeTextType = isMySql() ? "LONGTEXT" : "TEXT";
	const idColumn = isMySql() ? "id BIGINT PRIMARY KEY AUTO_INCREMENT" : isSqlite() ? "id INTEGER PRIMARY KEY AUTOINCREMENT" : "id BIGSERIAL PRIMARY KEY";
	await db.unsafe(`CREATE TABLE IF NOT EXISTS session_relay_outbox (
  ${idColumn},
  entity_type VARCHAR(32) NOT NULL,
  entity_id VARCHAR(255) NOT NULL,
  op VARCHAR(16) NOT NULL,
  payload_json ${largeTextType} NULL,
  created_at BIGINT NOT NULL
)`);
}

async function ensureReplicationEntityIdWidth(): Promise<void> {
	if (isSqlite()) return;
	for (const table of ["replication_changelog", "session_relay_outbox"] as const) {
		const columns = (
			isMySql()
				? await db`SELECT character_maximum_length FROM information_schema.columns WHERE table_schema=DATABASE() AND table_name=${table} AND column_name='entity_id' LIMIT 1`
				: await db`SELECT character_maximum_length FROM information_schema.columns WHERE table_schema=current_schema() AND table_name=${table} AND column_name='entity_id' LIMIT 1`
		) as Array<{
			character_maximum_length: number | null;
		}>;
		if (Number(columns[0]?.character_maximum_length ?? 0) >= 255) continue;
		if (isMySql()) await db.unsafe(`ALTER TABLE ${table} MODIFY entity_id VARCHAR(255) NOT NULL`);
		else await db.unsafe(`ALTER TABLE ${table} ALTER COLUMN entity_id TYPE VARCHAR(255)`);
	}
}

async function ensureSnapshotStagingPayloadWidth(): Promise<void> {
	if (!isMySql()) return;
	const columns =
		(await db`SELECT data_type FROM information_schema.columns WHERE table_schema=DATABASE() AND table_name='replication_snapshot_staging' AND column_name='payload_json' LIMIT 1`) as Array<{
			data_type: string;
		}>;
	if (columns[0]?.data_type?.toLowerCase() !== "longtext") {
		await db.unsafe("ALTER TABLE replication_snapshot_staging MODIFY payload_json LONGTEXT NOT NULL");
	}
}

async function ensureReplicationCursorColumns(): Promise<void> {
	try {
		await db.unsafe("ALTER TABLE replication_cursor ADD COLUMN bootstrapped INTEGER NOT NULL DEFAULT 0");
	} catch (error) {
		if (!duplicateColumnError(error)) throw error;
	}
}

async function ensureHaClusterConfigColumns(): Promise<void> {
	for (const statement of [
		"ALTER TABLE ha_cluster_config ADD COLUMN cluster_epoch INTEGER NOT NULL DEFAULT 0",
		"ALTER TABLE ha_cluster_config ADD COLUMN authority_fenced INTEGER NOT NULL DEFAULT 0",
		"ALTER TABLE ha_cluster_config ADD COLUMN authority_fence_epoch INTEGER NULL",
		"ALTER TABLE ha_cluster_config ADD COLUMN authority_fence_node_id VARCHAR(64) NULL",
		"ALTER TABLE ha_cluster_config ADD COLUMN authority_fenced_at BIGINT NULL",

		"ALTER TABLE ha_cluster_config ADD COLUMN voted_for_term INTEGER NULL",
		"ALTER TABLE ha_cluster_config ADD COLUMN voted_for_node_id VARCHAR(64) NULL",
		"ALTER TABLE ha_cluster_config ADD COLUMN quorum_fenced INTEGER NOT NULL DEFAULT 0",
		"ALTER TABLE ha_cluster_config ADD COLUMN quorum_fenced_at BIGINT NULL",

		"ALTER TABLE ha_cluster_config ADD COLUMN recent_max_member_count INTEGER NULL",
		"ALTER TABLE ha_cluster_config ADD COLUMN recent_max_member_count_at BIGINT NULL",
	]) {
		try {
			await db.unsafe(statement);
		} catch (error) {
			if (!duplicateColumnError(error)) throw error;
		}
	}
}

async function ensureHaClusterMemberColumns(): Promise<void> {
	for (const statement of [
		"ALTER TABLE ha_cluster_members ADD COLUMN revoked_at BIGINT NULL",
		"ALTER TABLE ha_cluster_members ADD COLUMN credential_hash VARCHAR(64) NULL",
		"ALTER TABLE ha_cluster_members ADD COLUMN activated_at BIGINT NULL",
	]) {
		try {
			await db.unsafe(statement);
		} catch (error) {
			if (!duplicateColumnError(error)) throw error;
		}
	}

	await db.unsafe("UPDATE ha_cluster_members SET activated_at=first_seen_at WHERE activated_at IS NULL AND credential_hash IS NULL AND revoked_at IS NULL");
}

async function ensureReplicationChangelogLockTable(): Promise<void> {
	await db.unsafe("CREATE TABLE IF NOT EXISTS replication_changelog_lock (id INTEGER PRIMARY KEY)");
	if (isSqlite()) return;
	await db.unsafe(
		isMySql()
			? "INSERT IGNORE INTO replication_changelog_lock (id) VALUES (1)"
			: "INSERT INTO replication_changelog_lock (id) VALUES (1) ON CONFLICT (id) DO NOTHING",
	);
}

async function ensureReplicationChangelogState(): Promise<void> {
	const existing = (await db`SELECT high_watermark FROM replication_changelog_state WHERE id=1`) as Array<{ high_watermark: number }>;
	const changelog = (await db`SELECT MAX(seq) AS max_seq FROM replication_changelog`) as Array<{ max_seq: number | null }>;
	const highWatermark = Math.max(Number(existing[0]?.high_watermark ?? 0), Number(changelog[0]?.max_seq ?? 0));
	if (existing.length > 0) await db`UPDATE replication_changelog_state SET high_watermark=${highWatermark} WHERE id=1`;
	else await db`INSERT INTO replication_changelog_state (id,high_watermark) VALUES (1,${highWatermark})`;
}

async function ensureHaNodeIdentity(): Promise<void> {
	const existing = (await db`SELECT node_uuid FROM ha_node_identity WHERE id=1`) as Array<{ node_uuid: string }>;
	if (existing.length > 0) return;
	await db`INSERT INTO ha_node_identity (id,node_uuid) VALUES (1,${crypto.randomUUID()})`;
}

function duplicateIndexError(error: unknown): boolean {
	const message = error instanceof Error ? error.message.toLowerCase() : String(error).toLowerCase();
	return message.includes("already exists") || message.includes("duplicate key name") || message.includes("duplicate index");
}

async function createIndexes(): Promise<void> {
	const mysql = isMySql();
	for (const index of indexes) {
		const columns = mysql ? index.replace("(site_id, path_only, created_at)", "(site_id, path_only(191), created_at)") : index;
		const statement = mysql ? columns.replace(" IF NOT EXISTS", "") : columns;
		try {
			await db.unsafe(statement);
		} catch (error) {
			if (!duplicateIndexError(error)) throw error;
		}
	}
}

export async function migrate(): Promise<void> {
	await db.unsafe(schema);
	await ensureSiteColumns();
	await ensureRoutePolicyColumns();
	await ensureCrowdSecSettingsColumns();
	await ensureIpRuleColumns();
	await ensureStreamColumns();
	await ensureGeoIpColumns();
	await ensureAsnColumns();
	await ensureAccessUserColumns();
	await ensureApiTokenColumns();
	await ensureAccessSettingsColumns();
	await ensureAccessSessionColumns();
	await ensureAdminUserSsoColumns();
	await ensureAccessUserSsoColumns();
	await ensureLoginAllowlistColumns();
	await ensureSiteSsoFilterColumns();
	await ensureSsoSessionColumns();
	await ensureAdminSessionColumns();
	await ensureTlsSettingsColumns();
	await ensureRequestEventColumns();
	await ensureStreamEventColumns();
	await ensureNotificationSchema();
	await ensureOriginColumns();
	await ensurePrimaryOrigins();
	await ensureStreamNames();
	await ensureReplicationChangelogTable();
	await ensureSessionRelayOutboxTable();
	await ensureReplicationEntityIdWidth();
	await ensureSnapshotStagingPayloadWidth();
	await ensureReplicationCursorColumns();
	await ensureReplicationChangelogLockTable();
	await ensureReplicationChangelogState();
	await ensureHaNodeIdentity();
	await ensureHaClusterConfigColumns();
	await ensureHaClusterMemberColumns();
	if (config.databaseUrl.startsWith("sqlite") || config.databaseUrl.startsWith("file") || config.databaseUrl === ":memory:") {
		await db.unsafe("PRAGMA foreign_keys = ON; PRAGMA journal_mode = WAL;");
	}
	await createIndexes();
}
