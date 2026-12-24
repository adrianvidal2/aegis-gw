pub mod audit;
pub mod compliance;
pub mod dispatch;
pub mod metrics;
pub mod peer_linux;

pub use audit::{
    AuditVerificationReport, GENESIS_HASH, MultiFileAuditReport, discover_audit_chain_files,
    seal_audit_record, verify_audit_chain_files, verify_audit_directory, verify_audit_file,
};
pub use compliance::{
    ComplianceReport, GovernanceEventSummary, generate_compliance_report,
    generate_compliance_report_filtered, render_compliance_markdown,
};
pub use dispatch::{
    AlertEvent, format_cef_syslog, sign_hmac_sha256_hex, spawn_alert_dispatcher,
    spawn_siem_dispatcher,
};
pub use metrics::{
    AuditRecord, ControlEvent, EventLevel, GatewaySnapshot, RedactionSummary, RequestPhase,
    RequestSnapshot, TelemetryStore, TraceDiffRecord, UpstreamMetricsSnapshot, process_rss_mib,
};
pub use peer_linux::{lookup_cached_local_peer, resolve_local_tcp_peer};
