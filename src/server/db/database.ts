import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

export interface DatabaseConfig {
  dbPath: string;
}

interface Migration {
  version: number;
  name: string;
  sql: string;
}

const MIGRATIONS: Migration[] = [
  {
    version: 1,
    name: 'initial_em_sentinel_schema',
    sql: `
      CREATE TABLE IF NOT EXISTS schema_migrations (
        version INTEGER PRIMARY KEY,
        name TEXT NOT NULL,
        applied_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS users (
        id TEXT PRIMARY KEY,
        username TEXT NOT NULL UNIQUE,
        email TEXT NOT NULL,
        role TEXT NOT NULL CHECK (role IN ('admin', 'analyst', 'auditor', 'viewer')),
        password_hash TEXT NOT NULL,
        created_at TEXT NOT NULL,
        last_login_at TEXT
      );

      CREATE TABLE IF NOT EXISTS sessions (
        token_hash TEXT PRIMARY KEY,
        user_id TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS assets (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        asset_type TEXT NOT NULL,
        target TEXT NOT NULL,
        owner TEXT NOT NULL,
        environment TEXT NOT NULL,
        criticality TEXT NOT NULL CHECK (criticality IN ('critical', 'high', 'medium', 'low')),
        metadata_json TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS permissions_scope (
        id TEXT PRIMARY KEY,
        asset_id TEXT,
        target_pattern TEXT NOT NULL,
        assessment_mode TEXT NOT NULL CHECK (assessment_mode IN ('passive', 'authorised_active')),
        consent_granted_by TEXT NOT NULL,
        consent_text TEXT NOT NULL,
        scope_notes TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        revoked INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL,
        FOREIGN KEY (asset_id) REFERENCES assets(id) ON DELETE SET NULL
      );

      CREATE TABLE IF NOT EXISTS assessments (
        id TEXT PRIMARY KEY,
        asset_id TEXT,
        target TEXT NOT NULL,
        permission_id TEXT NOT NULL,
        division_id INTEGER NOT NULL,
        division_name TEXT NOT NULL,
        mode TEXT NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('running', 'completed', 'failed', 'blocked')),
        started_at TEXT NOT NULL,
        completed_at TEXT,
        duration_ms INTEGER,
        summary_json TEXT NOT NULL,
        limitations_json TEXT NOT NULL,
        error_message TEXT,
        FOREIGN KEY (asset_id) REFERENCES assets(id) ON DELETE SET NULL,
        FOREIGN KEY (permission_id) REFERENCES permissions_scope(id)
      );

      CREATE TABLE IF NOT EXISTS findings (
        id TEXT PRIMARY KEY,
        assessment_id TEXT NOT NULL,
        asset_id TEXT,
        affected_asset TEXT NOT NULL,
        division_id INTEGER NOT NULL,
        division_name TEXT NOT NULL,
        title TEXT NOT NULL,
        technical_description TEXT NOT NULL,
        evidence_json TEXT NOT NULL,
        severity TEXT NOT NULL CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFORMATIONAL')),
        confidence TEXT NOT NULL CHECK (confidence IN ('HIGH', 'MEDIUM', 'LOW')),
        confidence_score REAL NOT NULL,
        risk_score REAL NOT NULL,
        potential_impact TEXT NOT NULL,
        recommended_remediation TEXT NOT NULL,
        verification_status TEXT NOT NULL CHECK (verification_status IN ('unverified', 'verified_present', 'remediated', 'accepted_risk', 'false_positive')),
        limitations TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        FOREIGN KEY (assessment_id) REFERENCES assessments(id) ON DELETE CASCADE,
        FOREIGN KEY (asset_id) REFERENCES assets(id) ON DELETE SET NULL
      );

      CREATE TABLE IF NOT EXISTS evidence_items (
        id TEXT PRIMARY KEY,
        finding_id TEXT,
        assessment_id TEXT NOT NULL,
        artifact_type TEXT NOT NULL,
        source TEXT NOT NULL,
        captured_at TEXT NOT NULL,
        sha256_hash TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        validation_status TEXT NOT NULL,
        FOREIGN KEY (finding_id) REFERENCES findings(id) ON DELETE SET NULL,
        FOREIGN KEY (assessment_id) REFERENCES assessments(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS error_diagnostics (
        id TEXT PRIMARY KEY,
        source_type TEXT NOT NULL,
        raw_message TEXT NOT NULL,
        status_code INTEGER,
        classification TEXT NOT NULL,
        possible_causes_json TEXT NOT NULL,
        supporting_evidence_json TEXT NOT NULL,
        confidence_level TEXT NOT NULL,
        confidence_score REAL NOT NULL,
        recommended_actions_json TEXT NOT NULL,
        approval_status TEXT NOT NULL CHECK (approval_status IN ('pending', 'approved', 'rejected')),
        verification_status TEXT NOT NULL CHECK (verification_status IN ('unverified', 'resolved', 'persisting')),
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS defensive_actions (
        id TEXT PRIMARY KEY,
        finding_id TEXT,
        diagnostic_id TEXT,
        title TEXT NOT NULL,
        action_type TEXT NOT NULL,
        command_or_guidance TEXT NOT NULL,
        risk_level TEXT NOT NULL CHECK (risk_level IN ('low', 'medium', 'high')),
        approval_status TEXT NOT NULL CHECK (approval_status IN ('pending_approval', 'approved', 'rejected', 'executed', 'verified')),
        approved_by TEXT,
        approved_at TEXT,
        execution_result_json TEXT,
        created_at TEXT NOT NULL,
        FOREIGN KEY (finding_id) REFERENCES findings(id) ON DELETE SET NULL,
        FOREIGN KEY (diagnostic_id) REFERENCES error_diagnostics(id) ON DELETE SET NULL
      );

      CREATE TABLE IF NOT EXISTS audit_logs (
        id TEXT PRIMARY KEY,
        actor TEXT NOT NULL,
        action TEXT NOT NULL,
        resource_type TEXT NOT NULL,
        resource_id TEXT NOT NULL,
        scope_id TEXT,
        outcome TEXT NOT NULL CHECK (outcome IN ('allowed', 'denied', 'completed', 'failed')),
        details_json TEXT NOT NULL,
        timestamp TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS ml_datasets (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        domain TEXT NOT NULL,
        license TEXT NOT NULL,
        source_provenance TEXT NOT NULL,
        record_count INTEGER NOT NULL,
        preprocessing_status TEXT NOT NULL,
        split_config_json TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS ml_experiments (
        id TEXT PRIMARY KEY,
        dataset_id TEXT,
        model_name TEXT NOT NULL,
        architecture_doc TEXT NOT NULL,
        algorithm_type TEXT NOT NULL CHECK (algorithm_type IN ('rule_based', 'statistical_baseline', 'future_ml_pipeline')),
        hyperparameters_json TEXT NOT NULL,
        metrics_json TEXT NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('documented', 'baseline_evaluated', 'planned_training')),
        version TEXT NOT NULL,
        hardware_info_json TEXT NOT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY (dataset_id) REFERENCES ml_datasets(id) ON DELETE SET NULL
      );

      CREATE TABLE IF NOT EXISTS system_settings (
        key TEXT PRIMARY KEY,
        value_json TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS local_advisories (
        id TEXT PRIMARY KEY,
        cve_id TEXT NOT NULL,
        package_name TEXT NOT NULL,
        ecosystem TEXT NOT NULL,
        affected_range TEXT NOT NULL,
        severity TEXT NOT NULL,
        cwe_id TEXT NOT NULL,
        summary TEXT NOT NULL,
        remediation TEXT NOT NULL,
        reference_url TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
      CREATE INDEX IF NOT EXISTS idx_findings_assessment ON findings(assessment_id);
      CREATE INDEX IF NOT EXISTS idx_evidence_assessment ON evidence_items(assessment_id);
      CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_logs(timestamp DESC);
    `,
  },
  {
    version: 2,
    name: 'phase2_website_intelligence_reports',
    sql: `
      CREATE TABLE IF NOT EXISTS website_availability_history (
        id TEXT PRIMARY KEY,
        assessment_id TEXT NOT NULL,
        asset_id TEXT,
        target_url TEXT NOT NULL,
        hostname TEXT NOT NULL,
        http_reachable INTEGER NOT NULL,
        http_status INTEGER,
        https_reachable INTEGER NOT NULL,
        https_status INTEGER,
        https_enforced INTEGER NOT NULL,
        ttfb_ms INTEGER,
        total_duration_ms INTEGER NOT NULL,
        tls_connected INTEGER NOT NULL,
        checked_at TEXT NOT NULL,
        FOREIGN KEY (assessment_id) REFERENCES assessments(id) ON DELETE CASCADE,
        FOREIGN KEY (asset_id) REFERENCES assets(id) ON DELETE SET NULL
      );

      CREATE TABLE IF NOT EXISTS website_reports (
        id TEXT PRIMARY KEY,
        assessment_id TEXT NOT NULL UNIQUE,
        asset_id TEXT,
        target_url TEXT NOT NULL,
        report_json TEXT NOT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY (assessment_id) REFERENCES assessments(id) ON DELETE CASCADE,
        FOREIGN KEY (asset_id) REFERENCES assets(id) ON DELETE SET NULL
      );

      CREATE INDEX IF NOT EXISTS idx_availability_hostname ON website_availability_history(hostname, checked_at DESC);
      CREATE INDEX IF NOT EXISTS idx_website_reports_created ON website_reports(created_at DESC);
    `,
  },
  {
    version: 3,
    name: 'phase3_network_intelligence_diagnostics',
    sql: `
      CREATE TABLE IF NOT EXISTS network_interfaces (
        id TEXT PRIMARY KEY,
        interface_name TEXT NOT NULL,
        interface_type TEXT NOT NULL,
        operational_status TEXT NOT NULL,
        address TEXT NOT NULL,
        family TEXT NOT NULL CHECK (family IN ('IPv4', 'IPv6')),
        netmask TEXT NOT NULL,
        cidr TEXT,
        scope TEXT NOT NULL,
        is_internal INTEGER NOT NULL,
        gateway TEXT,
        captured_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS network_diagnostics (
        id TEXT PRIMARY KEY,
        target_input TEXT NOT NULL,
        hostname TEXT NOT NULL,
        port INTEGER NOT NULL,
        resolved_ips_json TEXT NOT NULL,
        available INTEGER NOT NULL,
        dns_status TEXT NOT NULL,
        dns_ms INTEGER,
        tcp_connect_ms INTEGER,
        http_status INTEGER,
        response_ms INTEGER,
        timeout_ms INTEGER NOT NULL,
        timed_out INTEGER NOT NULL,
        error_category TEXT NOT NULL,
        error_message TEXT,
        permission_id TEXT NOT NULL,
        actor TEXT NOT NULL,
        evidence_id TEXT,
        checked_at TEXT NOT NULL,
        FOREIGN KEY (permission_id) REFERENCES permissions_scope(id)
      );

      CREATE TABLE IF NOT EXISTS network_measurements (
        id TEXT PRIMARY KEY,
        target_input TEXT NOT NULL,
        hostname TEXT NOT NULL,
        port INTEGER NOT NULL,
        probe_method TEXT NOT NULL,
        probe_count INTEGER NOT NULL,
        success_count INTEGER NOT NULL,
        tcp_failed_probe_count INTEGER NOT NULL,
        tcp_failure_rate_percent REAL NOT NULL,
        samples_json TEXT NOT NULL,
        min_ms REAL,
        max_ms REAL,
        avg_ms REAL,
        jitter_ms REAL,
        icmp_packet_loss_percent REAL,
        packet_loss_available INTEGER NOT NULL DEFAULT 0,
        packet_loss_note TEXT NOT NULL,
        quality_class TEXT NOT NULL,
        limitations_json TEXT NOT NULL,
        permission_id TEXT NOT NULL,
        actor TEXT NOT NULL,
        evidence_id TEXT,
        measured_at TEXT NOT NULL,
        FOREIGN KEY (permission_id) REFERENCES permissions_scope(id)
      );

      CREATE TABLE IF NOT EXISTS network_dns_records (
        id TEXT PRIMARY KEY,
        hostname TEXT NOT NULL,
        lookup_ms INTEGER NOT NULL,
        records_json TEXT NOT NULL,
        errors_json TEXT NOT NULL,
        interpretations_json TEXT NOT NULL,
        recommendations_json TEXT NOT NULL,
        permission_id TEXT NOT NULL,
        actor TEXT NOT NULL,
        evidence_id TEXT,
        checked_at TEXT NOT NULL,
        FOREIGN KEY (permission_id) REFERENCES permissions_scope(id)
      );

      CREATE TABLE IF NOT EXISTS network_findings (
        id TEXT PRIMARY KEY,
        diagnostic_id TEXT,
        affected_asset_or_interface TEXT NOT NULL,
        category TEXT NOT NULL CHECK (category IN ('observation', 'configuration_concern', 'confirmed_vulnerability')),
        detection_method TEXT NOT NULL,
        observed_result TEXT NOT NULL,
        evidence_json TEXT NOT NULL,
        severity TEXT NOT NULL CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFORMATIONAL')),
        confidence TEXT NOT NULL CHECK (confidence IN ('HIGH', 'MEDIUM', 'LOW')),
        confidence_score REAL NOT NULL,
        risk_score REAL NOT NULL,
        potential_impact TEXT NOT NULL,
        recommended_remediation TEXT NOT NULL,
        verification_status TEXT NOT NULL CHECK (verification_status IN ('unverified', 'verified_present', 'remediated', 'accepted_risk', 'false_positive')),
        limitations TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS network_availability_history (
        id TEXT PRIMARY KEY,
        target TEXT NOT NULL,
        hostname TEXT NOT NULL,
        port INTEGER NOT NULL,
        check_type TEXT NOT NULL CHECK (check_type IN ('connectivity', 'latency_probe', 'full_diagnose')),
        available INTEGER NOT NULL,
        latency_ms REAL,
        error_category TEXT NOT NULL,
        checked_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS network_firewall_observations (
        id TEXT PRIMARY KEY,
        source TEXT NOT NULL CHECK (source IN ('local_os_connector', 'static_rule_review')),
        platform TEXT NOT NULL,
        firewall_status TEXT NOT NULL,
        profiles_checked_json TEXT NOT NULL,
        static_analysis_summary TEXT,
        inconsistencies_json TEXT NOT NULL,
        static_findings_json TEXT NOT NULL,
        limitations_json TEXT NOT NULL,
        effective_protection_disclaimer TEXT NOT NULL,
        observed_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_net_ifaces_captured ON network_interfaces(captured_at DESC);
      CREATE INDEX IF NOT EXISTS idx_net_diag_target ON network_diagnostics(hostname, checked_at DESC);
      CREATE INDEX IF NOT EXISTS idx_net_meas_target ON network_measurements(hostname, measured_at DESC);
      CREATE INDEX IF NOT EXISTS idx_net_dns_host ON network_dns_records(hostname, checked_at DESC);
      CREATE INDEX IF NOT EXISTS idx_net_findings_sev ON network_findings(severity, created_at DESC);
      CREATE INDEX IF NOT EXISTS idx_net_avail_hist ON network_availability_history(hostname, checked_at DESC);
      CREATE INDEX IF NOT EXISTS idx_net_fw_time ON network_firewall_observations(observed_at DESC);
    `,
  },
  {
    version: 4,
    name: 'phase4_device_security_endpoint_intelligence',
    sql: `
      CREATE TABLE IF NOT EXISTS local_agent_pairings (
        id TEXT PRIMARY KEY,
        device_id TEXT NOT NULL,
        platform TEXT NOT NULL CHECK (platform IN ('windows', 'linux', 'macos')),
        device_label TEXT NOT NULL,
        agent_url TEXT NOT NULL,
        token_hash TEXT,
        token_expires_at TEXT NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('paired_connected', 'paired_disconnected', 'revoked')),
        approved_operations_json TEXT NOT NULL,
        permission_scope_id TEXT,
        paired_by TEXT NOT NULL,
        last_heartbeat_at TEXT,
        revoked_at TEXT,
        created_at TEXT NOT NULL,
        FOREIGN KEY (permission_scope_id) REFERENCES permissions_scope(id) ON DELETE SET NULL
      );

      CREATE TABLE IF NOT EXISTS local_agent_audit_events (
        id TEXT PRIMARY KEY,
        pairing_id TEXT,
        device_id TEXT NOT NULL,
        operation_id TEXT NOT NULL,
        actor TEXT NOT NULL,
        outcome TEXT NOT NULL CHECK (outcome IN ('allowed', 'denied', 'completed', 'failed')),
        read_only INTEGER NOT NULL DEFAULT 1,
        duration_ms INTEGER,
        details_json TEXT NOT NULL,
        timestamp TEXT NOT NULL,
        FOREIGN KEY (pairing_id) REFERENCES local_agent_pairings(id) ON DELETE SET NULL
      );

      CREATE TABLE IF NOT EXISTS device_assessments (
        id TEXT PRIMARY KEY,
        asset_id TEXT,
        device_id TEXT NOT NULL,
        pairing_id TEXT,
        platform TEXT NOT NULL CHECK (platform IN ('windows', 'linux', 'macos')),
        permission_id TEXT NOT NULL,
        actor TEXT NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('running', 'completed', 'partial', 'failed', 'denied')),
        operations_executed_json TEXT NOT NULL,
        limitations_json TEXT NOT NULL,
        evidence_id TEXT,
        started_at TEXT NOT NULL,
        completed_at TEXT,
        FOREIGN KEY (asset_id) REFERENCES assets(id) ON DELETE SET NULL,
        FOREIGN KEY (pairing_id) REFERENCES local_agent_pairings(id) ON DELETE SET NULL,
        FOREIGN KEY (permission_id) REFERENCES permissions_scope(id)
      );

      CREATE TABLE IF NOT EXISTS device_inventory (
        id TEXT PRIMARY KEY,
        assessment_id TEXT NOT NULL,
        device_id TEXT NOT NULL,
        hostname TEXT NOT NULL,
        os_name TEXT NOT NULL,
        os_version TEXT NOT NULL,
        os_build TEXT NOT NULL,
        architecture TEXT NOT NULL,
        uptime_seconds INTEGER,
        processor_model TEXT,
        processor_cores INTEGER,
        memory_total_bytes INTEGER,
        memory_used_bytes INTEGER,
        memory_usage_percent REAL,
        storage_volumes_json TEXT NOT NULL,
        network_adapters_json TEXT NOT NULL,
        unavailable_fields_json TEXT NOT NULL,
        permission_id TEXT NOT NULL,
        assessed_at TEXT NOT NULL,
        FOREIGN KEY (assessment_id) REFERENCES device_assessments(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS device_process_observations (
        id TEXT PRIMARY KEY,
        assessment_id TEXT NOT NULL,
        device_id TEXT NOT NULL,
        pid INTEGER NOT NULL,
        name TEXT NOT NULL,
        executable_path TEXT,
        path_status TEXT NOT NULL CHECK (path_status IN ('available', 'access_denied', 'unavailable')),
        start_time TEXT,
        cpu_seconds REAL,
        working_set_mb REAL,
        observation_status TEXT NOT NULL CHECK (observation_status IN ('normal', 'requires_review')),
        evidence_note TEXT,
        confidence TEXT NOT NULL CHECK (confidence IN ('HIGH', 'MEDIUM', 'LOW')),
        confidence_score REAL NOT NULL,
        observed_at TEXT NOT NULL,
        FOREIGN KEY (assessment_id) REFERENCES device_assessments(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS device_software_inventory (
        id TEXT PRIMARY KEY,
        assessment_id TEXT NOT NULL,
        device_id TEXT NOT NULL,
        name TEXT NOT NULL,
        publisher TEXT,
        version TEXT,
        install_date TEXT,
        registry_location TEXT,
        metadata_missing_json TEXT NOT NULL,
        observed_at TEXT NOT NULL,
        FOREIGN KEY (assessment_id) REFERENCES device_assessments(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS device_startup_observations (
        id TEXT PRIMARY KEY,
        assessment_id TEXT NOT NULL,
        device_id TEXT NOT NULL,
        source_type TEXT NOT NULL CHECK (source_type IN ('registry_run', 'startup_folder', 'scheduled_task')),
        location TEXT NOT NULL,
        item_name TEXT NOT NULL,
        executable_path TEXT,
        publisher TEXT,
        signature_status TEXT NOT NULL CHECK (signature_status IN ('signed_valid', 'unsigned', 'unknown', 'unavailable')),
        classification TEXT NOT NULL CHECK (classification IN ('expected', 'requires_review')),
        observed_at TEXT NOT NULL,
        FOREIGN KEY (assessment_id) REFERENCES device_assessments(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS device_security_posture (
        id TEXT PRIMARY KEY,
        assessment_id TEXT NOT NULL,
        device_id TEXT NOT NULL,
        defender_status TEXT NOT NULL,
        realtime_protection TEXT NOT NULL,
        firewall_profiles_json TEXT NOT NULL,
        windows_update_json TEXT NOT NULL,
        secure_boot_status TEXT NOT NULL,
        uac_json TEXT NOT NULL,
        bitlocker_volumes_json TEXT NOT NULL,
        os_support_json TEXT NOT NULL,
        elevation_required_fields_json TEXT NOT NULL,
        disclaimer TEXT NOT NULL,
        observed_at TEXT NOT NULL,
        FOREIGN KEY (assessment_id) REFERENCES device_assessments(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS device_health_history (
        id TEXT PRIMARY KEY,
        assessment_id TEXT NOT NULL,
        device_id TEXT NOT NULL,
        cpu_utilization_percent REAL,
        memory_utilization_percent REAL,
        storage_max_utilization_percent REAL,
        uptime_seconds INTEGER,
        health_observations_json TEXT NOT NULL,
        collection_failures_json TEXT NOT NULL,
        distinction_note TEXT NOT NULL,
        observed_at TEXT NOT NULL,
        FOREIGN KEY (assessment_id) REFERENCES device_assessments(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS device_findings (
        id TEXT PRIMARY KEY,
        assessment_id TEXT NOT NULL,
        device_id TEXT NOT NULL,
        observation TEXT NOT NULL,
        detection_method TEXT NOT NULL,
        evidence_reference TEXT,
        evidence_details_json TEXT NOT NULL,
        severity TEXT NOT NULL CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFORMATIONAL')),
        confidence TEXT NOT NULL CHECK (confidence IN ('HIGH', 'MEDIUM', 'LOW')),
        confidence_score REAL NOT NULL,
        risk_score REAL NOT NULL,
        potential_impact TEXT NOT NULL,
        recommended_remediation TEXT NOT NULL,
        verification_status TEXT NOT NULL CHECK (verification_status IN ('unverified', 'verified_present', 'remediated', 'accepted_risk', 'false_positive')),
        limitations TEXT NOT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY (assessment_id) REFERENCES device_assessments(id) ON DELETE CASCADE
      );

      CREATE INDEX IF NOT EXISTS idx_dev_pairings_status ON local_agent_pairings(status, created_at DESC);
      CREATE INDEX IF NOT EXISTS idx_dev_audit_time ON local_agent_audit_events(timestamp DESC);
      CREATE INDEX IF NOT EXISTS idx_dev_assess_time ON device_assessments(device_id, started_at DESC);
      CREATE INDEX IF NOT EXISTS idx_dev_inv_time ON device_inventory(device_id, assessed_at DESC);
      CREATE INDEX IF NOT EXISTS idx_dev_proc_assess ON device_process_observations(assessment_id, working_set_mb DESC);
      CREATE INDEX IF NOT EXISTS idx_dev_sw_assess ON device_software_inventory(assessment_id, name);
      CREATE INDEX IF NOT EXISTS idx_dev_startup_assess ON device_startup_observations(assessment_id, classification);
      CREATE INDEX IF NOT EXISTS idx_dev_posture_time ON device_security_posture(device_id, observed_at DESC);
      CREATE INDEX IF NOT EXISTS idx_dev_health_time ON device_health_history(device_id, observed_at DESC);
      CREATE INDEX IF NOT EXISTS idx_dev_findings_sev ON device_findings(severity, created_at DESC);
    `,
  },
  {
    version: 5,
    name: 'phase5_threat_vulnerability_intelligence',
    sql: `
      CREATE TABLE IF NOT EXISTS vulnerability_datasets (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        source_provenance TEXT NOT NULL,
        record_count INTEGER NOT NULL,
        version TEXT NOT NULL,
        imported_at TEXT NOT NULL,
        checksum TEXT NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('validated', 'pending', 'flagged'))
      );

      CREATE TABLE IF NOT EXISTS vulnerability_records (
        id TEXT PRIMARY KEY,
        cve_id TEXT NOT NULL UNIQUE,
        dataset_id TEXT NOT NULL,
        title TEXT NOT NULL,
        description TEXT NOT NULL,
        cvss_score REAL,
        severity TEXT NOT NULL CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFORMATIONAL')),
        cwe_id TEXT NOT NULL,
        published_date TEXT NOT NULL,
        modified_date TEXT NOT NULL,
        remediation TEXT NOT NULL,
        patch_available INTEGER NOT NULL DEFAULT 1,
        references_json TEXT NOT NULL,
        FOREIGN KEY (dataset_id) REFERENCES vulnerability_datasets(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS vulnerability_products (
        id TEXT PRIMARY KEY,
        vulnerability_id TEXT NOT NULL,
        product_name TEXT NOT NULL,
        vendor TEXT,
        affected_version_range TEXT NOT NULL,
        vulnerable_flag INTEGER NOT NULL DEFAULT 1,
        FOREIGN KEY (vulnerability_id) REFERENCES vulnerability_records(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS security_advisories (
        id TEXT PRIMARY KEY,
        advisory_id TEXT NOT NULL UNIQUE,
        source TEXT NOT NULL,
        title TEXT NOT NULL,
        severity TEXT NOT NULL CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFORMATIONAL')),
        summary TEXT NOT NULL,
        affected_products_json TEXT NOT NULL,
        published_date TEXT NOT NULL,
        reference_url TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS threat_records (
        id TEXT PRIMARY KEY,
        threat_name TEXT NOT NULL,
        threat_type TEXT NOT NULL CHECK (threat_type IN ('actor', 'campaign', 'malware', 'technique', 'phish')),
        campaign_name TEXT,
        malware_family TEXT,
        attck_technique_id TEXT,
        description TEXT NOT NULL,
        confidence TEXT NOT NULL CHECK (confidence IN ('HIGH', 'MEDIUM', 'LOW')),
        confidence_score REAL NOT NULL,
        source TEXT NOT NULL,
        mitigations_json TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS threat_indicators (
        id TEXT PRIMARY KEY,
        indicator_type TEXT NOT NULL CHECK (indicator_type IN ('file_hash', 'domain', 'ipv4', 'url', 'email')),
        indicator_value TEXT NOT NULL,
        confidence TEXT NOT NULL CHECK (confidence IN ('HIGH', 'MEDIUM', 'LOW')),
        source TEXT NOT NULL,
        expires_at TEXT,
        context_json TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS file_analysis_records (
        id TEXT PRIMARY KEY,
        filename TEXT NOT NULL,
        size_bytes INTEGER NOT NULL,
        sha256_hash TEXT NOT NULL,
        detected_magic_type TEXT NOT NULL,
        extension_mismatch INTEGER NOT NULL,
        shannon_entropy_bits REAL NOT NULL,
        entropy_assessment TEXT NOT NULL,
        suspicious_strings_json TEXT NOT NULL,
        limitations_json TEXT NOT NULL,
        assessed_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS threat_correlations (
        id TEXT PRIMARY KEY,
        related_asset_id TEXT,
        related_indicators_json TEXT NOT NULL,
        supporting_evidence_json TEXT NOT NULL,
        reasoning_explanation TEXT NOT NULL,
        confidence TEXT NOT NULL CHECK (confidence IN ('HIGH', 'MEDIUM', 'LOW')),
        confidence_score REAL NOT NULL,
        severity TEXT NOT NULL CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFORMATIONAL')),
        potential_impact TEXT NOT NULL,
        recommended_response TEXT NOT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY (related_asset_id) REFERENCES assets(id) ON DELETE SET NULL
      );

      CREATE TABLE IF NOT EXISTS vulnerability_assessments (
        id TEXT PRIMARY KEY,
        software_inventory_id TEXT,
        scanned_items_count INTEGER NOT NULL,
        vulnerability_matches_count INTEGER NOT NULL,
        matches_json TEXT NOT NULL,
        summary TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_vuln_cve ON vulnerability_records(cve_id);
      CREATE INDEX IF NOT EXISTS idx_vuln_sev ON vulnerability_records(severity);
      CREATE INDEX IF NOT EXISTS idx_threat_type ON threat_records(threat_type);
      CREATE INDEX IF NOT EXISTS idx_ioc_val ON threat_indicators(indicator_value);
      CREATE INDEX IF NOT EXISTS idx_corr_sev ON threat_correlations(severity, created_at DESC);
    `,
  },
  {
    version: 6,
    name: 'phase6_identity_privacy_cryptography',
    sql: `
      CREATE TABLE IF NOT EXISTS identity_accounts (
        id TEXT PRIMARY KEY,
        account_identifier TEXT NOT NULL UNIQUE,
        display_name TEXT NOT NULL,
        account_type TEXT NOT NULL CHECK (account_type IN ('human', 'service', 'admin', 'operator')),
        source_provenance TEXT NOT NULL,
        role_name TEXT NOT NULL,
        mfa_enrolled INTEGER,
        status TEXT NOT NULL CHECK (status IN ('active', 'inactive', 'disabled', 'unknown')),
        last_activity_at TEXT,
        activity_evidence_reliable INTEGER NOT NULL DEFAULT 0,
        privilege_level TEXT NOT NULL CHECK (privilege_level IN ('standard', 'elevated', 'privileged')),
        risk_score REAL NOT NULL DEFAULT 0,
        metadata_json TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS identity_roles_permissions (
        id TEXT PRIMARY KEY,
        role_name TEXT NOT NULL,
        permission_scope TEXT NOT NULL,
        resource_pattern TEXT NOT NULL,
        privilege_tier TEXT NOT NULL CHECK (privilege_tier IN ('standard', 'elevated', 'privileged')),
        least_privilege_status TEXT NOT NULL CHECK (least_privilege_status IN ('compliant', 'excessive', 'conflicting', 'needs_review')),
        conflicting_with TEXT,
        provenance TEXT NOT NULL,
        notes TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS identity_access_reviews (
        id TEXT PRIMARY KEY,
        target_scope TEXT NOT NULL,
        reviewer TEXT NOT NULL,
        review_type TEXT NOT NULL CHECK (review_type IN ('least_privilege', 'excessive_permission', 'conflict_check', 'stale_account', 'permission_change')),
        summary TEXT NOT NULL,
        findings_count INTEGER NOT NULL DEFAULT 0,
        status TEXT NOT NULL CHECK (status IN ('completed', 'requires_action')),
        provenance TEXT NOT NULL,
        details_json TEXT NOT NULL,
        reviewed_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS auth_policies (
        id TEXT PRIMARY KEY,
        policy_name TEXT NOT NULL,
        min_password_length INTEGER NOT NULL,
        requires_complexity INTEGER NOT NULL,
        mfa_required_all INTEGER NOT NULL,
        mfa_required_admins INTEGER NOT NULL,
        max_session_ttl_minutes INTEGER NOT NULL,
        idle_timeout_minutes INTEGER NOT NULL,
        lockout_threshold INTEGER NOT NULL,
        lockout_duration_minutes INTEGER NOT NULL,
        recovery_policy_mode TEXT NOT NULL,
        token_hashing_algorithm TEXT NOT NULL,
        provenance TEXT NOT NULL,
        risk_score REAL NOT NULL,
        assessed_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS auth_observations (
        id TEXT PRIMARY KEY,
        assessment_id TEXT,
        event_category TEXT NOT NULL CHECK (event_category IN ('login_success', 'login_failure', 'mfa_challenge', 'session_created', 'session_revoked', 'lockout_triggered', 'policy_change')),
        actor_label TEXT NOT NULL,
        source_context TEXT NOT NULL,
        anomaly_flag INTEGER NOT NULL DEFAULT 0,
        rule_triggered TEXT,
        severity TEXT NOT NULL CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFORMATIONAL')),
        confidence TEXT NOT NULL CHECK (confidence IN ('HIGH', 'MEDIUM', 'LOW')),
        explanation TEXT NOT NULL,
        observed_at TEXT NOT NULL,
        provenance TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS session_security_observations (
        id TEXT PRIMARY KEY,
        assessment_id TEXT,
        target_surface TEXT NOT NULL,
        session_mechanism TEXT NOT NULL,
        http_only INTEGER,
        secure_flag INTEGER,
        same_site TEXT,
        max_age_seconds INTEGER,
        revocation_supported INTEGER NOT NULL,
        expiration_enforced INTEGER NOT NULL,
        risk_score REAL NOT NULL,
        severity TEXT NOT NULL CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFORMATIONAL')),
        explanation TEXT NOT NULL,
        provenance TEXT NOT NULL,
        observed_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS data_asset_inventory (
        id TEXT PRIMARY KEY,
        asset_name TEXT NOT NULL,
        data_category TEXT NOT NULL CHECK (data_category IN ('pii', 'financial', 'health', 'credentials_metadata', 'operational', 'public')),
        storage_location TEXT NOT NULL,
        owner TEXT NOT NULL,
        classification_basis TEXT NOT NULL CHECK (classification_basis IN ('metadata_only', 'authorized_sample', 'declared')),
        retention_days INTEGER,
        encryption_at_rest_state TEXT NOT NULL CHECK (encryption_at_rest_state IN ('enabled', 'disabled', 'unknown')),
        backup_policy_state TEXT NOT NULL CHECK (backup_policy_state IN ('configured', 'unconfigured', 'unknown')),
        sharing_scope TEXT NOT NULL CHECK (sharing_scope IN ('internal', 'restricted', 'public', 'unknown')),
        metadata_json TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS privacy_assessments (
        id TEXT PRIMARY KEY,
        asset_id TEXT,
        assessment_scope TEXT NOT NULL,
        exposure_score REAL NOT NULL,
        confirmed_indicators_count INTEGER NOT NULL DEFAULT 0,
        possible_indicators_count INTEGER NOT NULL DEFAULT 0,
        retention_compliant INTEGER,
        minimization_compliant INTEGER,
        explanation TEXT NOT NULL,
        limitations TEXT NOT NULL,
        provenance TEXT NOT NULL,
        assessed_at TEXT NOT NULL,
        FOREIGN KEY (asset_id) REFERENCES data_asset_inventory(id) ON DELETE SET NULL
      );

      CREATE TABLE IF NOT EXISTS data_protection_policies (
        id TEXT PRIMARY KEY,
        policy_name TEXT NOT NULL,
        retention_limit_days INTEGER NOT NULL,
        minimization_enforced INTEGER NOT NULL,
        backup_encryption_required INTEGER NOT NULL,
        backup_frequency_hours INTEGER NOT NULL,
        access_audit_enabled INTEGER NOT NULL,
        sharing_restriction_level TEXT NOT NULL CHECK (sharing_restriction_level IN ('strict_least_privilege', 'internal_only', 'permissive')),
        provenance TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS crypto_inventories (
        id TEXT PRIMARY KEY,
        target_name TEXT NOT NULL,
        component_type TEXT NOT NULL CHECK (component_type IN ('tls_endpoint', 'storage_volume', 'hash_usage', 'key_management', 'config_snippet')),
        protocol_or_algorithm TEXT NOT NULL,
        key_size_bits INTEGER,
        encryption_in_transit TEXT NOT NULL CHECK (encryption_in_transit IN ('enforced', 'partial', 'absent', 'unknown')),
        encryption_at_rest TEXT NOT NULL CHECK (encryption_at_rest IN ('enforced', 'absent', 'unknown')),
        key_rotation_days INTEGER,
        status TEXT NOT NULL CHECK (status IN ('strong', 'acceptable', 'weak', 'deprecated', 'unknown')),
        provenance TEXT NOT NULL,
        assessed_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS certificate_assessments (
        id TEXT PRIMARY KEY,
        subject_cn TEXT NOT NULL,
        san_list_json TEXT NOT NULL,
        issuer TEXT NOT NULL,
        signature_algorithm TEXT NOT NULL,
        key_type TEXT NOT NULL,
        key_size_bits INTEGER,
        valid_from TEXT NOT NULL,
        valid_to TEXT NOT NULL,
        days_remaining INTEGER,
        chain_verified INTEGER,
        hostname_verified INTEGER,
        renewal_status TEXT NOT NULL CHECK (renewal_status IN ('healthy', 'expiring_soon', 'expired', 'untrusted', 'unknown')),
        provenance TEXT NOT NULL,
        assessed_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS encryption_observations (
        id TEXT PRIMARY KEY,
        inventory_id TEXT,
        assessment_id TEXT,
        observation_title TEXT NOT NULL,
        algorithm_classification TEXT NOT NULL CHECK (algorithm_classification IN ('recommended', 'legacy', 'weak', 'broken')),
        severity TEXT NOT NULL CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFORMATIONAL')),
        confidence TEXT NOT NULL CHECK (confidence IN ('HIGH', 'MEDIUM', 'LOW')),
        explanation TEXT NOT NULL,
        recommendation TEXT NOT NULL,
        provenance TEXT NOT NULL,
        observed_at TEXT NOT NULL,
        FOREIGN KEY (inventory_id) REFERENCES crypto_inventories(id) ON DELETE SET NULL
      );

      CREATE TABLE IF NOT EXISTS phase6_assessments (
        id TEXT PRIMARY KEY,
        assessment_type TEXT NOT NULL,
        target_scope TEXT NOT NULL,
        division_ids_json TEXT NOT NULL,
        permission_id TEXT,
        actor TEXT NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('completed', 'blocked', 'failed')),
        overall_risk_score REAL NOT NULL,
        findings_count INTEGER NOT NULL DEFAULT 0,
        summary TEXT NOT NULL,
        limitations_json TEXT NOT NULL,
        provenance TEXT NOT NULL,
        started_at TEXT NOT NULL,
        completed_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS identity_privacy_findings (
        id TEXT PRIMARY KEY,
        assessment_id TEXT NOT NULL,
        division_id INTEGER NOT NULL CHECK (division_id IN (29, 30, 31, 32)),
        division_name TEXT NOT NULL,
        finding_title TEXT NOT NULL,
        category TEXT NOT NULL CHECK (category IN ('identity_access', 'authentication', 'privacy_data', 'cryptography')),
        severity TEXT NOT NULL CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFORMATIONAL')),
        confidence TEXT NOT NULL CHECK (confidence IN ('HIGH', 'MEDIUM', 'LOW')),
        confidence_score REAL NOT NULL,
        risk_score REAL NOT NULL,
        supporting_evidence_json TEXT NOT NULL,
        detection_method TEXT NOT NULL,
        explanation TEXT NOT NULL,
        recommended_action TEXT NOT NULL,
        verification_status TEXT NOT NULL CHECK (verification_status IN ('unverified', 'verified_present', 'remediated', 'accepted_risk', 'false_positive')),
        source_provenance TEXT NOT NULL,
        limitations TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        FOREIGN KEY (assessment_id) REFERENCES phase6_assessments(id) ON DELETE CASCADE
      );

      CREATE INDEX IF NOT EXISTS idx_id_acc_priv ON identity_accounts(privilege_level, status);
      CREATE INDEX IF NOT EXISTS idx_id_roles_name ON identity_roles_permissions(role_name, least_privilege_status);
      CREATE INDEX IF NOT EXISTS idx_id_rev_time ON identity_access_reviews(reviewed_at DESC);
      CREATE INDEX IF NOT EXISTS idx_auth_pol_time ON auth_policies(assessed_at DESC);
      CREATE INDEX IF NOT EXISTS idx_auth_obs_time ON auth_observations(observed_at DESC, anomaly_flag);
      CREATE INDEX IF NOT EXISTS idx_sess_obs_time ON session_security_observations(observed_at DESC);
      CREATE INDEX IF NOT EXISTS idx_data_asset_cat ON data_asset_inventory(data_category, encryption_at_rest_state);
      CREATE INDEX IF NOT EXISTS idx_priv_ass_time ON privacy_assessments(assessed_at DESC);
      CREATE INDEX IF NOT EXISTS idx_crypto_inv_status ON crypto_inventories(status, assessed_at DESC);
      CREATE INDEX IF NOT EXISTS idx_cert_ass_exp ON certificate_assessments(renewal_status, assessed_at DESC);
      CREATE INDEX IF NOT EXISTS idx_enc_obs_sev ON encryption_observations(severity, observed_at DESC);
      CREATE INDEX IF NOT EXISTS idx_p6_find_div ON identity_privacy_findings(division_id, severity, created_at DESC);
      CREATE INDEX IF NOT EXISTS idx_p6_ass_time ON phase6_assessments(completed_at DESC);
    `,
  },
  {
    version: 7,
    name: 'phase7_digital_forensics_incident_response',
    sql: `
      CREATE TABLE IF NOT EXISTS forensic_cases (
        id TEXT PRIMARY KEY,
        case_number TEXT NOT NULL UNIQUE,
        title TEXT NOT NULL,
        description TEXT NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('open', 'active_investigation', 'under_review', 'closed')),
        priority TEXT NOT NULL CHECK (priority IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFORMATIONAL')),
        lead_investigator TEXT NOT NULL,
        authorization_scope_id TEXT,
        source_provenance TEXT NOT NULL,
        limitations_json TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        FOREIGN KEY (authorization_scope_id) REFERENCES permissions_scope(id) ON DELETE SET NULL
      );

      CREATE TABLE IF NOT EXISTS forensic_evidence_records (
        id TEXT PRIMARY KEY,
        case_id TEXT NOT NULL,
        asset_id TEXT,
        evidence_title TEXT NOT NULL,
        artifact_type TEXT NOT NULL CHECK (artifact_type IN ('file_artifact', 'directory_manifest', 'log_export', 'archive_package', 'document_artifact', 'metadata_snapshot')),
        artifact_role TEXT NOT NULL CHECK (artifact_role IN ('original_reference', 'forensic_copy', 'derived_analysis')),
        parent_evidence_id TEXT,
        source_path_or_origin TEXT NOT NULL,
        custodian_owner TEXT NOT NULL,
        acquired_by TEXT NOT NULL,
        acquired_at TEXT NOT NULL,
        size_bytes INTEGER NOT NULL DEFAULT 0,
        sha256_hash TEXT NOT NULL,
        integrity_status TEXT NOT NULL CHECK (integrity_status IN ('verified', 'unverified', 'mismatch_tampered', 'incomplete')),
        version_number INTEGER NOT NULL DEFAULT 1,
        is_complete INTEGER NOT NULL DEFAULT 1,
        reliability TEXT NOT NULL CHECK (reliability IN ('HIGH', 'MEDIUM', 'LOW')),
        reliability_note TEXT NOT NULL,
        handling_notes TEXT NOT NULL,
        metadata_json TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        FOREIGN KEY (case_id) REFERENCES forensic_cases(id) ON DELETE CASCADE,
        FOREIGN KEY (asset_id) REFERENCES assets(id) ON DELETE SET NULL,
        FOREIGN KEY (parent_evidence_id) REFERENCES forensic_evidence_records(id) ON DELETE SET NULL
      );

      CREATE TABLE IF NOT EXISTS forensic_evidence_integrity_checks (
        id TEXT PRIMARY KEY,
        evidence_id TEXT NOT NULL,
        expected_sha256 TEXT NOT NULL,
        computed_sha256 TEXT NOT NULL,
        matched INTEGER NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('verified', 'unverified', 'mismatch_tampered', 'incomplete')),
        checked_by TEXT NOT NULL,
        verification_method TEXT NOT NULL CHECK (verification_method IN ('stored_sha256_recheck', 're_submitted_digest', 're_submitted_bytes')),
        notes TEXT NOT NULL,
        checked_at TEXT NOT NULL,
        FOREIGN KEY (evidence_id) REFERENCES forensic_evidence_records(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS forensic_chain_of_custody (
        id TEXT PRIMARY KEY,
        evidence_id TEXT NOT NULL,
        case_id TEXT NOT NULL,
        action_type TEXT NOT NULL CHECK (action_type IN ('acquired', 'custody_transferred', 'integrity_checked', 'examined_static', 'forensic_copy_created', 'associated_to_incident', 'exported')),
        actor TEXT NOT NULL,
        from_custodian TEXT,
        to_custodian TEXT,
        purpose TEXT NOT NULL,
        integrity_verified INTEGER NOT NULL DEFAULT 1,
        sha256_at_event TEXT NOT NULL,
        notes TEXT NOT NULL,
        occurred_at TEXT NOT NULL,
        FOREIGN KEY (evidence_id) REFERENCES forensic_evidence_records(id) ON DELETE CASCADE,
        FOREIGN KEY (case_id) REFERENCES forensic_cases(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS forensic_observations (
        id TEXT PRIMARY KEY,
        case_id TEXT NOT NULL,
        evidence_id TEXT,
        observation_type TEXT NOT NULL CHECK (observation_type IN ('file_signature_mismatch', 'archive_limit_or_nesting', 'document_active_marker', 'log_anomaly', 'integrity_mismatch', 'static_indicator', 'system_event')),
        source TEXT NOT NULL,
        summary TEXT NOT NULL,
        confidence TEXT NOT NULL CHECK (confidence IN ('HIGH', 'MEDIUM', 'LOW')),
        confidence_score REAL NOT NULL,
        severity TEXT NOT NULL CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFORMATIONAL')),
        reliability TEXT NOT NULL CHECK (reliability IN ('HIGH', 'MEDIUM', 'LOW')),
        details_json TEXT NOT NULL,
        limitations TEXT NOT NULL,
        observed_at TEXT NOT NULL,
        FOREIGN KEY (case_id) REFERENCES forensic_cases(id) ON DELETE CASCADE,
        FOREIGN KEY (evidence_id) REFERENCES forensic_evidence_records(id) ON DELETE SET NULL
      );

      CREATE TABLE IF NOT EXISTS forensic_analysis_results (
        id TEXT PRIMARY KEY,
        case_id TEXT NOT NULL,
        evidence_id TEXT,
        analysis_type TEXT NOT NULL CHECK (analysis_type IN ('file_metadata_exam', 'log_correlation', 'provenance_review', 'timeline_analysis')),
        reproducible_params_json TEXT NOT NULL,
        findings_summary TEXT NOT NULL,
        suspicious_indicators_json TEXT NOT NULL,
        evidence_links_json TEXT NOT NULL,
        analyst_notes TEXT NOT NULL,
        confidence TEXT NOT NULL CHECK (confidence IN ('HIGH', 'MEDIUM', 'LOW')),
        confidence_score REAL NOT NULL,
        limitations_json TEXT NOT NULL,
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY (case_id) REFERENCES forensic_cases(id) ON DELETE CASCADE,
        FOREIGN KEY (evidence_id) REFERENCES forensic_evidence_records(id) ON DELETE SET NULL
      );

      CREATE TABLE IF NOT EXISTS incident_records (
        id TEXT PRIMARY KEY,
        case_id TEXT,
        title TEXT NOT NULL,
        summary TEXT NOT NULL,
        lifecycle_status TEXT NOT NULL CHECK (lifecycle_status IN ('DETECTED', 'TRIAGED', 'INVESTIGATING', 'RESPONSE_RECOMMENDED', 'UNDER_REVIEW', 'RESOLVED', 'CLOSED')),
        severity TEXT NOT NULL CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFORMATIONAL')),
        confidence TEXT NOT NULL CHECK (confidence IN ('HIGH', 'MEDIUM', 'LOW')),
        confidence_score REAL NOT NULL,
        impact_score REAL NOT NULL DEFAULT 0,
        impact_assessment TEXT NOT NULL,
        affected_assets_json TEXT NOT NULL,
        lead_responder TEXT NOT NULL,
        source_reliability TEXT NOT NULL CHECK (source_reliability IN ('HIGH', 'MEDIUM', 'LOW')),
        limitations_json TEXT NOT NULL,
        detected_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        closed_at TEXT,
        FOREIGN KEY (case_id) REFERENCES forensic_cases(id) ON DELETE SET NULL
      );

      CREATE TABLE IF NOT EXISTS forensic_timeline_events (
        id TEXT PRIMARY KEY,
        case_id TEXT,
        incident_id TEXT,
        source_phase TEXT NOT NULL,
        source_system TEXT NOT NULL,
        source_reliability TEXT NOT NULL CHECK (source_reliability IN ('HIGH', 'MEDIUM', 'LOW')),
        normalized_timestamp TEXT NOT NULL,
        original_timestamp TEXT NOT NULL,
        event_type TEXT NOT NULL,
        title TEXT NOT NULL,
        description TEXT NOT NULL,
        evidence_ref TEXT,
        is_duplicate INTEGER NOT NULL DEFAULT 0,
        duplicate_of_id TEXT,
        actor_or_asset TEXT NOT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY (case_id) REFERENCES forensic_cases(id) ON DELETE CASCADE,
        FOREIGN KEY (incident_id) REFERENCES incident_records(id) ON DELETE SET NULL
      );

      CREATE TABLE IF NOT EXISTS forensic_event_relationships (
        id TEXT PRIMARY KEY,
        case_id TEXT,
        incident_id TEXT,
        source_event_id TEXT NOT NULL,
        target_event_id TEXT NOT NULL,
        relationship_type TEXT NOT NULL CHECK (relationship_type IN ('cross_phase_correlation', 'temporal_proximity', 'shared_asset_or_indicator', 'evidence_chain')),
        explanation TEXT NOT NULL,
        confidence TEXT NOT NULL CHECK (confidence IN ('HIGH', 'MEDIUM', 'LOW')),
        confidence_score REAL NOT NULL,
        severity TEXT NOT NULL CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFORMATIONAL')),
        supporting_evidence_refs_json TEXT NOT NULL,
        source_reliability TEXT NOT NULL CHECK (source_reliability IN ('HIGH', 'MEDIUM', 'LOW')),
        limitations TEXT NOT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY (case_id) REFERENCES forensic_cases(id) ON DELETE SET NULL,
        FOREIGN KEY (incident_id) REFERENCES incident_records(id) ON DELETE SET NULL
      );

      CREATE TABLE IF NOT EXISTS incident_classifications (
        id TEXT PRIMARY KEY,
        incident_id TEXT NOT NULL,
        category TEXT NOT NULL CHECK (category IN ('unauthorized_access', 'suspicious_artifact', 'configuration_exposure', 'availability_disruption', 'data_privacy_risk', 'integrity_violation', 'multi_signal_investigation')),
        attack_vector_or_source TEXT NOT NULL,
        confidence TEXT NOT NULL CHECK (confidence IN ('HIGH', 'MEDIUM', 'LOW')),
        confidence_score REAL NOT NULL,
        classified_by TEXT NOT NULL,
        rationale TEXT NOT NULL,
        classified_at TEXT NOT NULL,
        FOREIGN KEY (incident_id) REFERENCES incident_records(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS incident_evidence_associations (
        id TEXT PRIMARY KEY,
        incident_id TEXT NOT NULL,
        evidence_id TEXT NOT NULL,
        associated_by TEXT NOT NULL,
        relevance_note TEXT NOT NULL,
        associated_at TEXT NOT NULL,
        UNIQUE(incident_id, evidence_id),
        FOREIGN KEY (incident_id) REFERENCES incident_records(id) ON DELETE CASCADE,
        FOREIGN KEY (evidence_id) REFERENCES forensic_evidence_records(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS incident_investigation_notes (
        id TEXT PRIMARY KEY,
        incident_id TEXT NOT NULL,
        author TEXT NOT NULL,
        note_type TEXT NOT NULL CHECK (note_type IN ('investigation', 'triage', 'evidence_review', 'impact_assessment')),
        content TEXT NOT NULL,
        evidence_refs_json TEXT NOT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY (incident_id) REFERENCES incident_records(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS incident_response_recommendations (
        id TEXT PRIMARY KEY,
        incident_id TEXT NOT NULL,
        defensive_action_id TEXT,
        title TEXT NOT NULL,
        action_summary TEXT NOT NULL,
        risk_level TEXT NOT NULL CHECK (risk_level IN ('low', 'medium', 'high')),
        requires_approval INTEGER NOT NULL DEFAULT 1,
        approval_status TEXT NOT NULL CHECK (approval_status IN ('pending_approval', 'approved', 'rejected', 'executed', 'verified')),
        approved_by TEXT,
        recommended_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY (incident_id) REFERENCES incident_records(id) ON DELETE CASCADE,
        FOREIGN KEY (defensive_action_id) REFERENCES defensive_actions(id) ON DELETE SET NULL
      );

      CREATE TABLE IF NOT EXISTS incident_status_history (
        id TEXT PRIMARY KEY,
        incident_id TEXT NOT NULL,
        previous_status TEXT,
        new_status TEXT NOT NULL CHECK (new_status IN ('DETECTED', 'TRIAGED', 'INVESTIGATING', 'RESPONSE_RECOMMENDED', 'UNDER_REVIEW', 'RESOLVED', 'CLOSED')),
        changed_by TEXT NOT NULL,
        reason TEXT NOT NULL,
        changed_at TEXT NOT NULL,
        FOREIGN KEY (incident_id) REFERENCES incident_records(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS post_incident_reviews (
        id TEXT PRIMARY KEY,
        incident_id TEXT NOT NULL UNIQUE,
        reviewer TEXT NOT NULL,
        root_cause_summary TEXT NOT NULL,
        impact_summary TEXT NOT NULL,
        what_worked_well TEXT NOT NULL,
        lessons_learned_json TEXT NOT NULL,
        preventive_recommendations_json TEXT NOT NULL,
        limitations TEXT NOT NULL,
        reviewed_at TEXT NOT NULL,
        FOREIGN KEY (incident_id) REFERENCES incident_records(id) ON DELETE CASCADE
      );

      CREATE INDEX IF NOT EXISTS idx_fcase_status ON forensic_cases(status, updated_at DESC);
      CREATE INDEX IF NOT EXISTS idx_fevd_case ON forensic_evidence_records(case_id, integrity_status, acquired_at DESC);
      CREATE INDEX IF NOT EXISTS idx_fevd_sha ON forensic_evidence_records(sha256_hash);
      CREATE INDEX IF NOT EXISTS idx_fint_evd ON forensic_evidence_integrity_checks(evidence_id, checked_at DESC);
      CREATE INDEX IF NOT EXISTS idx_fcoc_evd ON forensic_chain_of_custody(evidence_id, occurred_at ASC);
      CREATE INDEX IF NOT EXISTS idx_fobs_case ON forensic_observations(case_id, severity, observed_at DESC);
      CREATE INDEX IF NOT EXISTS idx_fana_case ON forensic_analysis_results(case_id, created_at DESC);
      CREATE INDEX IF NOT EXISTS idx_ftimeline_ts ON forensic_timeline_events(normalized_timestamp ASC, case_id);
      CREATE INDEX IF NOT EXISTS idx_frel_inc ON forensic_event_relationships(incident_id, created_at DESC);
      CREATE INDEX IF NOT EXISTS idx_inc_status ON incident_records(lifecycle_status, severity, updated_at DESC);
      CREATE INDEX IF NOT EXISTS idx_inc_hist ON incident_status_history(incident_id, changed_at ASC);
      CREATE INDEX IF NOT EXISTS idx_inc_rec ON incident_response_recommendations(incident_id, approval_status);
    `,
  },
  {
    version: 8,
    name: 'phase8_ai_ml_predictive_intelligence',
    sql: `
      CREATE TABLE IF NOT EXISTS ml_model_inventory (
        id TEXT PRIMARY KEY,
        asset_id TEXT,
        model_name TEXT NOT NULL,
        model_family TEXT NOT NULL,
        architecture TEXT NOT NULL,
        artifact_format TEXT NOT NULL CHECK (artifact_format IN ('json_model_spec', 'onnx', 'safetensors', 'tflite', 'pytorch_pt', 'pickle_pkl', 'keras_h5', 'gguf', 'statistical_ts', 'other')),
        framework TEXT NOT NULL,
        purpose TEXT NOT NULL,
        source_origin TEXT NOT NULL,
        provenance_status TEXT NOT NULL CHECK (provenance_status IN ('verified_internal', 'verified_vendor', 'unverified_external', 'synthetic_test')),
        license TEXT NOT NULL,
        inspection_mode TEXT NOT NULL CHECK (inspection_mode IN ('metadata_only', 'manifest_parsed', 'evaluated_locally', 'unsupported_execution')),
        lifecycle_status TEXT NOT NULL CHECK (lifecycle_status IN ('registered', 'assessed', 'active_monitoring', 'deprecated', 'quarantined')),
        current_version TEXT NOT NULL,
        sha256_hash TEXT,
        file_size_bytes INTEGER NOT NULL DEFAULT 0,
        input_schema_summary TEXT NOT NULL,
        output_schema_summary TEXT NOT NULL,
        risk_tier TEXT NOT NULL CHECK (risk_tier IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')),
        security_score REAL NOT NULL DEFAULT 0,
        limitations_json TEXT NOT NULL,
        registered_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        FOREIGN KEY (asset_id) REFERENCES assets(id) ON DELETE SET NULL
      );

      CREATE TABLE IF NOT EXISTS ml_model_versions (
        id TEXT PRIMARY KEY,
        model_id TEXT NOT NULL,
        version_tag TEXT NOT NULL,
        sha256_hash TEXT,
        changelog TEXT NOT NULL,
        training_claim_status TEXT NOT NULL CHECK (training_claim_status IN ('not_trained_locally', 'statistical_fitted_locally', 'external_pretrained_artifact')),
        parameter_summary_json TEXT NOT NULL,
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        UNIQUE(model_id, version_tag),
        FOREIGN KEY (model_id) REFERENCES ml_model_inventory(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS ml_model_integrity_records (
        id TEXT PRIMARY KEY,
        model_id TEXT NOT NULL,
        version_tag TEXT NOT NULL,
        expected_sha256 TEXT,
        computed_sha256 TEXT NOT NULL,
        integrity_status TEXT NOT NULL CHECK (integrity_status IN ('VERIFIED', 'MISMATCH', 'MISSING_BASELINE', 'METADATA_ONLY')),
        checked_by TEXT NOT NULL,
        notes TEXT NOT NULL,
        checked_at TEXT NOT NULL,
        FOREIGN KEY (model_id) REFERENCES ml_model_inventory(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS ml_model_dependency_observations (
        id TEXT PRIMARY KEY,
        model_id TEXT NOT NULL,
        package_name TEXT NOT NULL,
        declared_version TEXT NOT NULL,
        ecosystem TEXT NOT NULL CHECK (ecosystem IN ('python', 'nodejs', 'cpp_runtime', 'container', 'unknown')),
        risk_level TEXT NOT NULL CHECK (risk_level IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFORMATIONAL')),
        observation_note TEXT NOT NULL,
        observed_at TEXT NOT NULL,
        FOREIGN KEY (model_id) REFERENCES ml_model_inventory(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS ml_model_assessments (
        id TEXT PRIMARY KEY,
        model_id TEXT NOT NULL,
        assessment_id TEXT NOT NULL,
        inspection_mode TEXT NOT NULL CHECK (inspection_mode IN ('metadata_only', 'manifest_parsed', 'evaluated_locally', 'unsupported_execution')),
        deserialization_safety TEXT NOT NULL CHECK (deserialization_safety IN ('safe_static_format', 'unsafe_deserialization_risk', 'requires_sandbox_verification')),
        provenance_verified INTEGER NOT NULL DEFAULT 0,
        input_output_validation_status TEXT NOT NULL CHECK (input_output_validation_status IN ('validated', 'partial', 'missing')),
        resource_control_status TEXT NOT NULL CHECK (resource_control_status IN ('bounded', 'unbounded', 'unknown')),
        security_score REAL NOT NULL,
        risk_tier TEXT NOT NULL CHECK (risk_tier IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')),
        summary TEXT NOT NULL,
        checks_json TEXT NOT NULL,
        limitations_json TEXT NOT NULL,
        assessed_by TEXT NOT NULL,
        assessed_at TEXT NOT NULL,
        FOREIGN KEY (model_id) REFERENCES ml_model_inventory(id) ON DELETE CASCADE,
        FOREIGN KEY (assessment_id) REFERENCES assessments(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS ml_dataset_inventory (
        id TEXT PRIMARY KEY,
        dataset_name TEXT NOT NULL,
        domain TEXT NOT NULL,
        source_provenance TEXT NOT NULL,
        provenance_type TEXT NOT NULL CHECK (provenance_type IN ('authorized_internal_export', 'open_verified', 'synthetic_benchmark', 'unverified_external')),
        license TEXT NOT NULL,
        format TEXT NOT NULL CHECK (format IN ('json', 'csv', 'manifest')),
        current_version TEXT NOT NULL,
        record_count INTEGER NOT NULL DEFAULT 0,
        feature_count INTEGER NOT NULL DEFAULT 0,
        sha256_hash TEXT,
        split_policy_json TEXT NOT NULL,
        quality_score REAL,
        status TEXT NOT NULL CHECK (status IN ('registered', 'validated', 'quarantined')),
        limitations_json TEXT NOT NULL,
        registered_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS ml_dataset_versions (
        id TEXT PRIMARY KEY,
        dataset_id TEXT NOT NULL,
        version_tag TEXT NOT NULL,
        record_count INTEGER NOT NULL,
        sha256_hash TEXT,
        schema_fields_json TEXT NOT NULL,
        notes TEXT NOT NULL,
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        UNIQUE(dataset_id, version_tag),
        FOREIGN KEY (dataset_id) REFERENCES ml_dataset_inventory(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS ml_dataset_quality_assessments (
        id TEXT PRIMARY KEY,
        dataset_id TEXT NOT NULL,
        version_tag TEXT NOT NULL,
        assessment_id TEXT NOT NULL,
        total_rows INTEGER NOT NULL,
        total_columns INTEGER NOT NULL,
        missing_value_rate REAL NOT NULL,
        duplicate_row_count INTEGER NOT NULL,
        schema_valid INTEGER NOT NULL DEFAULT 1,
        class_balance_json TEXT NOT NULL,
        imbalance_ratio REAL,
        train_validation_overlap_count INTEGER NOT NULL DEFAULT 0,
        leakage_risk TEXT NOT NULL CHECK (leakage_risk IN ('NONE_OBSERVED', 'POTENTIAL_LEAKAGE', 'UNVERIFIED_SPLIT')),
        quality_score REAL NOT NULL,
        column_stats_json TEXT NOT NULL,
        warnings_json TEXT NOT NULL,
        limitations_json TEXT NOT NULL,
        assessed_by TEXT NOT NULL,
        assessed_at TEXT NOT NULL,
        FOREIGN KEY (dataset_id) REFERENCES ml_dataset_inventory(id) ON DELETE CASCADE,
        FOREIGN KEY (assessment_id) REFERENCES assessments(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS ml_model_evaluation_runs (
        id TEXT PRIMARY KEY,
        model_id TEXT NOT NULL,
        dataset_id TEXT,
        assessment_id TEXT NOT NULL,
        algorithm TEXT NOT NULL CHECK (algorithm IN ('zscore_mad_anomaly', 'isolation_forest', 'linear_trend_forecast', 'classification_baseline', 'regression_baseline')),
        task_type TEXT NOT NULL CHECK (task_type IN ('anomaly_detection', 'time_series_forecast', 'classification', 'regression')),
        sample_count INTEGER NOT NULL,
        inference_latency_ms REAL NOT NULL,
        training_status_note TEXT NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('COMPLETED', 'INSUFFICIENT_DATA')),
        degradation_flag INTEGER NOT NULL DEFAULT 0,
        degradation_reason TEXT,
        limitations_json TEXT NOT NULL,
        executed_by TEXT NOT NULL,
        executed_at TEXT NOT NULL,
        FOREIGN KEY (model_id) REFERENCES ml_model_inventory(id) ON DELETE CASCADE,
        FOREIGN KEY (dataset_id) REFERENCES ml_dataset_inventory(id) ON DELETE SET NULL,
        FOREIGN KEY (assessment_id) REFERENCES assessments(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS ml_evaluation_metrics (
        id TEXT PRIMARY KEY,
        evaluation_run_id TEXT NOT NULL,
        metric_name TEXT NOT NULL,
        metric_value REAL,
        status TEXT NOT NULL CHECK (status IN ('COMPUTED', 'UNAVAILABLE')),
        unit TEXT NOT NULL,
        note TEXT NOT NULL,
        FOREIGN KEY (evaluation_run_id) REFERENCES ml_model_evaluation_runs(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS ml_drift_observations (
        id TEXT PRIMARY KEY,
        model_id TEXT,
        dataset_id TEXT,
        assessment_id TEXT NOT NULL,
        drift_type TEXT NOT NULL CHECK (drift_type IN ('data_distribution', 'feature_shift', 'prediction_shift')),
        feature_name TEXT NOT NULL,
        baseline_sample_count INTEGER NOT NULL,
        current_sample_count INTEGER NOT NULL,
        psi_score REAL,
        mean_shift_z REAL,
        ks_statistic REAL,
        drift_severity TEXT NOT NULL CHECK (drift_severity IN ('STABLE', 'MODERATE_SHIFT', 'SIGNIFICANT_DRIFT', 'INSUFFICIENT_DATA')),
        drift_detected INTEGER NOT NULL DEFAULT 0,
        explanation TEXT NOT NULL,
        limitations_json TEXT NOT NULL,
        observed_by TEXT NOT NULL,
        observed_at TEXT NOT NULL,
        FOREIGN KEY (model_id) REFERENCES ml_model_inventory(id) ON DELETE SET NULL,
        FOREIGN KEY (dataset_id) REFERENCES ml_dataset_inventory(id) ON DELETE SET NULL,
        FOREIGN KEY (assessment_id) REFERENCES assessments(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS ml_prediction_records (
        id TEXT PRIMARY KEY,
        model_id TEXT NOT NULL,
        model_version TEXT NOT NULL,
        dataset_id TEXT,
        assessment_id TEXT NOT NULL,
        algorithm_used TEXT NOT NULL,
        input_summary_json TEXT NOT NULL,
        output_prediction TEXT NOT NULL,
        numeric_score REAL NOT NULL,
        confidence_score REAL NOT NULL,
        confidence_label TEXT NOT NULL CHECK (confidence_label IN ('HIGH', 'MEDIUM', 'LOW')),
        uncertainty_interval_json TEXT,
        explanation_summary TEXT NOT NULL,
        important_features_json TEXT NOT NULL,
        limitations_json TEXT NOT NULL,
        generated_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY (model_id) REFERENCES ml_model_inventory(id) ON DELETE CASCADE,
        FOREIGN KEY (dataset_id) REFERENCES ml_dataset_inventory(id) ON DELETE SET NULL,
        FOREIGN KEY (assessment_id) REFERENCES assessments(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS predictive_risk_assessments (
        id TEXT PRIMARY KEY,
        target_scope TEXT NOT NULL,
        assessment_id TEXT NOT NULL,
        horizon_days INTEGER NOT NULL,
        current_composite_risk REAL NOT NULL,
        predicted_risk_score REAL NOT NULL,
        confidence_lower REAL NOT NULL,
        confidence_upper REAL NOT NULL,
        confidence_level TEXT NOT NULL CHECK (confidence_level IN ('HIGH', 'MEDIUM', 'LOW')),
        trend_direction TEXT NOT NULL CHECK (trend_direction IN ('RISING', 'STABLE', 'DECLINING', 'INSUFFICIENT_HISTORY')),
        methodology TEXT NOT NULL,
        causation_boundary_note TEXT NOT NULL,
        correlated_signals_json TEXT NOT NULL,
        contributing_factors_json TEXT NOT NULL,
        recommendations_json TEXT NOT NULL,
        scenario_comparisons_json TEXT NOT NULL,
        limitations_json TEXT NOT NULL,
        assessed_by TEXT NOT NULL,
        assessed_at TEXT NOT NULL,
        FOREIGN KEY (assessment_id) REFERENCES assessments(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS ml_feature_contribution_records (
        id TEXT PRIMARY KEY,
        prediction_id TEXT,
        predictive_risk_id TEXT,
        feature_name TEXT NOT NULL,
        feature_value_summary TEXT NOT NULL,
        contribution_weight REAL NOT NULL,
        direction TEXT NOT NULL CHECK (direction IN ('increases_risk', 'decreases_risk', 'neutral')),
        rationale TEXT NOT NULL,
        FOREIGN KEY (prediction_id) REFERENCES ml_prediction_records(id) ON DELETE CASCADE,
        FOREIGN KEY (predictive_risk_id) REFERENCES predictive_risk_assessments(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS ai_ml_security_findings (
        id TEXT PRIMARY KEY,
        assessment_id TEXT NOT NULL,
        division_id INTEGER NOT NULL,
        division_name TEXT NOT NULL,
        target_type TEXT NOT NULL CHECK (target_type IN ('model', 'dataset', 'prediction_pipeline', 'predictive_risk')),
        target_id TEXT NOT NULL,
        target_name TEXT NOT NULL,
        category TEXT NOT NULL CHECK (category IN ('unsafe_deserialization', 'unverified_provenance', 'integrity_mismatch', 'data_leakage_risk', 'drift_degradation', 'input_output_validation', 'predictive_risk_elevation', 'dependency_risk')),
        title TEXT NOT NULL,
        technical_description TEXT NOT NULL,
        evidence_summary_json TEXT NOT NULL,
        severity TEXT NOT NULL CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFORMATIONAL')),
        confidence TEXT NOT NULL CHECK (confidence IN ('HIGH', 'MEDIUM', 'LOW')),
        confidence_score REAL NOT NULL,
        risk_score REAL NOT NULL,
        remediation TEXT NOT NULL,
        verification_status TEXT NOT NULL CHECK (verification_status IN ('unverified', 'verified_present', 'remediated', 'accepted_risk', 'false_positive')),
        limitations TEXT NOT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY (assessment_id) REFERENCES assessments(id) ON DELETE CASCADE
      );

      CREATE INDEX IF NOT EXISTS idx_ml_model_risk ON ml_model_inventory(risk_tier, updated_at DESC);
      CREATE INDEX IF NOT EXISTS idx_ml_model_ver ON ml_model_versions(model_id, created_at DESC);
      CREATE INDEX IF NOT EXISTS idx_ml_model_int ON ml_model_integrity_records(model_id, checked_at DESC);
      CREATE INDEX IF NOT EXISTS idx_ml_model_asm ON ml_model_assessments(model_id, assessed_at DESC);
      CREATE INDEX IF NOT EXISTS idx_ml_model_dep ON ml_model_dependency_observations(model_id, risk_level);
      CREATE INDEX IF NOT EXISTS idx_ml_ds_status ON ml_dataset_inventory(status, updated_at DESC);
      CREATE INDEX IF NOT EXISTS idx_ml_ds_qual ON ml_dataset_quality_assessments(dataset_id, assessed_at DESC);
      CREATE INDEX IF NOT EXISTS idx_ml_eval_model ON ml_model_evaluation_runs(model_id, executed_at DESC);
      CREATE INDEX IF NOT EXISTS idx_ml_metric_run ON ml_evaluation_metrics(evaluation_run_id);
      CREATE INDEX IF NOT EXISTS idx_ml_drift_ts ON ml_drift_observations(observed_at DESC, drift_severity);
      CREATE INDEX IF NOT EXISTS idx_ml_pred_ts ON ml_prediction_records(model_id, created_at DESC);
      CREATE INDEX IF NOT EXISTS idx_ml_prisk_ts ON predictive_risk_assessments(assessed_at DESC);
      CREATE INDEX IF NOT EXISTS idx_ml_feat_pred ON ml_feature_contribution_records(prediction_id, predictive_risk_id);
      CREATE INDEX IF NOT EXISTS idx_ml_find_sev ON ai_ml_security_findings(severity, verification_status, created_at DESC);
    `,
  },
  {
    version: 9,
    name: 'phase9_infrastructure_iot_hardware',
    sql: `
      CREATE TABLE IF NOT EXISTS server_inventory (
        id TEXT PRIMARY KEY,
        asset_id TEXT,
        hostname TEXT NOT NULL,
        environment TEXT NOT NULL,
        owner TEXT NOT NULL,
        os_name TEXT NOT NULL,
        os_version TEXT NOT NULL,
        architecture TEXT NOT NULL,
        provenance TEXT NOT NULL,
        collection_method TEXT NOT NULL CHECK (collection_method IN ('authorized_evidence', 'local_host_runtime', 'local_agent')),
        patch_status TEXT NOT NULL CHECK (patch_status IN ('up_to_date', 'updates_pending', 'end_of_life', 'unknown')),
        tls_status TEXT NOT NULL CHECK (tls_status IN ('strong', 'weak_or_expiring', 'absent', 'unknown')),
        health_status TEXT NOT NULL CHECK (health_status IN ('healthy', 'degraded', 'critical', 'unknown')),
        last_assessed_at TEXT,
        metadata_json TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        FOREIGN KEY (asset_id) REFERENCES assets(id) ON DELETE SET NULL
      );

      CREATE TABLE IF NOT EXISTS server_configuration_observations (
        id TEXT PRIMARY KEY,
        server_id TEXT NOT NULL,
        assessment_id TEXT NOT NULL,
        config_type TEXT NOT NULL CHECK (config_type IN ('sshd', 'nginx', 'baseline_profile', 'tls_profile', 'service_inventory')),
        exposed_services_json TEXT NOT NULL,
        auth_posture TEXT NOT NULL CHECK (auth_posture IN ('hardened', 'moderate_gaps', 'weak', 'unknown')),
        baseline_score REAL NOT NULL,
        tls_protocol TEXT,
        tls_expiry_days INTEGER,
        findings_count INTEGER NOT NULL DEFAULT 0,
        checks_json TEXT NOT NULL,
        limitations_json TEXT NOT NULL,
        observed_by TEXT NOT NULL,
        observed_at TEXT NOT NULL,
        FOREIGN KEY (server_id) REFERENCES server_inventory(id) ON DELETE CASCADE,
        FOREIGN KEY (assessment_id) REFERENCES assessments(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS cloud_asset_inventory (
        id TEXT PRIMARY KEY,
        asset_id TEXT,
        provider TEXT NOT NULL CHECK (provider IN ('aws', 'gcp', 'azure', 'oracle', 'private_cloud', 'other')),
        account_or_project TEXT NOT NULL,
        region TEXT NOT NULL,
        resource_type TEXT NOT NULL CHECK (resource_type IN ('storage_bucket', 'compute_instance', 'network_acl', 'iam_role', 'database', 'kms_key', 'logging_sink', 'other')),
        resource_name TEXT NOT NULL,
        public_exposure INTEGER NOT NULL DEFAULT 0,
        encryption_at_rest TEXT NOT NULL CHECK (encryption_at_rest IN ('enabled', 'disabled', 'unknown')),
        encryption_in_transit TEXT NOT NULL CHECK (encryption_in_transit IN ('enforced', 'partial', 'absent', 'unknown')),
        logging_enabled TEXT NOT NULL CHECK (logging_enabled IN ('enabled', 'disabled', 'unknown')),
        backup_configured TEXT NOT NULL CHECK (backup_configured IN ('configured', 'unconfigured', 'unknown')),
        iam_posture TEXT NOT NULL CHECK (iam_posture IN ('least_privilege', 'permissive', 'wildcard_risk', 'unknown')),
        provenance TEXT NOT NULL,
        import_format TEXT NOT NULL CHECK (import_format IN ('offline_json', 'offline_csv', 'manual_authorized', 'connector_unavailable')),
        connector_status TEXT NOT NULL CHECK (connector_status IN ('offline_import', 'requires_agent_or_connector', 'planned')),
        metadata_json TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        FOREIGN KEY (asset_id) REFERENCES assets(id) ON DELETE SET NULL
      );

      CREATE TABLE IF NOT EXISTS cloud_security_assessments (
        id TEXT PRIMARY KEY,
        cloud_asset_id TEXT NOT NULL,
        assessment_id TEXT NOT NULL,
        storage_policy_status TEXT NOT NULL CHECK (storage_policy_status IN ('compliant', 'public_or_permissive', 'not_applicable', 'unknown')),
        network_security_status TEXT NOT NULL CHECK (network_security_status IN ('restricted', 'broad_ingress', 'unknown')),
        iam_posture_status TEXT NOT NULL CHECK (iam_posture_status IN ('least_privilege', 'excessive_permissions', 'unknown')),
        encryption_status TEXT NOT NULL CHECK (encryption_status IN ('compliant', 'gaps_detected', 'unknown')),
        logging_status TEXT NOT NULL CHECK (logging_status IN ('enabled', 'disabled', 'unknown')),
        backup_status TEXT NOT NULL CHECK (backup_status IN ('configured', 'missing', 'unknown')),
        public_exposure_risk TEXT NOT NULL CHECK (public_exposure_risk IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
        compliance_score REAL NOT NULL,
        checks_json TEXT NOT NULL,
        limitations_json TEXT NOT NULL,
        assessed_by TEXT NOT NULL,
        assessed_at TEXT NOT NULL,
        FOREIGN KEY (cloud_asset_id) REFERENCES cloud_asset_inventory(id) ON DELETE CASCADE,
        FOREIGN KEY (assessment_id) REFERENCES assessments(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS container_inventory (
        id TEXT PRIMARY KEY,
        asset_id TEXT,
        image_name TEXT NOT NULL,
        image_tag TEXT NOT NULL,
        image_digest_sha256 TEXT,
        registry_source TEXT NOT NULL,
        provenance_status TEXT NOT NULL CHECK (provenance_status IN ('verified_registry', 'signed_internal', 'unverified_external', 'local_manifest')),
        base_os TEXT NOT NULL,
        package_count INTEGER NOT NULL DEFAULT 0,
        runtime_mode TEXT NOT NULL CHECK (runtime_mode IN ('static_manifest_only', 'metadata_with_sbom', 'agent_required_runtime')),
        privileged_flag INTEGER NOT NULL DEFAULT 0,
        root_user_flag INTEGER NOT NULL DEFAULT 0,
        execution_blocked_note TEXT NOT NULL,
        metadata_json TEXT NOT NULL,
        registered_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        FOREIGN KEY (asset_id) REFERENCES assets(id) ON DELETE SET NULL
      );

      CREATE TABLE IF NOT EXISTS container_configuration_assessments (
        id TEXT PRIMARY KEY,
        container_id TEXT NOT NULL,
        assessment_id TEXT NOT NULL,
        privilege_status TEXT NOT NULL CHECK (privilege_status IN ('non_root_hardened', 'root_user_risk', 'privileged_escalation_risk')),
        resource_limits_configured INTEGER NOT NULL DEFAULT 0,
        network_isolation_status TEXT NOT NULL CHECK (network_isolation_status IN ('isolated_bridge', 'host_network_risk', 'unknown')),
        secret_mount_risk TEXT NOT NULL CHECK (secret_mount_risk IN ('none_observed', 'secret_or_socket_mount_risk', 'env_secret_pattern_risk')),
        dependency_risk_count INTEGER NOT NULL DEFAULT 0,
        integrity_verified INTEGER NOT NULL DEFAULT 0,
        security_score REAL NOT NULL,
        checks_json TEXT NOT NULL,
        packages_json TEXT NOT NULL,
        limitations_json TEXT NOT NULL,
        assessed_by TEXT NOT NULL,
        assessed_at TEXT NOT NULL,
        FOREIGN KEY (container_id) REFERENCES container_inventory(id) ON DELETE CASCADE,
        FOREIGN KEY (assessment_id) REFERENCES assessments(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS virtualisation_observations (
        id TEXT PRIMARY KEY,
        asset_id TEXT,
        vm_name TEXT NOT NULL,
        hypervisor TEXT NOT NULL CHECK (hypervisor IN ('kvm_qemu', 'vmware_esxi', 'hyperv', 'xen', 'proxmox', 'virtualbox', 'other')),
        host_identifier TEXT NOT NULL,
        guest_os TEXT NOT NULL,
        vcpu_count INTEGER,
        memory_mb INTEGER,
        storage_gb INTEGER,
        isolation_status TEXT NOT NULL CHECK (isolation_status IN ('isolated', 'shared_host_risk', 'nested_or_passthrough_review', 'unknown')),
        snapshot_backup_configured TEXT NOT NULL CHECK (snapshot_backup_configured IN ('configured', 'unconfigured', 'unknown')),
        health_status TEXT NOT NULL CHECK (health_status IN ('healthy', 'resource_pressure', 'degraded', 'unknown')),
        provenance TEXT NOT NULL,
        risk_score REAL NOT NULL,
        observations_json TEXT NOT NULL,
        limitations_json TEXT NOT NULL,
        observed_by TEXT NOT NULL,
        observed_at TEXT NOT NULL,
        FOREIGN KEY (asset_id) REFERENCES assets(id) ON DELETE SET NULL
      );

      CREATE TABLE IF NOT EXISTS iot_device_inventory (
        id TEXT PRIMARY KEY,
        asset_id TEXT,
        device_name TEXT NOT NULL,
        device_class TEXT NOT NULL CHECK (device_class IN ('camera', 'sensor', 'industrial_plc', 'gateway_router', 'smart_appliance', 'medical_iot', 'other')),
        manufacturer TEXT NOT NULL,
        model TEXT NOT NULL,
        firmware_version TEXT NOT NULL,
        provenance TEXT NOT NULL,
        lifecycle_status TEXT NOT NULL CHECK (lifecycle_status IN ('supported', 'security_updates_only', 'end_of_support', 'unknown')),
        network_segment TEXT NOT NULL,
        communication_protocols_json TEXT NOT NULL,
        passive_only INTEGER NOT NULL DEFAULT 1,
        metadata_json TEXT NOT NULL,
        registered_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        FOREIGN KEY (asset_id) REFERENCES assets(id) ON DELETE SET NULL
      );

      CREATE TABLE IF NOT EXISTS iot_security_assessments (
        id TEXT PRIMARY KEY,
        iot_device_id TEXT NOT NULL,
        assessment_id TEXT NOT NULL,
        network_exposure_level TEXT NOT NULL CHECK (network_exposure_level IN ('isolated_vlan', 'internal_flat_lan', 'internet_exposed', 'unknown')),
        default_config_risk TEXT NOT NULL CHECK (default_config_risk IN ('low', 'default_credentials_or_ports_risk', 'unknown')),
        auth_posture TEXT NOT NULL CHECK (auth_posture IN ('strong_mfa_or_cert', 'password_only', 'weak_or_none', 'unknown')),
        encryption_posture TEXT NOT NULL CHECK (encryption_posture IN ('tls_or_encrypted', 'mixed_cleartext', 'unencrypted_cleartext', 'unknown')),
        communication_risk_score REAL NOT NULL,
        overall_risk_score REAL NOT NULL,
        checks_json TEXT NOT NULL,
        limitations_json TEXT NOT NULL,
        assessed_by TEXT NOT NULL,
        assessed_at TEXT NOT NULL,
        FOREIGN KEY (iot_device_id) REFERENCES iot_device_inventory(id) ON DELETE CASCADE,
        FOREIGN KEY (assessment_id) REFERENCES assessments(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS hardware_security_observations (
        id TEXT PRIMARY KEY,
        asset_id TEXT,
        system_name TEXT NOT NULL,
        manufacturer TEXT NOT NULL,
        model TEXT NOT NULL,
        serial_redacted TEXT NOT NULL,
        cpu_architecture TEXT NOT NULL,
        tpm_available TEXT NOT NULL CHECK (tpm_available IN ('present_enabled', 'present_disabled', 'absent', 'unavailable')),
        tpm_version TEXT,
        secure_boot_state TEXT NOT NULL CHECK (secure_boot_state IN ('enabled', 'disabled', 'unsupported', 'unavailable')),
        uefi_mode TEXT NOT NULL CHECK (uefi_mode IN ('uefi_enforced', 'legacy_bios', 'unavailable')),
        iommu_or_dma_protection TEXT NOT NULL CHECK (iommu_or_dma_protection IN ('enabled', 'disabled', 'requires_agent', 'unavailable')),
        hardware_features_json TEXT NOT NULL,
        provenance TEXT NOT NULL,
        collection_method TEXT NOT NULL CHECK (collection_method IN ('authorized_evidence', 'local_host_metadata', 'local_agent')),
        risk_score REAL NOT NULL,
        limitations_json TEXT NOT NULL,
        observed_by TEXT NOT NULL,
        observed_at TEXT NOT NULL,
        FOREIGN KEY (asset_id) REFERENCES assets(id) ON DELETE SET NULL
      );

      CREATE TABLE IF NOT EXISTS firmware_inventory (
        id TEXT PRIMARY KEY,
        hardware_id TEXT,
        iot_device_id TEXT,
        component_name TEXT NOT NULL,
        vendor TEXT NOT NULL,
        version TEXT NOT NULL,
        release_date TEXT,
        expected_sha256 TEXT,
        computed_sha256 TEXT,
        integrity_status TEXT NOT NULL CHECK (integrity_status IN ('VERIFIED', 'MISMATCH', 'MISSING_BASELINE', 'METADATA_ONLY')),
        signature_status TEXT NOT NULL CHECK (signature_status IN ('signed_verified_metadata', 'unsigned_or_missing', 'unverified_external', 'unknown')),
        provenance TEXT NOT NULL,
        lifecycle_status TEXT NOT NULL CHECK (lifecycle_status IN ('current', 'update_available', 'end_of_support', 'unknown')),
        inspection_mode TEXT NOT NULL CHECK (inspection_mode IN ('metadata_only', 'static_header_entropy', 'sha256_verified')),
        never_flashed_note TEXT NOT NULL,
        metadata_json TEXT NOT NULL,
        registered_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        FOREIGN KEY (hardware_id) REFERENCES hardware_security_observations(id) ON DELETE SET NULL,
        FOREIGN KEY (iot_device_id) REFERENCES iot_device_inventory(id) ON DELETE SET NULL
      );

      CREATE TABLE IF NOT EXISTS electromagnetic_research_datasets (
        id TEXT PRIMARY KEY,
        dataset_name TEXT NOT NULL,
        experiment_domain TEXT NOT NULL CHECK (experiment_domain IN ('rf_noise_baseline', 'clock_jitter_benchmark', 'shielding_attenuation', 'em_compliance_audit')),
        sensor_or_instrument TEXT NOT NULL,
        calibration_status TEXT NOT NULL CHECK (calibration_status IN ('calibrated', 'calibration_expired', 'uncalibrated', 'unavailable')),
        calibration_metadata_json TEXT NOT NULL,
        sample_rate_hz REAL,
        sample_count INTEGER NOT NULL DEFAULT 0,
        provenance TEXT NOT NULL,
        methodology_doc TEXT NOT NULL,
        governance_status TEXT NOT NULL CHECK (governance_status IN ('approved_defensive_research', 'pending_review')),
        non_invasive_confirmed INTEGER NOT NULL DEFAULT 1,
        sha256_hash TEXT NOT NULL,
        registered_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS measurement_quality_assessments (
        id TEXT PRIMARY KEY,
        dataset_id TEXT NOT NULL,
        assessment_id TEXT NOT NULL,
        noise_floor_db REAL,
        snr_estimate_db REAL,
        measurement_uncertainty REAL,
        quality_score REAL NOT NULL,
        statistical_anomaly_count INTEGER NOT NULL DEFAULT 0,
        mad_outlier_rate REAL,
        signal_summary_json TEXT NOT NULL,
        research_risk_classification TEXT NOT NULL CHECK (research_risk_classification IN ('LOW_BENCHMARK_RISK', 'MODERATE_SIGNAL_VARIANCE', 'CALIBRATION_OR_QUALITY_WARNING')),
        reproducibility_notes TEXT NOT NULL,
        limitations_json TEXT NOT NULL,
        assessed_by TEXT NOT NULL,
        assessed_at TEXT NOT NULL,
        FOREIGN KEY (dataset_id) REFERENCES electromagnetic_research_datasets(id) ON DELETE CASCADE,
        FOREIGN KEY (assessment_id) REFERENCES assessments(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS system_health_observations (
        id TEXT PRIMARY KEY,
        asset_id TEXT,
        target_host TEXT NOT NULL,
        source_mode TEXT NOT NULL CHECK (source_mode IN ('local_runtime_os', 'authorized_submission', 'local_agent')),
        cpu_utilization_pct REAL,
        memory_total_mb REAL,
        memory_used_mb REAL,
        memory_utilization_pct REAL,
        storage_total_gb REAL,
        storage_used_gb REAL,
        storage_utilization_pct REAL,
        uptime_seconds REAL,
        service_health_json TEXT NOT NULL,
        error_classification TEXT,
        unavailable_metrics_json TEXT NOT NULL,
        health_score REAL NOT NULL,
        observed_by TEXT NOT NULL,
        observed_at TEXT NOT NULL,
        FOREIGN KEY (asset_id) REFERENCES assets(id) ON DELETE SET NULL
      );

      CREATE TABLE IF NOT EXISTS reliability_history (
        id TEXT PRIMARY KEY,
        target_host TEXT NOT NULL,
        assessment_id TEXT NOT NULL,
        window_label TEXT NOT NULL,
        uptime_percent REAL,
        error_count INTEGER NOT NULL DEFAULT 0,
        reliability_baseline_score REAL NOT NULL,
        performance_anomaly_detected INTEGER NOT NULL DEFAULT 0,
        anomaly_z_score REAL,
        reliability_risk_score REAL NOT NULL,
        forecast_capacity_risk REAL NOT NULL,
        forecast_lower REAL NOT NULL,
        forecast_upper REAL NOT NULL,
        forecast_horizon_days INTEGER NOT NULL,
        trend_direction TEXT NOT NULL CHECK (trend_direction IN ('RISING', 'STABLE', 'DECLINING', 'INSUFFICIENT_HISTORY')),
        methodology TEXT NOT NULL,
        limitations_json TEXT NOT NULL,
        recorded_by TEXT NOT NULL,
        recorded_at TEXT NOT NULL,
        FOREIGN KEY (assessment_id) REFERENCES assessments(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS infrastructure_security_findings (
        id TEXT PRIMARY KEY,
        assessment_id TEXT NOT NULL,
        division_id INTEGER NOT NULL CHECK (division_id IN (13, 14, 15, 16, 37, 38, 39)),
        division_name TEXT NOT NULL,
        target_type TEXT NOT NULL CHECK (target_type IN ('server', 'cloud_asset', 'container', 'virtual_machine', 'iot_device', 'firmware', 'hardware', 'em_research', 'system_reliability')),
        target_id TEXT NOT NULL,
        target_name TEXT NOT NULL,
        category TEXT NOT NULL CHECK (category IN ('server_hardening', 'cloud_exposure', 'container_privilege', 'virtualisation_isolation', 'iot_exposure', 'firmware_integrity', 'hardware_trust', 'research_quality', 'reliability_capacity')),
        title TEXT NOT NULL,
        technical_description TEXT NOT NULL,
        evidence_summary_json TEXT NOT NULL,
        severity TEXT NOT NULL CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFORMATIONAL')),
        confidence TEXT NOT NULL CHECK (confidence IN ('HIGH', 'MEDIUM', 'LOW')),
        confidence_score REAL NOT NULL,
        risk_score REAL NOT NULL,
        detection_method TEXT NOT NULL,
        explanation TEXT NOT NULL,
        remediation TEXT NOT NULL,
        verification_status TEXT NOT NULL CHECK (verification_status IN ('unverified', 'verified_present', 'remediated', 'accepted_risk', 'false_positive')),
        source_provenance TEXT NOT NULL,
        limitations TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        FOREIGN KEY (assessment_id) REFERENCES assessments(id) ON DELETE CASCADE
      );

      CREATE INDEX IF NOT EXISTS idx_srv_inv_host ON server_inventory(hostname, updated_at DESC);
      CREATE INDEX IF NOT EXISTS idx_srv_obs_srv ON server_configuration_observations(server_id, observed_at DESC);
      CREATE INDEX IF NOT EXISTS idx_cloud_inv_prov ON cloud_asset_inventory(provider, public_exposure, updated_at DESC);
      CREATE INDEX IF NOT EXISTS idx_cloud_asm_asset ON cloud_security_assessments(cloud_asset_id, assessed_at DESC);
      CREATE INDEX IF NOT EXISTS idx_cnt_inv_img ON container_inventory(image_name, updated_at DESC);
      CREATE INDEX IF NOT EXISTS idx_cnt_asm_cnt ON container_configuration_assessments(container_id, assessed_at DESC);
      CREATE INDEX IF NOT EXISTS idx_virt_obs_vm ON virtualisation_observations(vm_name, observed_at DESC);
      CREATE INDEX IF NOT EXISTS idx_iot_inv_cls ON iot_device_inventory(device_class, lifecycle_status, updated_at DESC);
      CREATE INDEX IF NOT EXISTS idx_iot_asm_dev ON iot_security_assessments(iot_device_id, assessed_at DESC);
      CREATE INDEX IF NOT EXISTS idx_hw_obs_sys ON hardware_security_observations(system_name, observed_at DESC);
      CREATE INDEX IF NOT EXISTS idx_fw_inv_int ON firmware_inventory(integrity_status, lifecycle_status, updated_at DESC);
      CREATE INDEX IF NOT EXISTS idx_em_ds_ts ON electromagnetic_research_datasets(updated_at DESC);
      CREATE INDEX IF NOT EXISTS idx_em_qual_ds ON measurement_quality_assessments(dataset_id, assessed_at DESC);
      CREATE INDEX IF NOT EXISTS idx_sys_health_ts ON system_health_observations(target_host, observed_at DESC);
      CREATE INDEX IF NOT EXISTS idx_rel_hist_ts ON reliability_history(target_host, recorded_at DESC);
      CREATE INDEX IF NOT EXISTS idx_infra_find_div ON infrastructure_security_findings(division_id, severity, verification_status, created_at DESC);
    `,
  },
];

let singletonDb: DatabaseSync | null = null;

export function createDatabase(dbPath: string): DatabaseSync {
  if (dbPath !== ':memory:') {
    const dir = path.dirname(path.resolve(dbPath));
    fs.mkdirSync(dir, { recursive: true });
  }

  const db = new DatabaseSync(dbPath);
  db.exec('PRAGMA journal_mode = WAL;');
  db.exec('PRAGMA foreign_keys = ON;');
  runMigrations(db);
  seedReferenceCatalogs(db);
  return db;
}

export function getDatabase(): DatabaseSync {
  if (!singletonDb) {
    const configured = process.env.EM_SENTINEL_DB_PATH || 'data/em_sentinel.db';
    singletonDb = createDatabase(configured);
  }
  return singletonDb;
}

export function resetDatabaseForTests(db: DatabaseSync): void {
  singletonDb = db;
}

function runMigrations(db: DatabaseSync): void {
  db.exec(`
    CREATE TABLE IF NOT EXISTS schema_migrations (
      version INTEGER PRIMARY KEY,
      name TEXT NOT NULL,
      applied_at TEXT NOT NULL
    );
  `);

  const applied = new Set<number>();
  const rows = db.prepare('SELECT version FROM schema_migrations').all() as Array<{ version: number }>;
  for (const r of rows) {
    applied.add(r.version);
  }

  const insertMigration = db.prepare(
    'INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)',
  );

  for (const m of MIGRATIONS) {
    if (!applied.has(m.version)) {
      db.exec(m.sql);
      insertMigration.run(m.version, m.name, new Date().toISOString());
    }
  }
}

function seedReferenceCatalogs(db: DatabaseSync): void {
  const now = new Date().toISOString();

  // Default system settings (offline-first, passive-by-default)
  const settingsCount = (db.prepare('SELECT COUNT(*) as c FROM system_settings').get() as { c: number }).c;
  if (settingsCount === 0) {
    const insertSetting = db.prepare(
      'INSERT INTO system_settings (key, value_json, updated_at) VALUES (?, ?, ?)',
    );
    insertSetting.run('offline_first_mode', JSON.stringify(true), now);
    insertSetting.run('online_threat_updates_enabled', JSON.stringify(false), now);
    insertSetting.run('default_assessment_mode', JSON.stringify('passive'), now);
    insertSetting.run('request_timeout_ms', JSON.stringify(8000), now);
    insertSetting.run('rate_limit_per_minute', JSON.stringify(20), now);
    insertSetting.run('require_explicit_consent', JSON.stringify(true), now);
    insertSetting.run('companion_agent_endpoint', JSON.stringify('not_configured'), now);
  }

  // Reference ML dataset schemas & baseline architectures (explicitly documented as non-trained architectures / rule baselines)
  const datasetCount = (db.prepare('SELECT COUNT(*) as c FROM ml_datasets').get() as { c: number }).c;
  if (datasetCount === 0) {
    const insertDataset = db.prepare(
      `INSERT INTO ml_datasets (id, name, domain, license, source_provenance, record_count, preprocessing_status, split_config_json, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    );
    insertDataset.run(
      'DS-HTTP-ERR-01',
      'EM-SENTINEL Error Diagnostics Corpus Schema',
      'System Diagnostics & Error Intelligence',
      'Apache-2.0 (Internal Schema)',
      'Structured diagnostic rule benchmark (operator-curated labelled cases)',
      48,
      'tokenized_and_normalized',
      JSON.stringify({ train: 0.7, validation: 0.15, test: 0.15 }),
      now,
    );
    insertDataset.run(
      'DS-DNS-ENTROPY-01',
      'Domain Lexical & Shannon Entropy Reference Set',
      'Domain & Threat Intelligence',
      'CC0-1.0 / Synthetic Non-PII Reference',
      'Controlled RFC-compliant domain syntax benchmark (benign vs high-entropy labels)',
      60,
      'feature_extracted',
      JSON.stringify({ train: 0.7, validation: 0.15, test: 0.15 }),
      now,
    );

    const insertExp = db.prepare(
      `INSERT INTO ml_experiments (id, dataset_id, model_name, architecture_doc, algorithm_type, hyperparameters_json, metrics_json, status, version, hardware_info_json, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    );
    insertExp.run(
      'EXP-RULE-ERR-01',
      'DS-HTTP-ERR-01',
      'Deterministic Multi-Signal Error Classifier',
      'Rule-based + weighted token matcher mapping HTTP status codes, TLS handshake errors, DNS failures, and stack traces to ranked root causes. No neural weights.',
      'rule_based',
      JSON.stringify({ confidenceCapWithoutRuntimeVerify: 0.85, minTokenWeight: 0.15 }),
      JSON.stringify({ note: 'Run local baseline evaluation in AI Research Lab to compute metrics on current validation cases.' }),
      'documented',
      '0.1.0-rule',
      JSON.stringify({ executionTarget: 'local_cpu_nodejs' }),
      now,
    );
    insertExp.run(
      'EXP-STAT-DGA-01',
      'DS-DNS-ENTROPY-01',
      'Shannon Entropy & Vowel-Ratio Domain Scorer',
      'Statistical lexical scorer computing H(X) Shannon entropy, digit ratio, and consonant-cluster density for suspicious hostname triage.',
      'statistical_baseline',
      JSON.stringify({ entropyThresholdBits: 3.65, minLabelLength: 10 }),
      JSON.stringify({ note: 'Deterministic threshold baseline; future gradient-boosted or lightweight MLP model planned for Phase 5.' }),
      'documented',
      '0.1.0-stat',
      JSON.stringify({ executionTarget: 'local_cpu_nodejs' }),
      now,
    );
  }

  // Curated open-source local vulnerability reference catalog (static reference knowledge, NOT scan findings)
  const advCount = (db.prepare('SELECT COUNT(*) as c FROM local_advisories').get() as { c: number }).c;
  if (advCount === 0) {
    const insertAdv = db.prepare(
      `INSERT INTO local_advisories (id, cve_id, package_name, ecosystem, affected_range, severity, cwe_id, summary, remediation, reference_url)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    );
    const advisories = [
      [
        'ADV-001',
        'CVE-2024-29041',
        'express',
        'npm',
        '< 4.19.2',
        'MEDIUM',
        'CWE-601',
        'Open redirect vulnerability in Express response.location() / redirect() handling malformed URLs.',
        'Upgrade express to 4.19.2 or later (or 4.21.x / 5.x).',
        'https://nvd.nist.gov/vuln/detail/CVE-2024-29041',
      ],
      [
        'ADV-002',
        'CVE-2021-23337',
        'lodash',
        'npm',
        '< 4.17.21',
        'HIGH',
        'CWE-94',
        'Command injection vulnerability in lodash template function.',
        'Upgrade lodash to >= 4.17.21 and avoid untrusted template strings.',
        'https://nvd.nist.gov/vuln/detail/CVE-2021-23337',
      ],
      [
        'ADV-003',
        'CVE-2023-45857',
        'axios',
        'npm',
        '< 1.6.0',
        'MEDIUM',
        'CWE-200',
        'Inadvertent exposure of confidential XSRF-TOKEN header to third-party hosts.',
        'Upgrade axios to >= 1.6.0 (or >= 1.7.x).',
        'https://nvd.nist.gov/vuln/detail/CVE-2023-45857',
      ],
      [
        'ADV-004',
        'CVE-2024-39338',
        'axios',
        'npm',
        '< 1.7.4',
        'HIGH',
        'CWE-918',
        'Server-Side Request Forgery via unexpected URL path-relative resolution in Axios.',
        'Upgrade axios to >= 1.7.4 and enforce server-side URL/IP allowlisting.',
        'https://nvd.nist.gov/vuln/detail/CVE-2024-39338',
      ],
      [
        'ADV-005',
        'CVE-2024-35195',
        'requests',
        'pypi',
        '< 2.32.0',
        'MEDIUM',
        'CWE-295',
        'Subsequent requests on same Session ignore verify=False/True changes in certain cases.',
        'Upgrade Python requests package to >= 2.32.0.',
        'https://nvd.nist.gov/vuln/detail/CVE-2024-35195',
      ],
      [
        'ADV-006',
        'CVE-2023-50447',
        'pillow',
        'pypi',
        '< 10.2.0',
        'HIGH',
        'CWE-94',
        'Arbitrary code execution via ImageMath.eval environment parameter.',
        'Upgrade Pillow to >= 10.2.0 and validate untrusted image inputs.',
        'https://nvd.nist.gov/vuln/detail/CVE-2023-50447',
      ],
      [
        'ADV-007',
        'CVE-2023-44487',
        'nginx',
        'server',
        '< 1.25.3',
        'HIGH',
        'CWE-400',
        'HTTP/2 Rapid Reset denial-of-service vulnerability affecting HTTP/2 servers.',
        'Upgrade Nginx to >= 1.25.3 / patched distro release and apply keepalive/stream limits.',
        'https://nvd.nist.gov/vuln/detail/CVE-2023-44487',
      ],
      [
        'ADV-008',
        'CVE-2024-45590',
        'body-parser',
        'npm',
        '< 1.20.3',
        'HIGH',
        'CWE-400',
        'Denial of service when URL encoding is enabled with deeply nested payloads.',
        'Upgrade body-parser to >= 1.20.3.',
        'https://nvd.nist.gov/vuln/detail/CVE-2024-45590',
      ],
    ];
    for (const row of advisories) {
      insertAdv.run(...row);
    }
  }

  // Seed Vulnerability Datasets and CVE records if empty
  const vulnDatasetCount = (db.prepare('SELECT COUNT(*) as c FROM vulnerability_datasets').get() as { c: number }).c;
  if (vulnDatasetCount === 0) {
    const insertDs = db.prepare(
      `INSERT INTO vulnerability_datasets (id, name, source_provenance, record_count, version, imported_at, checksum, status)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
    );
    insertDs.run(
      'DS-CVE-LOCAL-01',
      'EM-SENTINEL Curated CVE Knowledge Base',
      'NVD / OSV offline reference bundle',
      8,
      '2026.11',
      now,
      'sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
      'validated'
    );

    const insertVuln = db.prepare(
      `INSERT INTO vulnerability_records (id, cve_id, dataset_id, title, description, cvss_score, severity, cwe_id, published_date, modified_date, remediation, patch_available, references_json)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    );
    const seedCves = [
      [
        'VULN-001',
        'CVE-2024-29041',
        'DS-CVE-LOCAL-01',
        'Express Open Redirect Vulnerability',
        'Open redirect vulnerability in Express response.location() / redirect() handling malformed URLs.',
        6.5,
        'MEDIUM',
        'CWE-601',
        '2024-04-01',
        '2024-04-15',
        'Upgrade express to 4.19.2 or later.',
        1,
        JSON.stringify(['https://nvd.nist.gov/vuln/detail/CVE-2024-29041']),
      ],
      [
        'VULN-002',
        'CVE-2021-23337',
        'DS-CVE-LOCAL-01',
        'Lodash Command Injection',
        'Command injection vulnerability in lodash template function when processing unvalidated template strings.',
        7.5,
        'HIGH',
        'CWE-94',
        '2021-02-15',
        '2021-03-01',
        'Upgrade lodash to >= 4.17.21.',
        1,
        JSON.stringify(['https://nvd.nist.gov/vuln/detail/CVE-2021-23337']),
      ],
      [
        'VULN-003',
        'CVE-2024-39338',
        'DS-CVE-LOCAL-01',
        'Axios SSRF via Path-Relative Resolution',
        'Server-Side Request Forgery via unexpected URL path-relative resolution in Axios request dispatch.',
        8.2,
        'HIGH',
        'CWE-918',
        '2024-07-10',
        '2024-07-20',
        'Upgrade axios to >= 1.7.4.',
        1,
        JSON.stringify(['https://nvd.nist.gov/vuln/detail/CVE-2024-39338']),
      ],
    ];
    for (const row of seedCves) {
      insertVuln.run(...row);
    }
  }

  // Seed Threat Actors & IOCs if empty
  const threatCount = (db.prepare('SELECT COUNT(*) as c FROM threat_records').get() as { c: number }).c;
  if (threatCount === 0) {
    const insertThreat = db.prepare(
      `INSERT INTO threat_records (id, threat_name, threat_type, campaign_name, malware_family, attck_technique_id, description, confidence, confidence_score, source, mitigations_json, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    );
    insertThreat.run(
      'THR-001',
      'APT-SYNAPSE',
      'actor',
      'Operation Silent Echo',
      'SynapseRat',
      'T1078',
      'Targeted campaign utilizing compromised credentials and living-off-the-land binaries for reconnaissance.',
      'HIGH',
      0.88,
      'EM-SENTINEL Threat Research',
      JSON.stringify(['Enforce MFA', 'Monitor PowerShell execution logs', 'Isolate anomalous segment']),
      now
    );

    const insertIoc = db.prepare(
      `INSERT INTO threat_indicators (id, indicator_type, indicator_value, confidence, source, expires_at, context_json, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
    );
    insertIoc.run(
      'IOC-001',
      'domain',
      'malicious-telemetry-endpoint.biz',
      'HIGH',
      'Threat Feed A',
      new Date(Date.now() + 86400000 * 30).toISOString(),
      JSON.stringify({ campaign: 'Operation Silent Echo', notes: 'Command and control domain observed in beacon logs' }),
      now
    );
    insertIoc.run(
      'IOC-002',
      'file_hash',
      'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
      'HIGH',
      'Static File Analysis',
      null,
      JSON.stringify({ notes: 'Baseline empty file hash / test indicator' }),
      now
    );
  }

  // Phase 6 safe non-secret baseline RBAC, auth policy, data protection policy, and local crypto posture
  const rolesCount = (db.prepare('SELECT COUNT(*) as c FROM identity_roles_permissions').get() as { c: number }).c;
  if (rolesCount === 0) {
    const insertRole = db.prepare(
      `INSERT INTO identity_roles_permissions (id, role_name, permission_scope, resource_pattern, privilege_tier, least_privilege_status, conflicting_with, provenance, notes, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    );
    const baselineRoles: Array<[string, string, string, string, string, string, string | null, string]> = [
      ['RP-ADMIN-01', 'admin', 'system:admin,users:manage,scopes:approve,actions:approve,assessments:run', '*', 'privileged', 'needs_review', null, 'Full administrative RBAC role; enforce strict MFA and separation review.'],
      ['RP-ANALYST-01', 'analyst', 'assessments:run,findings:verify,iocs:manage,identity:assess', '/api/*', 'elevated', 'compliant', null, 'Operational analyst permissions bounded from user/admin provisioning.'],
      ['RP-AUDITOR-01', 'auditor', 'reports:read,evidence:read,audit_logs:read,findings:read', '/api/*/reports,/api/audit-logs', 'standard', 'compliant', null, 'Read-only compliance and verification oversight role.'],
      ['RP-VIEWER-01', 'viewer', 'overview:read,divisions:read', '/api/dashboard,/api/divisions', 'standard', 'compliant', null, 'Minimal read-only visibility role.'],
    ];
    for (const [id, roleName, scope, pattern, tier, lpStatus, conflict, notes] of baselineRoles) {
      insertRole.run(id, roleName, scope, pattern, tier, lpStatus, conflict, 'local_platform_rbac_baseline', notes, now, now);
    }
  }

  const authPolCount = (db.prepare('SELECT COUNT(*) as c FROM auth_policies').get() as { c: number }).c;
  if (authPolCount === 0) {
    db.prepare(
      `INSERT INTO auth_policies (id, policy_name, min_password_length, requires_complexity, mfa_required_all, mfa_required_admins, max_session_ttl_minutes, idle_timeout_minutes, lockout_threshold, lockout_duration_minutes, recovery_policy_mode, token_hashing_algorithm, provenance, risk_score, assessed_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      'AUTHPOL-LOCAL-01',
      'EM-SENTINEL Local Operator Policy',
      8,
      1,
      0,
      0,
      1440,
      120,
      5,
      15,
      'admin_controlled_reset',
      'scrypt + sha256_session_tokens',
      'local_platform_auth_service',
      38,
      now,
    );
  }

  const dataPolCount = (db.prepare('SELECT COUNT(*) as c FROM data_protection_policies').get() as { c: number }).c;
  if (dataPolCount === 0) {
    db.prepare(
      `INSERT INTO data_protection_policies (id, policy_name, retention_limit_days, minimization_enforced, backup_encryption_required, backup_frequency_hours, access_audit_enabled, sharing_restriction_level, provenance, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      'DATAPOL-BASELINE-01',
      'Default Data Minimization & Evidence Policy',
      365,
      1,
      1,
      24,
      1,
      'strict_least_privilege',
      'local_governance_baseline',
      now,
    );
  }

  const cryptoInvCount = (db.prepare('SELECT COUNT(*) as c FROM crypto_inventories').get() as { c: number }).c;
  if (cryptoInvCount === 0) {
    db.prepare(
      `INSERT INTO crypto_inventories (id, target_name, component_type, protocol_or_algorithm, key_size_bits, encryption_in_transit, encryption_at_rest, key_rotation_days, status, provenance, assessed_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      'CRYPTO-LOCAL-SHA256',
      'EM-SENTINEL Evidence & Session Integrity',
      'hash_usage',
      'SHA-256 + scrypt (N=16384)',
      256,
      'unknown',
      'unknown',
      null,
      'strong',
      'local_platform_crypto_baseline',
      now,
    );
  }
}

