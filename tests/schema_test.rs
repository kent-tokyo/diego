//! Validates that diego's JSON report conforms to the published schema
//! (docs/report.schema.json). The schema is diego's output contract for anyone
//! parsing reports in CI or downstream tooling; this test keeps the two in sync.

use diego::report::{Outcome, Report, json, sample::sample_report};
use serde_json::Value;

#[test]
fn schema_itself_is_valid() {
    let schema: Value = serde_json::from_str(include_str!("../docs/report.schema.json"))
        .expect("schema is valid JSON");
    // Compiling the schema fails if it is not a well-formed JSON Schema.
    jsonschema::validator_for(&schema).expect("report.schema.json must be a valid JSON Schema");
}

#[test]
fn sample_report_conforms_to_schema() {
    let schema: Value = serde_json::from_str(include_str!("../docs/report.schema.json"))
        .expect("schema is valid JSON");
    let validator = jsonschema::validator_for(&schema).expect("compile schema");

    let report: Value = serde_json::from_str(&json::generate(&sample_report()).expect("serialize"))
        .expect("report JSON");

    if let Err(error) = validator.validate(&report) {
        panic!(
            "report does not conform to docs/report.schema.json at `{}`: {}",
            error.instance_path(),
            error
        );
    }
}

#[test]
fn posture_outcome_conforms_to_schema() {
    let schema: Value = serde_json::from_str(include_str!("../docs/report.schema.json")).unwrap();
    let validator = jsonschema::validator_for(&schema).unwrap();
    let mut report = sample_report();
    report.findings[0].outcome = Some(Outcome::Inconclusive);
    let value = serde_json::to_value(report).unwrap();
    assert!(validator.is_valid(&value));
}

#[test]
fn v024_report_without_outcome_remains_schema_valid_and_readable() {
    // A v0.24.0 Web finding contains response evidence but has no outcome field.
    let legacy = serde_json::json!({
        "tool": "diego",
        "version": "0.24.0",
        "domain": "external",
        "generated_at": "2026-10-16T00:00:00Z",
        "scan_context": {
            "dc_ip": "0.0.0.0",
            "domain": "external",
            "username": "",
            "privilege_level": "standard_user",
            "modules_run": ["web"],
            "duration_secs": 0
        },
        "findings": [{
            "id": "WEB-HTTP-REDIRECT-OK",
            "module": "web",
            "severity": "INFO",
            "confidence": "HIGH",
            "title": "HTTP redirects to HTTPS",
            "description": "The HTTP response redirects to HTTPS.",
            "evidence": { "target": "http://example.test/", "status": "302" },
            "attack_path_hint": null,
            "timestamp": "2026-10-16T00:00:00Z",
            "llm_context": "",
            "remediation_steps": []
        }],
        "summary": { "critical": 0, "high": 0, "medium": 0, "low": 0, "info": 1, "total": 1 }
    });
    let schema: Value = serde_json::from_str(include_str!("../docs/report.schema.json")).unwrap();
    let validator = jsonschema::validator_for(&schema).unwrap();
    validator
        .validate(&legacy)
        .expect("previous report is still schema-valid");

    let report: Report = serde_json::from_value(legacy.clone()).expect("read v0.24.0 report");
    assert_eq!(report.findings[0].outcome, None);
    assert_eq!(serde_json::to_value(report).unwrap(), legacy);
}
