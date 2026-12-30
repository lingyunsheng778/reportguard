///|
/// A report author supplies metadata only, never actual secrets or exploit payloads.
#derive(FromJson)
pub(all) struct Evidence {
  scope_confirmed : Bool
  human_verified : Bool
  ai_disclosed : Bool
  data_redacted : Bool
  title : String
  affected_version : String
  impact_summary : String
  remedy : String
  evidence_count : Int32
}

///|
fn has_sensitive_marker(value : String) -> Bool {
  let lower = value.to_lower()
  lower.contains("password=") ||
  lower.contains("api_key=") ||
  lower.contains("token=") ||
  lower.contains("authorization: bearer") ||
  lower.contains("-----begin private key-----")
}

///|
/// Returns issues, not a statement that a vulnerability exists or is eligible.
pub fn review(e : Evidence) -> Array[String] {
  let issues : Array[String] = []
  if !e.scope_confirmed {
    issues.push("scope_confirmation_missing")
  }
  if !e.human_verified {
    issues.push("human_verification_missing")
  }
  if !e.ai_disclosed {
    issues.push("ai_disclosure_not_confirmed")
  }
  if !e.data_redacted {
    issues.push("redaction_not_confirmed")
  }
  if e.title.trim().is_empty() {
    issues.push("title_missing")
  }
  if e.affected_version.trim().is_empty() {
    issues.push("version_missing")
  }
  if e.impact_summary.trim().is_empty() {
    issues.push("impact_summary_missing")
  }
  if e.remedy.trim().is_empty() {
    issues.push("remediation_missing")
  }
  if e.evidence_count <= 0 {
    issues.push("no_evidence_declared")
  }
  for value in [e.title, e.affected_version, e.impact_summary, e.remedy] {
    if has_sensitive_marker(value) {
      issues.push("possible_sensitive_marker_manual_review")
      break
    }
  }
  issues
}

///|
pub fn validate_json(input : String) -> Result[Array[String], String] {
  if input.length() > 32768 {
    return Err("metadata_too_large")
  }
  try {
    let value = @json.parse(
      input,
      max_nesting_depth=8,
      reject_duplicate_keys=true,
    )
    guard value is Object(fields) else {
      return Err("expected_metadata_object")
    }
    let allowed = [
      "scope_confirmed", "human_verified", "ai_disclosed", "data_redacted", "title",
      "affected_version", "impact_summary", "remedy", "evidence_count",
    ]
    for key in fields.keys() {
      if !allowed.contains(key) {
        return Err("unexpected_metadata_field")
      }
    }
    let evidence : Evidence = @json.from_json(value)
    Ok(review(evidence))
  } catch {
    _ => Err("invalid_metadata: required fields must have correct JSON types")
  }
}
