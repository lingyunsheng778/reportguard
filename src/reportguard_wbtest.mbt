///|
fn example() -> Evidence {
  {
    scope_confirmed: true,
    human_verified: true,
    ai_disclosed: true,
    data_redacted: true,
    title: "Example: outdated internal dependency",
    affected_version: "1.0.0",
    impact_summary: "Maintenance risk",
    remedy: "Upgrade dependency",
    evidence_count: 2,
  }
}

///|
test "complete metadata gives no missing-item warnings" {
  assert_eq(review(example()).length(), 0)
}

///|
test "unverified reports remain blocked" {
  let x = { ..example(), scope_confirmed: false, human_verified: false, }
  assert_eq(review(x), [
    "scope_confirmation_missing", "human_verification_missing",
  ])
}

///|
test "does not treat unreviewed sensitive data as safe" {
  let x = { ..example(), data_redacted: false, ai_disclosed: false, }
  assert_eq(review(x), [
    "ai_disclosure_not_confirmed", "redaction_not_confirmed",
  ])
}

///|
test "whitespace and negative evidence count are rejected" {
  let x = { ..example(), title: "   ", evidence_count: -1, }
  assert_eq(review(x), ["title_missing", "no_evidence_declared"])
}

///|
test "invalid JSON is rejected" {
  assert_true(validate_json("not json") is Err(_))
}

///|
test "missing required fields is rejected" {
  assert_true(validate_json("{}") is Err(_))
}

///|
test "possible secret label is flagged without exposing value" {
  let x = { ..example(), remedy: "PASSWORD=synthetic-not-a-real-secret", }
  assert_eq(review(x), ["possible_sensitive_marker_manual_review"])
}

///|
test "extra fields are rejected without returning their name" {
  assert_eq(
    validate_json("{\"secret\":\"synthetic\"}"),
    Err("unexpected_metadata_field"),
  )
}

///|
test "duplicate keys are rejected" {
  assert_true(
    validate_json("{\"scope_confirmed\":true,\"scope_confirmed\":false}")
    is Err(_),
  )
}
