///|
fn main {
  let args = @env.args()
  if args.length() != 2 {
    println(
      "Usage: reportguard '<redacted metadata JSON>' (never pass real secrets)",
    )
    @env.exit(2)
  }
  match @guard.validate_json(args[1]) {
    Ok(issues) =>
      if issues.is_empty() {
        println(
          "No checklist gaps detected. This does not verify any security claim.",
        )
      } else {
        for issue in issues {
          println(issue)
        }
        @env.exit(1)
      }
    Err(message) => {
      println(message)
      @env.exit(2)
    }
  }
}
