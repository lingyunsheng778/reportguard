# ReportGuard / 安研报告检查器

Offline MoonBit library and CLI for checking the **metadata readiness** of defensive software-security reports. It does not look for vulnerabilities in websites, send network requests, access credentials, prove a claim, submit reports, or determine reward eligibility. All examples are synthetic, not vulnerability findings.

面向防御性安全报告的本地元数据检查：检查授权、人工验证、AI披露、脱敏确认、必要的版本与描述、整改建议和证据数量。输出仅显示检查项代码，不回显输入。常见敏感字段标记只作为人工复核提示，不能替代真正的脱敏。

## Run (MoonBit CLI 0.1.20261218)

```sh
moon test
moon build --target native
moon run --target native src/cmd/main -- "$(cat examples/ready.json)"
moon run --target native src/cmd/main -- "$(cat examples/incomplete.json)"
moon run --target native src/cmd/main -- '{'
```

The three demo inputs return exit codes 0, 1 and 2 respectively. For the incomplete example, expect warnings for unconfirmed scope, human verification and redaction, missing version/remediation, and no declared evidence. The malformed example is rejected without echoing the input. All inputs are synthetic.

The native CLI accepts one redacted JSON metadata argument. Never pass secrets, personal information, raw requests, responses, exploit payloads, or confidential project data; command arguments may be visible in process listings or shell history. Use the library in a local application if command arguments are inappropriate.

Exit statuses: 0 = no checklist gaps detected; 1 = at least one gap; 2 = malformed/oversized/unknown-field input or usage problem. A passing checklist **does not verify** authorization, evidence, remediation, or the truth of any finding. The submitter must confirm these separately.

## Schema

Required booleans: `scope_confirmed`, `human_verified`, `ai_disclosed` (AI usage disclosure reviewed, or not applicable), `data_redacted` (manual review completed). Required strings: `title`, `affected_version`, `impact_summary`, `remedy`. Required integer: `evidence_count`. Unknown fields, duplicate keys, malformed JSON, nesting beyond the parsing limit, and oversized inputs are rejected. Empty fields, nonpositive evidence counts, missing confirmations, and a small set of credential-like markers are flagged.

## Project status

ReportGuard is a public, MIT-licensed prototype developed with ChatGPT assistance. Its core logic validates declared report metadata without making network calls or asserting that a vulnerability exists. The repository includes synthetic examples and documented local verification results; it does not establish any contest application, acceptance decision or payment.

Please do not publish private security material when contributing to this project.
