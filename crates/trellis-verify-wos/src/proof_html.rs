//! Renders a proof report independently of any retained certificate bytes.

use std::fmt::Write as _;

use crate::proof_report::{FindingSeverity, ProofVerificationReport};

/// Renders a verification section that can accompany a passing certificate.
///
/// # Errors
/// Refuses any report that does not pass the certificate verification gate.
pub fn render_proof_report_html(report: &ProofVerificationReport) -> Result<String, String> {
    if !report.is_passing() {
        return Err("certificate proof did not pass".into());
    }
    let ledger = report
        .ledger_verification
        .as_ref()
        .ok_or("verified ledger is absent")?;
    let producer = &report.producer;
    let mut html = String::from("<section><h2>Certificate proof verified</h2><dl>");
    for (label, value) in [
        ("Verifier provider", producer.provider_id.as_str()),
        ("Verifier version", &producer.provider_version),
        ("Verification engine", &producer.engine),
        ("Assurance tier", &producer.assurance_tier),
        ("Verified Merkle root", &ledger.merkle_root),
    ] {
        let _ = write!(html, "<dt>{label}</dt><dd>{}</dd>", escape(value));
    }
    html.push_str("</dl>");
    if !report.signing_acts.is_empty() {
        html.push_str("<h3>Signing acts</h3><ul>");
        for act in &report.signing_acts {
            let _ = write!(html, "<li>{}", escape(&act.act_id));
            if let Some(algorithm) = &act.algorithm {
                let _ = write!(html, " · {}", escape(algorithm));
            }
            if let Some(time) = &act.signed_at {
                let time = time.to_rfc3339();
                let _ = write!(html, " · <time datetime=\"{time}\">{time}</time>");
            }
            html.push_str("</li>");
        }
        html.push_str("</ul>");
    }
    html.push_str("</section>");
    Ok(html)
}

/// Renders blocking findings for a report that cannot support a certificate.
///
/// # Errors
/// Refuses passing reports.
pub fn render_proof_failure_html(report: &ProofVerificationReport) -> Result<String, String> {
    if report.is_passing() {
        return Err("certificate proof passed".into());
    }
    let mut html = format!(
        "<section><h2>Certificate proof unavailable</h2><p>Reported verdict: {:?}</p><ul>",
        report.overall_verdict
    );
    let mut findings = report
        .findings
        .iter()
        .filter(|finding| finding.severity >= FindingSeverity::Error)
        .peekable();
    if findings.peek().is_none() {
        html.push_str(
            "<li>The report does not meet the certificate verification requirements.</li>",
        );
    }
    for finding in findings {
        let _ = write!(
            html,
            "<li><strong>{}</strong> {}",
            escape(&finding.code),
            escape(&finding.message)
        );
        if let Some(target) = &finding.target_ref {
            let _ = write!(html, " ({})", escape(target));
        }
        html.push_str("</li>");
    }
    html.push_str("</ul></section>");
    Ok(html)
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}
