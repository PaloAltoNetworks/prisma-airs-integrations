use prisma_airs_core::airs::{parse_verdict, Action, Leg, ScanError, Verdict};
use prisma_airs_core::decision::{decide, BlockKind, Decision, Gap, Outcome, ScanOutcome};
use prisma_airs_core::settings::Settings;
use serde_json::{json, Value};

fn settings(mode: &str, api_error: &str, scan_error: &str, masking: bool) -> Settings {
    Settings::from_json(&json!({
        "airsApiKey": "SECRET-123", "profile": "my-security-profile",
        "airsEndpoint": "https://service.api.aisecurity.paloaltonetworks.com",
        "enforcementMode": mode, "onApiError": api_error, "onScanError": scan_error,
        "advancedConfiguration": {"applyDlpMasking": masking}
    }))
    .unwrap()
}

fn verdict(action: Action, detections: &[&str], masked: Option<&str>) -> ScanOutcome {
    ScanOutcome::Verdict(Verdict {
        action,
        scan_id: Some("scan-1".into()),
        report_id: Some("report-1".into()),
        category: Some(if action == Action::Block { "malicious" } else { "benign" }.into()),
        detections: detections.iter().map(|d| d.to_string()).collect(),
        masked_text: masked.map(str::to_string),
        mask_complete: true,
    })
}

fn block(status: u16, kind: BlockKind, with_scan_id: bool) -> Decision {
    Decision::Block { status, scan_id: with_scan_id.then(|| "scan-1".to_string()), kind }
}

#[test]
fn decision_table() {
    use Outcome::*;
    // (row, outcome, onApiError, onScanError, masking, streamed, single slot, enforce result, monitor result)
    let rows: Vec<(&str, ScanOutcome, &str, &str, bool, bool, bool, Decision, Decision)> = vec![
        ("allow", verdict(Action::Allow, &[], None), "block", "block", false, false, true,
            Decision::Pass(Allowed), Decision::Pass(Allowed)),
        ("allow + masked, masking on, single slot", verdict(Action::Allow, &[], Some("XXXX")), "block", "block", true, false, true,
            Decision::Mask("XXXX".into()), Decision::Pass(MaskNotApplied)),
        ("allow + masked, masking on, streamed", verdict(Action::Allow, &[], Some("XXXX")), "block", "block", true, true, true,
            block(403, BlockKind::DlpOnStream, true), Decision::Pass(MonitoredBlock)),
        ("allow + masked, masking off", verdict(Action::Allow, &[], Some("XXXX")), "block", "block", false, false, true,
            Decision::Pass(MaskNotApplied), Decision::Pass(MaskNotApplied)),
        ("allow + masked, masking on, several fields", verdict(Action::Allow, &[], Some("XXXX")), "block", "block", true, false, false,
            Decision::Pass(MaskNotApplied), Decision::Pass(MaskNotApplied)),
        ("block pure dlp + masked, masking on, single slot", verdict(Action::Block, &["dlp"], Some("XXXX")), "block", "block", true, false, true,
            Decision::Mask("XXXX".into()), Decision::Pass(MonitoredBlock)),
        ("block pure dlp + masked, masking on, several fields", verdict(Action::Block, &["dlp"], Some("XXXX")), "block", "block", true, false, false,
            block(403, BlockKind::Policy, true), Decision::Pass(MonitoredBlock)),
        ("block pure dlp + masked, masking on, streamed", verdict(Action::Block, &["dlp"], Some("XXXX")), "block", "block", true, true, true,
            block(403, BlockKind::DlpOnStream, true), Decision::Pass(MonitoredBlock)),
        ("block pure dlp + masked, masking off", verdict(Action::Block, &["dlp"], Some("XXXX")), "block", "block", false, false, true,
            block(403, BlockKind::Policy, true), Decision::Pass(MonitoredBlock)),
        ("block", verdict(Action::Block, &["injection"], None), "block", "block", false, false, true,
            block(403, BlockKind::Policy, true), Decision::Pass(MonitoredBlock)),
        ("error, onApiError block", ScanOutcome::Error(ScanError::Timeout), "block", "block", false, false, true,
            block(503, BlockKind::Scanner, false), Decision::Pass(FailedOpen)),
        ("error, onApiError allow", ScanOutcome::Error(ScanError::Status(500)), "allow", "block", false, false, true,
            Decision::Pass(FailedOpen), Decision::Pass(FailedOpen)),
        ("gap, onScanError block", ScanOutcome::Gap(Gap::UnknownFormat), "block", "block", false, false, true,
            block(403, BlockKind::Gap, false), Decision::Pass(GapUnenforced)),
        ("gap, onScanError allow", ScanOutcome::Gap(Gap::Truncated), "block", "allow", false, false, true,
            Decision::Pass(GapAllowed), Decision::Pass(GapAllowed)),
        ("empty", ScanOutcome::Empty, "block", "block", false, false, true,
            Decision::Pass(Empty), Decision::Pass(Empty)),
    ];
    for (row, outcome, api, scan, masking, streamed, single, enforce, monitor) in rows {
        for leg in [Leg::Prompt, Leg::Response] {
            let s = settings("enforce", api, scan, masking);
            assert_eq!(decide(&s, leg, &outcome, streamed, single), enforce, "enforce: {row} ({leg:?})");
            let s = settings("monitor", api, scan, masking);
            assert_eq!(decide(&s, leg, &outcome, streamed, single), monitor, "monitor: {row} ({leg:?})");
        }
    }
}

#[test]
fn masking_never_overrides_a_non_dlp_block() {
    let s = settings("enforce", "block", "block", true);
    for detections in [&["dlp", "injection"][..], &["url_cats"][..], &["dlp", "prompt.injection"][..]] {
        let o = verdict(Action::Block, detections, Some("XXXX"));
        assert_eq!(decide(&s, Leg::Response, &o, false, true), block(403, BlockKind::Policy, true), "{detections:?}");
    }
}

/// The decision on a block for sensitive data alone with a masked copy, with the members in `change` put into the answer.
fn sensitive_data(change: Value, leg: Leg, mode: &str) -> Decision {
    let side = leg.name();
    let mut answer = json!({"action": "block", "category": "malicious", "scan_id": "scan-1", "error": false, "timeout": false, "errors": [],
        format!("{side}_detected"): {"dlp": true, "injection": false},
        format!("{side}_masked_data"): {"data": "XXXX", "pattern_detections": [{"pattern": "Credit Card Number", "locations": [[0, 3]]}]}});
    for (key, value) in change.as_object().unwrap() {
        answer[key.replace("SIDE", side).as_str()] = value.clone();
    }
    let outcome = ScanOutcome::Verdict(parse_verdict(200, answer.to_string().as_bytes(), leg).unwrap());
    decide(&settings(mode, "block", "block", true), leg, &outcome, false, true)
}

/// A masked copy that names this many places, over two patterns.
fn places(n: usize) -> Value {
    let list = |n: usize| (0..n).map(|i| json!([i, i])).collect::<Vec<_>>();
    json!({"SIDE_masked_data": {"data": "XXXX", "pattern_detections": [{"pattern": "a", "locations": list(n / 2)}, {"pattern": "b", "locations": list(n - n / 2)}]}})
}

#[test]
fn masking_needs_an_answer_of_every_detection() {
    let late = json!([{"content_type": "prompt", "feature": "pi", "status": "timeout"}]);
    for leg in [Leg::Prompt, Leg::Response] {
        assert_eq!(sensitive_data(json!({}), leg, "enforce"), Decision::Mask("XXXX".into()));
        for change in [
            json!({"timeout": true, "errors": late}),
            json!({"error": true, "errors": [{"content_type": "prompt", "feature": "pi", "status": "error"}]}),
            json!({"errors": late}),
            json!({"category": "timeout"}),
            json!({"category": "error"}),
        ] {
            assert_eq!(sensitive_data(change.clone(), leg, "enforce"), block(403, BlockKind::Policy, true), "{change} ({leg:?})");
            assert_eq!(sensitive_data(change.clone(), leg, "monitor"), Decision::Pass(Outcome::MonitoredBlock), "{change} ({leg:?})");
        }
    }
}

/// An allow with an entry in `errors` is a failed scan. If it carries masked text, AIRS had found something before one of
/// its services failed or timed out: `onApiError` allow must not send that text on as it is.
#[test]
fn an_unfinished_allow_with_masked_text_does_not_fail_open() {
    let late = json!([{"content_type": "prompt", "feature": "pi", "status": "timeout"}]);
    for leg in [Leg::Prompt, Leg::Response] {
        let copy = format!("{}_masked_data", leg.name());
        let clean = json!({"action": "allow", "category": "benign", "scan_id": "scan-1", "errors": late});
        let mut found = clean.clone();
        found[copy.as_str()] = json!({"data": "XXXX", "pattern_detections": [{"pattern": "Tax Id", "locations": [[0, 3]]}]});
        let decided = |answer: &Value, mode: &str, api_error: &str, masking: bool, streamed: bool, slot_single: bool| {
            let outcome = ScanOutcome::Error(parse_verdict(200, answer.to_string().as_bytes(), leg).unwrap_err());
            decide(&settings(mode, api_error, "block", masking), leg, &outcome, streamed, slot_single)
        };
        // Where the masked text would have been used, and on a stream, which is refused then.
        assert_eq!(decided(&found, "enforce", "allow", true, false, true), block(503, BlockKind::Scanner, false), "{leg:?}");
        assert_eq!(decided(&found, "enforce", "allow", true, true, true), block(503, BlockKind::Scanner, false), "{leg:?}");
        // Everything else stays as it was: nothing found, masking off, a text that is never rewritten, monitor mode.
        assert_eq!(decided(&clean, "enforce", "allow", true, false, true), Decision::Pass(Outcome::FailedOpen));
        assert_eq!(decided(&found, "enforce", "allow", false, false, true), Decision::Pass(Outcome::FailedOpen));
        assert_eq!(decided(&found, "enforce", "allow", true, false, false), Decision::Pass(Outcome::FailedOpen));
        assert_eq!(decided(&found, "monitor", "allow", true, false, true), Decision::Pass(Outcome::FailedOpen));
        assert_eq!(decided(&found, "enforce", "block", true, false, true), block(503, BlockKind::Scanner, false));
    }
}

#[test]
fn a_masked_copy_with_too_many_places_is_not_applied() {
    for leg in [Leg::Prompt, Leg::Response] {
        assert_eq!(sensitive_data(places(999), leg, "enforce"), Decision::Mask("XXXX".into()));
        assert_eq!(sensitive_data(places(1000), leg, "enforce"), block(403, BlockKind::Policy, true));
        let mut allow = places(1000);
        allow["action"] = json!("allow");
        allow["category"] = json!("benign");
        allow["SIDE_detected"] = json!({});
        assert_eq!(sensitive_data(allow, leg, "enforce"), block(403, BlockKind::Policy, true));
    }
}

#[test]
fn monitor_never_blocks_or_masks() {
    let s = settings("monitor", "block", "block", true);
    let outcomes = [
        verdict(Action::Block, &["injection"], None),
        verdict(Action::Block, &["dlp"], Some("XXXX")),
        verdict(Action::Allow, &[], Some("XXXX")),
        ScanOutcome::Error(ScanError::BreakerOpen),
        ScanOutcome::Gap(Gap::Encoded),
    ];
    for o in &outcomes {
        for streamed in [false, true] {
            let d = decide(&s, Leg::Prompt, o, streamed, true);
            assert!(matches!(d, Decision::Pass(_)), "{o:?} streamed={streamed} gave {d:?}");
        }
    }
}

#[test]
fn names_are_stable_for_evidence() {
    assert_eq!(Outcome::MonitoredBlock.name(), "monitored_block");
    assert_eq!(Outcome::FailedOpen.name(), "failed_open");
    assert_eq!(Outcome::GapUnenforced.name(), "gap_unenforced");
    assert_eq!(BlockKind::DlpOnStream.name(), "dlp_on_stream");
    assert_eq!(Gap::Encoded.name(), "encoded");
}

#[test]
fn a_batch_over_the_limit_is_a_gap() {
    assert_eq!(Gap::BatchLimit.name(), "batch_limit");
    let s = settings("enforce", "block", "block", false);
    assert_eq!(decide(&s, Leg::Prompt, &ScanOutcome::Gap(Gap::BatchLimit), false, false), block(403, BlockKind::Gap, false));
    let allow = settings("enforce", "block", "allow", false);
    assert_eq!(decide(&allow, Leg::Prompt, &ScanOutcome::Gap(Gap::BatchLimit), false, false), Decision::Pass(Outcome::GapAllowed));
}
