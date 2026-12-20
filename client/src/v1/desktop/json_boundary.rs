//! Decode native JSON objects without including payload content in diagnostics.
//! A single UTF-8 BOM at stream start is permitted for .NET/PowerShell producers.
use serde_json::Value;

pub(super) fn object(raw: &[u8], boundary: &str) -> Result<Value, String> {
    let bytes = raw.strip_prefix(b"\xef\xbb\xbf").unwrap_or(raw);
    let encoding = if bytes.starts_with(b"\xff\xfe") || bytes.starts_with(b"\xfe\xff") {
        "UTF-16 (expected UTF-8)"
    } else if std::str::from_utf8(bytes).is_err() {
        "non-UTF-8"
    } else if bytes.iter().all(u8::is_ascii_whitespace) {
        "empty"
    } else {
        "UTF-8"
    };
    let v: Value = serde_json::from_slice(bytes).map_err(|e| format!(
        "{boundary}: JSON decode failed (encoding={encoding}, bytes={}, category={:?}, line={}, column={}). Payload content was not logged; retry in the window.",
        raw.len(), e.classify(), e.line(), e.column()))?;
    if !v.is_object() {
        return Err(format!(
            "{boundary}: expected a JSON object (content not logged)"
        ));
    }
    Ok(v)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bom_unicode_and_boundaries() {
        let raw = "{\"synthetic\":\"香港\"}".as_bytes();
        let good = object(raw, "GUI stdin").unwrap();
        let mut bom = b"\xef\xbb\xbf".to_vec();
        bom.extend(raw);
        assert_eq!(object(&bom, "GUI stdin").unwrap(), good);
        let mut trailing = raw.to_vec();
        trailing.extend(b"\xef\xbb\xbf");
        for b in [
            &b""[..],
            &b"\xff\xfe{\0}\0"[..],
            &trailing,
            &b"not-json-secret"[..],
            &b"[]"[..],
        ] {
            let e = object(b, "capture stdout").unwrap_err();
            assert!(e.contains("capture stdout"));
            assert!(!e.contains("not-json-secret"));
            assert!(!e.contains("香港"));
        }
        assert!(
            object(b"{\"token\":\"SYNTHETIC_SECRET\", broken}", "GUI stdin")
                .unwrap_err()
                .find("SYNTHETIC_SECRET")
                .is_none()
        );
    }
}

/// Keep the pipe alive when all optional status sections peak together.
/// The receiver detects a missing mirror prefix via sequence numbers.
#[cfg(any(windows, test))]
pub(super) fn portable_reply(mut reply: Value, is_status: bool) -> Vec<u8> {
    // Only a selector view gets the larger frame, not status/log traffic.
    let limit = if !is_status
        && reply["value"]["groups"].is_object()
        && reply["value"]["names"].is_object()
    {
        1024 * 1024
    } else {
        65_536
    };
    loop {
        if let Ok(bytes) = serde_json::to_vec(&reply) {
            if bytes.len() <= limit {
                return bytes;
            }
        }
        if !is_status {
            break;
        }
        let status = &mut reply["value"];
        if let Some(events) = status.get_mut("log_events").and_then(Value::as_array_mut) {
            if events.len() > 1 {
                // Trim an older prefix in batches rather than repeatedly encoding
                // every record, while retaining a sequence for gap reporting.
                let remove = (events.len() / 2).max(1);
                events.drain(..remove);
                continue;
            }
        }
        if let Some(items) = status
            .get_mut("traffic")
            .and_then(|v| v.get_mut("connections"))
            .and_then(Value::as_array_mut)
        {
            if !items.is_empty() {
                items.truncate(items.len() / 2);
                continue;
            }
        }
        if let Some(obj) = status.as_object_mut() {
            let mut removed = false;
            for key in ["capture_diagnostic", "forward_error", "path_probe"] {
                removed |= obj.remove(key).is_some();
            }
            if removed {
                obj.insert("diagnostic_truncated".into(), Value::Bool(true));
                continue;
            }
        }
        break;
    }
    br#"{"ok":false,"error":"Portable response exceeded the size limit; see data/logs for diagnostics."}"#.to_vec()
}

#[test]
fn oversized_status_preserves_runtime_and_mirror_sequence() {
    let events = (1..=64)
        .map(|seq| serde_json::json!({"seq":seq,"message":"\t".repeat(512)}))
        .collect::<Vec<_>>();
    let reply = serde_json::json!({"ok":true,"value":{"forward":"Running","log_events":events,
        "forward_error":"\t".repeat(16_000), "traffic":{"connections":[{}]}}});
    let raw = portable_reply(reply, true);
    assert!(raw.len() <= 65_536);
    let v = object(&raw, "portable IPC").unwrap();
    assert_eq!(v["value"]["forward"], "Running");
    let events = v["value"]["log_events"].as_array().unwrap();
    assert!(events[0]["seq"].as_u64().unwrap() > 1);
    assert_eq!(events.last().unwrap()["seq"], 64);
}

#[test]
fn selector_view_can_cross_the_status_limit_but_remains_bounded() {
    let menu =
        |size| serde_json::json!({"ok":true,"value":{"groups":{},"names":{"id":"x".repeat(size)}}});
    let raw = portable_reply(menu(90_000), false);
    assert!(raw.len() > 65_536);
    assert_eq!(object(&raw, "IPC").unwrap(), menu(90_000));
    for v in [
        menu(1_048_576),
        serde_json::json!({"ok":true,"value":"x".repeat(90_000)}),
    ] {
        assert_eq!(
            object(&portable_reply(v, false), "IPC").unwrap()["ok"],
            false
        );
    }
}
