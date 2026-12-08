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
        return Err(format!("{boundary}: expected a JSON object (content not logged)"));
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
