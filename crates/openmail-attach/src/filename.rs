//! Display-only filename hygiene. The result is never used as a filesystem path (storage keys
//! are server-generated); it exists so MIME headers, approval screens and logs get a safe name.

const MAX_FILENAME_BYTES: usize = 120;
/// Longest extension kept when a long name is shortened.
const MAX_EXT_BYTES: usize = 16;
const FALLBACK: &str = "attachment";
const RESERVED_DEVICE_NAMES: &[&str] = &[
    "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8",
    "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

/// Characters that hide or reorder text: zero-width, bidi embeddings/overrides/isolates, BOM.
fn is_invisible(c: char) -> bool {
    matches!(c,
        '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2064}'
        | '\u{2066}'..='\u{2069}' | '\u{FEFF}' | '\u{00AD}')
}

pub fn sanitize_filename(raw: &str) -> String {
    // Keep only the final path component, whichever separator the client used.
    let base = raw.rsplit(['/', '\\']).next().unwrap_or("");
    let mut cleaned: String = base
        .chars()
        .filter(|c| !c.is_control() && !is_invisible(*c))
        .map(|c| {
            if matches!(c, ':' | '*' | '?' | '"' | '<' | '>' | '|' | ';' | ',') {
                '_'
            } else {
                c
            }
        })
        .collect();
    cleaned = cleaned
        .trim_matches(|c: char| c.is_whitespace() || c == '.')
        .to_owned();
    if cleaned.is_empty() {
        return FALLBACK.to_owned();
    }
    cleaned = shorten(&cleaned);
    let stem = cleaned.split('.').next().unwrap_or("").to_ascii_lowercase();
    if RESERVED_DEVICE_NAMES.contains(&stem.as_str()) {
        cleaned.insert(0, '_');
    }
    cleaned
}

/// Cut to `MAX_FILENAME_BYTES` on a char boundary, keeping a short extension.
fn shorten(name: &str) -> String {
    if name.len() <= MAX_FILENAME_BYTES {
        return name.to_owned();
    }
    let (stem, ext) = match name.rfind('.') {
        Some(i) if name.len() - i <= MAX_EXT_BYTES && i > 0 => (&name[..i], &name[i..]),
        _ => (name, ""),
    };
    let mut end = MAX_FILENAME_BYTES - ext.len();
    while !stem.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}{ext}", &stem[..end])
}

/// Lower-cased extension without the dot, if any.
pub fn extension(name: &str) -> Option<String> {
    let (stem, ext) = name.rsplit_once('.')?;
    (!stem.is_empty() && !ext.is_empty()).then(|| ext.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_paths_controls_and_bidi() {
        assert_eq!(sanitize_filename("../../etc/passwd"), "passwd");
        assert_eq!(sanitize_filename("C:\\Users\\a\\inv.pdf"), "inv.pdf");
        assert_eq!(sanitize_filename("in\r\nvoice\0.pdf"), "invoice.pdf");
        // Right-to-left override used to disguise "exe" as "pdf".
        assert_eq!(sanitize_filename("report\u{202E}fdp.exe"), "reportfdp.exe");
    }

    #[test]
    fn keeps_unicode_names() {
        assert_eq!(
            sanitize_filename("Rechnung_Müller_数据.pdf"),
            "Rechnung_Müller_数据.pdf"
        );
    }

    #[test]
    fn empty_hidden_and_reserved() {
        assert_eq!(sanitize_filename(""), "attachment");
        assert_eq!(sanitize_filename("..."), "attachment");
        assert_eq!(sanitize_filename(".hidden"), "hidden");
        assert_eq!(sanitize_filename("NUL.txt"), "_NUL.txt");
    }

    #[test]
    fn long_names_keep_extension_on_char_boundary() {
        let name = format!("{}.pdf", "é".repeat(200));
        let out = sanitize_filename(&name);
        assert!(out.len() <= 120 && out.ends_with(".pdf"));
    }

    #[test]
    fn header_metacharacters_are_replaced() {
        assert_eq!(sanitize_filename("a;b,\"c\".txt"), "a_b__c_.txt");
    }
}
