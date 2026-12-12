use std::path::Path;

#[must_use]
pub fn number(name: &str) -> Option<u32> {
    let digits = name.strip_prefix('v')?;
    if digits.is_empty() || digits.starts_with('0') || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

pub fn of_path(path: &Path) -> Option<String> {
    path.components()
        .next()
        .and_then(|part| part.as_os_str().to_str())
        .filter(|part| number(part).is_some())
        .map(str::to_owned)
}
