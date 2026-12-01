use std::fs;
use std::path::Path;

use winw_core::packet::ALIAS_MAX;
use winw_core::wid::Wid;

pub struct NodeState {
    pub wid: Wid,
    pub alias: String,
}

pub fn load_or_create(path: &Path, alias_override: Option<&str>) -> NodeState {
    if let Ok(text) = fs::read_to_string(path) {
        let mut lines = text.lines();
        if let Some(encoded) = lines.next() {
            if let Ok(wid) = Wid::decode(encoded.trim()) {
                let stored = lines.next().unwrap_or("").trim();
                let alias = clean_alias(alias_override.unwrap_or(stored), &wid);
                if alias_override.is_some() {
                    write_state(path, &wid, &alias);
                }
                return NodeState { wid, alias };
            }
        }
    }
    let wid = Wid::random();
    let alias = clean_alias(alias_override.unwrap_or(""), &wid);
    write_state(path, &wid, &alias);
    NodeState { wid, alias }
}

fn clean_alias(alias: &str, wid: &Wid) -> String {
    let trimmed = alias.trim();
    if trimmed.is_empty() {
        wid.encode().to_lowercase()
    } else {
        trimmed.chars().take(ALIAS_MAX).collect()
    }
}

fn write_state(path: &Path, wid: &Wid, alias: &str) {
    let _ = fs::write(path, format!("{}\n{}\n", wid.encode(), alias));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_file_roundtrip() {
        let dir = std::env::temp_dir().join(format!("winw-state-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("node.state");
        let first = load_or_create(&path, Some("alpha"));
        let second = load_or_create(&path, None);
        assert_eq!(first.wid, second.wid);
        assert_eq!(second.alias, "alpha");
        let third = load_or_create(&path, Some("beta"));
        assert_eq!(third.alias, "beta");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn broken_state_file_regenerates() {
        let dir = std::env::temp_dir().join(format!("winw-state-test2-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("node.state");
        fs::write(&path, "????????\nbroken\n").unwrap();
        let state = load_or_create(&path, None);
        assert_eq!(state.wid.encode().len(), 8);
        let _ = fs::remove_dir_all(&dir);
    }
}
