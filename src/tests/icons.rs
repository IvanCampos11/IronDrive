//! Icons come from a subset of Material Symbols (scripts/fetch-fonts.sh).
//! A name missing from the subset renders as its text, in icon size.

use std::collections::BTreeSet;
use std::path::Path;

fn subset() -> BTreeSet<String> {
    let script = std::fs::read_to_string("scripts/fetch-fonts.sh").unwrap();
    let start = script.find("ICONS=(").expect("ICONS list") + "ICONS=(".len();
    let end = start + script[start..].find(')').expect("end of ICONS");
    script[start..end]
        .split_whitespace()
        .map(str::to_string)
        .collect()
}

/// Literal names inside `<span class="ms ...">name</span>`.
fn used_in(text: &str, out: &mut BTreeSet<String>) {
    let mut rest = text;
    while let Some(i) = rest.find("class=\"ms") {
        rest = &rest[i..];
        let Some(gt) = rest.find('>') else { break };
        let after = &rest[gt + 1..];
        let name = after.split('<').next().unwrap_or_default().trim();
        if !name.is_empty()
            && name
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        {
            out.insert(name.to_string());
        }
        rest = after;
    }
}

fn walk(dir: &Path, out: &mut BTreeSet<String>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            walk(&path, out);
        } else if path.extension().is_some_and(|e| e == "tera") {
            used_in(&std::fs::read_to_string(&path).unwrap(), out);
        }
    }
}

#[test]
fn template_icons_are_in_the_font_subset() {
    let mut used = BTreeSet::new();
    walk(Path::new("templates"), &mut used);
    let subset = subset();
    let missing: Vec<_> = used.difference(&subset).collect();
    assert!(
        missing.is_empty(),
        "icons missing from ICONS in scripts/fetch-fonts.sh (add them and re-run it): {missing:?}"
    );
}
