//! Every metric name is one that a Prometheus parser accepts.
//!
//! All metrics go out as one text. A name that starts with a digit makes the parser refuse the whole
//! text, not only that metric. `ts_metrics` allows such a name, as Go does.

use crate::{Args, BoxResult};

/// The functions that register a metric. The name is their first argument.
const CONSTRUCTORS: &[&str] = &["new_counter(", "new_gauge(", "new_counter_with_reason("];

/// The registry itself, whose tests use bad names on purpose.
const REGISTRY: &str = "ts_metrics/src/lib.rs";

/// Check the names in all Rust sources.
pub fn run(_args: &Args) -> BoxResult<()> {
    let mut found = 0;
    let mut bad = Vec::new();
    for entry in
        globwalk::GlobWalkerBuilder::from_patterns(".", &["**/*.rs", "!target/**"]).build()?
    {
        let entry = entry?;
        if entry.path().ends_with(REGISTRY) || entry.path().ends_with(file!()) {
            continue;
        }
        let source = std::fs::read_to_string(entry.path())?;
        for name in names(&source) {
            found += 1;
            if !is_valid(name) {
                bad.push(format!("{}: {name:?}", entry.path().display()));
            }
        }
    }
    if found == 0 {
        return Err("found no metric at all, so this check looks for the wrong thing".into());
    }
    if !bad.is_empty() {
        return Err(format!("not a valid Prometheus name: {}", bad.join(", ")).into());
    }
    Ok(())
}

/// The names that `source` registers as a string literal.
fn names(source: &str) -> impl Iterator<Item = &str> {
    CONSTRUCTORS.iter().flat_map(move |constructor| {
        source.split(constructor).skip(1).filter_map(|arguments| {
            let literal = arguments.trim_start();
            // A raw string, with or without `#`.
            let literal = literal
                .strip_prefix('r')
                .map_or(literal, |raw| raw.trim_start_matches('#'));
            let (name, _) = literal.strip_prefix('"')?.split_once('"')?;
            Some(name)
        })
    })
}

/// `[a-zA-Z_:][a-zA-Z0-9_:]*`, from the Prometheus data model.
fn is_valid(name: &str) -> bool {
    let word = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == ':';
    name.chars().all(word) && name.starts_with(|c: char| !c.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_names_and_tells_bad_ones() {
        let source = r###"
            Metric::new_gauge("a_1").set(1);
            new_counter(
                "4b",
            );
            Metric::new_counter_with_reason("c-d", "4_is_fine_here");
            Metric::new_counter(name);
            Metric::new_counter(reason);
            Metric::new_gauge(r"5e");
            Metric::new_gauge(r"f_1");
            Metric::new_gauge(r#"6g"#);
        "###;
        let mut all: Vec<_> = names(source).map(|name| (name, is_valid(name))).collect();
        all.sort_unstable();
        assert_eq!(
            all,
            [
                ("4b", false),
                ("5e", false),
                ("6g", false),
                ("a_1", true),
                ("c-d", false),
                ("f_1", true),
            ]
        );
        assert!(!is_valid(""));
    }
}
