//! The site's command reference must name every command, option, and
//! capability that `keel` prints in its usage text.

const PAGE: &str = include_str!("../../../../site/src/pages-static/reference.md");

#[test]
fn the_command_reference_names_every_option_and_capability() {
    let help = keel_cli::help();
    let mut missing = Vec::new();
    for word in help.split(|c: char| c.is_whitespace() || "[]|".contains(c)) {
        let token = word.trim_end_matches("...");
        let option = token.starts_with("--") && token.len() > 2;
        let capability = token.contains(':') && !token.ends_with(':');
        if (option || capability) && !PAGE.contains(token) {
            missing.push(token.to_owned());
        }
    }
    let commands = help
        .lines()
        .filter_map(|line| line.trim().strip_prefix("keel "))
        .filter_map(|rest| rest.split_whitespace().next())
        .map(|command| format!("### keel {command}"));
    for heading in commands {
        if !PAGE.lines().any(|line| line.starts_with(&heading)) {
            missing.push(heading);
        }
    }
    missing.sort();
    missing.dedup();
    assert!(
        missing.is_empty(),
        "site/src/pages-static/reference.md does not mention: {missing:?}"
    );
}
