use std::process::{Command, Output};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_SHIEP-Pipeline"))
        .args(["--server", "127.0.0.1", "--username", "test"])
        .args(args)
        .env_remove("SHIEP_PIPELINE_PASSWORD")
        .env("NO_COLOR", "1")
        .output()
        .unwrap()
}

#[test]
fn quiet_hides_startup_and_preserves_config_errors() {
    for (args, show_banner) in [
        (&[][..], true),
        (&["-q"][..], false),
        (&["--quiet"][..], false),
    ] {
        let output = run(args);
        assert_eq!(output.status.code(), Some(2));
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert_eq!(stderr.contains("[APP]"), show_banner);
        assert!(stderr.contains("[CLI] ERROR:"));
        assert!(stderr.contains("password is required"));
    }
}

#[cfg(debug_assertions)]
#[test]
fn quiet_conflicts_with_debug() {
    let output = run(&["--debug", "-q"]);
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("cannot be used with"));
    assert!(stderr.contains("--debug") && stderr.contains("--quiet"));
}
