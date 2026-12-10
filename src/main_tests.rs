use super::*;
use crate::test_support::TestDirectory;

fn parse_options(args: &[&str]) -> Result<StartupAction, String> {
    parse_arguments(args.iter().map(|arg| (*arg).to_owned()))
}

#[test]
fn omitted_options_preserve_platform_default() {
    let expected = if cfg!(unix) {
        "/etc/MilterAgent.conf"
    } else {
        "MilterAgent.conf"
    };
    assert_eq!(
        parse_options(&[]).unwrap(),
        StartupAction::Run(PathBuf::from(expected))
    );
}

#[test]
fn systemdir_uses_fixed_filename_with_or_without_trailing_separator() {
    let dir = TestDirectory::new();
    let expected = dir.write("MilterAgent.conf", "Listen 127.0.0.1:0\n");
    for suffix in ["", "/"] {
        let option = format!("--systemdir={}{suffix}", dir.path().display());
        assert_eq!(
            parse_options(&[&option]).unwrap(),
            StartupAction::Run(expected.clone())
        );
        validate_config_file(&expected).unwrap();
    }
}

#[test]
fn direct_file_option_preserves_arbitrary_and_relative_filenames() {
    for path in ["custom.conf", "../custom.conf"] {
        assert_eq!(
            parse_options(&["-f", path]).unwrap(),
            StartupAction::Run(PathBuf::from(path))
        );
    }
    let dir = TestDirectory::new();
    let file = dir.write("custom.conf", "");
    assert_eq!(
        parse_options(&["-f", file.to_str().unwrap()]).unwrap(),
        StartupAction::Run(file)
    );
}

#[test]
fn rejects_empty_relative_missing_and_non_directory_systemdir() {
    let dir = TestDirectory::new();
    let file = dir.write("not-a-directory", "");
    let missing = dir.path().join("missing");
    for (option, reason) in [
        ("--systemdir=".to_owned(), "non-empty absolute path"),
        ("--systemdir=relative".to_owned(), "absolute path"),
        (
            format!("--systemdir={}", missing.display()),
            "cannot access",
        ),
        (format!("--systemdir={}", file.display()), "not a directory"),
    ] {
        let error = parse_options(&[&option]).unwrap_err();
        assert!(error.contains(reason), "{error}");
    }
}

#[test]
fn rejects_missing_config_or_directory_instead_of_fixed_filename() {
    let dir = TestDirectory::new();
    let option = format!("--systemdir={}", dir.path().display());
    let StartupAction::Run(path) = parse_options(&[&option]).unwrap() else {
        panic!("expected configuration path");
    };
    let error = validate_config_file(&path).unwrap_err();
    assert!(
        error.contains("cannot access configuration file"),
        "{error}"
    );
    assert!(error.contains("MilterAgent.conf"), "{error}");
    std::fs::create_dir(&path).unwrap();
    assert!(
        validate_config_file(&path)
            .unwrap_err()
            .contains("not a file")
    );
}

#[test]
fn rejects_conflicting_options_in_either_order_and_unknown_arguments() {
    for args in [
        vec!["-f", "custom.conf", "--systemdir=/etc"],
        vec!["--systemdir=/etc", "-f", "custom.conf"],
    ] {
        assert!(
            parse_options(&args)
                .unwrap_err()
                .contains("cannot be used together")
        );
    }
    for args in [
        vec!["--unknown"],
        vec!["unexpected.conf"],
        vec!["--systemdir", "/etc"],
        vec!["--help", "--unknown"],
    ] {
        assert!(
            parse_options(&args)
                .unwrap_err()
                .contains("unknown argument")
        );
    }
    for args in [vec!["-f"], vec!["-f", ""], vec!["-f", "--help"]] {
        assert!(parse_options(&args).unwrap_err().contains("-f requires"));
    }
}

#[test]
fn help_does_not_require_access_to_configuration() {
    let dir = TestDirectory::new();
    let missing = dir.path().join("missing");
    let option = format!("--systemdir={}", missing.display());
    for args in [
        vec!["--help"],
        vec![&option, "--help"],
        vec!["--help", "-f", missing.to_str().unwrap()],
    ] {
        assert_eq!(parse_options(&args).unwrap(), StartupAction::Help);
    }
}
