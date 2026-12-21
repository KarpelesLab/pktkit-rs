//! `pktkit`: build and run a virtual network topology from a spec file.
//!
//! ```text
//! pktkit run [-v] topology.toml     build it and run until killed
//! pktkit check [--strict] topology.toml
//!                                   validate and print the resolved graph
//! pktkit types [TYPE]               list the device/service types, or a type's keys
//! ```
//!
//! The spec format is documented in `docs/spec.md`.

use pktkit::spec::Spec;
use std::process::ExitCode;

const USAGE: &str = "\
usage: pktkit [-v] <command> [args]

commands:
  run <spec.toml>     build the topology and run it until interrupted (Ctrl-C)
  check <spec.toml>   validate the spec and print the resolved graph
  types [TYPE]        list the device and service types, or the keys of one

options:
  -v, --verbose       log each step to stderr
      --strict        `check`: fail on warnings (a secret's file missing or
                      its variable unset, secrets other users can read)
  -h, --help          show this help
  -V, --version       show the version

The spec file format is documented in docs/spec.md
(https://github.com/KarpelesLab/pktkit-rs/blob/master/docs/spec.md).";

/// What the command line asks for.
#[derive(Debug, PartialEq, Eq)]
enum Command {
    Help,
    Version,
    Run { path: String, verbose: bool },
    Check { path: String, strict: bool },
    Types { name: Option<String> },
}

/// Parse the arguments (without the program name). `Err` is a usage error.
fn parse_args(args: impl IntoIterator<Item = String>) -> Result<Command, String> {
    let mut verbose = false;
    let mut strict = false;
    let mut rest: Vec<String> = Vec::new();
    let mut only_positional = false;
    for arg in args {
        if only_positional {
            rest.push(arg);
            continue;
        }
        match arg.as_str() {
            "-v" | "--verbose" => verbose = true,
            "--strict" => strict = true,
            "-h" | "--help" => return Ok(Command::Help),
            "-V" | "--version" => return Ok(Command::Version),
            "--" => only_positional = true,
            a if a.starts_with('-') && a.len() > 1 => {
                return Err(format!("unknown option `{a}`"));
            }
            _ => rest.push(arg),
        }
    }
    let mut rest = rest.into_iter();
    let cmd = rest.next().ok_or("no command given")?;
    let args: Vec<String> = rest.collect();
    if strict && cmd != "check" {
        return Err("`--strict` is an option of `check`".into());
    }
    match (cmd.as_str(), args.as_slice()) {
        ("run", [path]) => Ok(Command::Run {
            path: path.clone(),
            verbose,
        }),
        ("check", [path]) => Ok(Command::Check {
            path: path.clone(),
            strict,
        }),
        ("types", []) => Ok(Command::Types { name: None }),
        ("types", [name]) => Ok(Command::Types {
            name: Some(name.clone()),
        }),
        ("run" | "check", _) => Err(format!("`{cmd}` takes one spec file")),
        ("types", _) => Err("`types` takes at most one type name".into()),
        (other, _) => Err(format!("unknown command `{other}`")),
    }
}

fn main() -> ExitCode {
    let cmd = match parse_args(std::env::args().skip(1)) {
        Ok(c) => c,
        Err(msg) => return usage_error(&msg),
    };
    let result = match cmd {
        Command::Help => {
            println!("{USAGE}");
            Ok(())
        }
        Command::Version => {
            println!("pktkit {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Command::Run { path, verbose } => run(&path, verbose),
        Command::Check { path, strict } => check(&path, strict),
        Command::Types { name: None } => {
            types();
            Ok(())
        }
        Command::Types { name: Some(name) } => type_keys(&name),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("pktkit: error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn usage_error(msg: &str) -> ExitCode {
    eprintln!("pktkit: {msg}\n\n{USAGE}");
    ExitCode::from(2)
}

fn check(path: &str, strict: bool) -> std::io::Result<()> {
    let spec = Spec::from_file(path)?;
    print!("{spec}");
    // Warnings, not errors, by default: a spec is often checked on a
    // machine other than the one that runs it, without its secrets.
    let warnings = spec.warnings();
    for w in &warnings {
        eprintln!("pktkit: warning: {w}");
    }
    if strict && !warnings.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "{path}: {} warning{} (--strict)",
                warnings.len(),
                if warnings.len() == 1 { "" } else { "s" }
            ),
        ));
    }
    println!("{path}: ok");
    Ok(())
}

#[cfg(not(target_family = "wasm"))]
fn run(path: &str, verbose: bool) -> std::io::Result<()> {
    let spec = Spec::from_file(path)?;
    let mut log = |line: &str| {
        if verbose || line.starts_with("warning: ") {
            eprintln!("pktkit: {line}");
        }
    };
    let topology = spec
        .build_with_log(&mut log)
        .map_err(|e| std::io::Error::new(e.kind(), format!("{path}:{e}")))?;
    let devices = spec.device_names().count();
    let services = spec.service_names().count();
    eprintln!(
        "pktkit: running {devices} device{} and {services} service{} from {path}; Ctrl-C to stop",
        if devices == 1 { "" } else { "s" },
        if services == 1 { "" } else { "s" },
    );
    // Everything runs on the devices' own threads. Nothing here needs to
    // happen on shutdown that the OS does not do when the process dies:
    // captures are written unbuffered and sockets close with the process,
    // so the default SIGINT/SIGTERM behaviour is the right one.
    let _topology = topology;
    loop {
        std::thread::park();
    }
}

#[cfg(target_family = "wasm")]
fn run(_: &str, _: bool) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "`run` needs host sockets and threads; on wasm only `check` is available",
    ))
}

fn types() {
    // Grouped here rather than relying on registry order: types gated by
    // different features are registered wherever their feature block sits.
    let all: Vec<_> = pktkit::spec::type_summaries().collect();
    for section in ["device", "service"] {
        println!("{section} types:");
        for (_, name, summary) in all.iter().filter(|(s, _, _)| *s == section) {
            println!("  {name:12} {summary}");
        }
    }
    println!("\n`pktkit types <TYPE>` lists a type's keys.");
}

fn type_keys(name: &str) -> std::io::Result<()> {
    let keys = pktkit::spec::type_keys(name).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("unknown type `{name}` (see `pktkit types`)"),
        )
    })?;
    println!("{name}:");
    println!("  {:20} required  name of this device or service", "name");
    println!("  {:20} required  \"{name}\"", "type");
    for (key, required, help) in keys {
        let req = if required { "required" } else { "optional" };
        println!("  {key:20} {req}  {help}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Command, String> {
        parse_args(args.iter().map(|s| s.to_string()))
    }

    #[test]
    fn arguments() {
        assert_eq!(parse(&["--help"]), Ok(Command::Help));
        assert_eq!(parse(&["run", "-h"]), Ok(Command::Help));
        assert_eq!(parse(&["-V"]), Ok(Command::Version));
        assert_eq!(
            parse(&["-v", "run", "a.toml"]),
            Ok(Command::Run {
                path: "a.toml".into(),
                verbose: true
            })
        );
        assert_eq!(
            parse(&["run", "a.toml", "--verbose"]),
            Ok(Command::Run {
                path: "a.toml".into(),
                verbose: true
            })
        );
        assert_eq!(
            parse(&["check", "--", "-odd.toml"]),
            Ok(Command::Check {
                path: "-odd.toml".into(),
                strict: false
            })
        );
        assert_eq!(
            parse(&["check", "--strict", "a.toml"]),
            Ok(Command::Check {
                path: "a.toml".into(),
                strict: true
            })
        );
        assert!(
            parse(&["--strict", "run", "a.toml"])
                .unwrap_err()
                .contains("of `check`")
        );
        assert_eq!(parse(&["types"]), Ok(Command::Types { name: None }));
        assert!(parse(&[]).unwrap_err().contains("no command"));
        assert!(parse(&["run"]).unwrap_err().contains("takes one spec file"));
        assert!(parse(&["check", "a", "b"]).is_err());
        assert!(parse(&["-x"]).unwrap_err().contains("unknown option `-x`"));
        assert!(parse(&["frob"]).unwrap_err().contains("unknown command"));
    }

    /// Every shipped example checks, from the binary's own entry point.
    #[test]
    fn examples_check() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/examples/topology");
        let mut n = 0;
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_some_and(|e| e == "toml") {
                check(path.to_str().unwrap(), false).unwrap_or_else(|e| panic!("{e}"));
                n += 1;
            }
        }
        assert!(n >= 4, "found {n} examples");
        assert!(check("/nonexistent/spec.toml", false).is_err());
    }

    #[test]
    fn type_listing() {
        assert!(type_keys("wg").is_ok());
        assert!(type_keys("nope").is_err());
        let keys = pktkit::spec::type_keys("wg").unwrap();
        assert!(
            keys.iter()
                .any(|(k, req, _)| k == "peer.public_key" && *req)
        );
    }
}
