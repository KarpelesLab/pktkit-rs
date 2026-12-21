//! Topology spec files: describe a virtual network in TOML, then build and
//! run it.
//!
//! ```toml
//! [[device]]
//! name = "inet"
//! type = "slirp"          # NAT onto the host's sockets
//! address = "10.0.2.2/24"
//!
//! [[device]]
//! name = "client"
//! type = "vclient"        # a virtual host with its own TCP/IP stack
//! address = "10.0.2.15/24"
//! connect = "inet"
//!
//! [[service]]
//! name = "web"
//! type = "tcp-forward"    # host 127.0.0.1:8080 -> client -> slirp -> host 127.0.0.1:8000
//! listen = "127.0.0.1:8080"
//! via = "client"
//! target = "127.0.0.1:8000"
//! ```
//!
//! [`Spec::parse`] (or [`Spec::from_file`]) checks the whole file before
//! anything is built: unknown keys (with a "did you mean"), values of the
//! wrong kind, references to devices that do not exist, and links between
//! layers that cannot meet are all errors carrying the line and column at
//! fault. An L3 device that
//! connects to an L2 one gets an `l2adapter` in between implicitly.
//!
//! `Spec::build` then builds the devices (dependencies first), wires the
//! links and starts the services, returning a `Topology` that owns it
//! all. Printing a [`Spec`] shows the resolved graph, as `pktkit check`
//! does.
//!
//! Passwords and keys may be given inline, or as `{ file = "path" }` or
//! `{ env = "VAR" }`, read only when the topology is built (relative paths
//! against the spec file's directory, or [`Spec::set_dir`]); nothing prints
//! their values. [`Spec::warnings`] reports secrets that cannot be read yet
//! and, on unix, secrets that other users can read.
//!
//! The format, every type and its keys are documented in `docs/spec.md`;
//! how to add a type is at the top of `src/spec/types/mod.rs`.

// The framework's helpers are each used by some type; with only some of
// the type features enabled, the rest would warn as dead code. `cli`
// enables them all, and is what lint runs check.
#[cfg(not(target_family = "wasm"))]
#[cfg_attr(not(feature = "cli"), allow(dead_code))]
mod build;
mod model;
#[cfg_attr(not(feature = "cli"), allow(dead_code))]
mod schema;
#[cfg_attr(not(feature = "cli"), allow(dead_code))]
mod secret;
pub mod toml;
#[cfg_attr(not(feature = "cli"), allow(dead_code))]
mod types;

#[cfg(not(target_family = "wasm"))]
pub use build::Topology;
pub use model::Spec;
pub use schema::Class;

/// One line per type this build supports: `(section, name, summary)`, for
/// `pktkit types`.
pub fn type_summaries() -> impl Iterator<Item = (&'static str, &'static str, &'static str)> {
    types::REGISTRY.iter().map(|t| {
        let section = match t.section {
            types::Section::Device => "device",
            types::Section::Service => "service",
        };
        (section, t.name, t.summary)
    })
}

/// The keys of type `name` as `(key, required, help)`, keys of nested
/// tables as `outer.inner`. `None` for a type this build lacks.
pub fn type_keys(name: &str) -> Option<Vec<(String, bool, String)>> {
    fn walk(prefix: &str, fields: &'static [schema::Field], out: &mut Vec<(String, bool, String)>) {
        for f in fields {
            let key = format!("{prefix}{}", f.name);
            let mut help = f.help.to_string();
            if matches!(f.kind, schema::Kind::Secret | schema::Kind::SecretKey) {
                help.push_str("; secret: inline, { file = \"...\" } or { env = \"...\" }");
            }
            out.push((key.clone(), f.required, help));
            if let schema::Kind::Table(inner) | schema::Kind::Tables(inner) = f.kind {
                walk(&format!("{key}."), inner, out);
            }
        }
    }
    let t = types::REGISTRY.iter().find(|t| t.name == name)?;
    let mut out = Vec::new();
    walk("", t.fields, &mut out);
    Some(out)
}

#[cfg(test)]
mod tests;
