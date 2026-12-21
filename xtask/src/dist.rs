//! `xtask dist --target <triple> --out <dir>`: a release core for `<triple>` with the Tailscale
//! library it pins, both put in `<dir>` with `dist.json` naming them and what they were built
//! from. A host takes the manifest only from a run that succeeded: once the old one is removed,
//! a run that fails before the new one is renamed into place leaves none.

mod environment;
mod inputs;

use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const MANIFEST: &str = "dist.json";
const USAGE: &str = "usage: xtask dist --target <triple> --out <dir> \
     [--macos-info-plist <file>] [--remap <dir>=<name>]...";

#[derive(Debug)]
struct Options {
    target: String,
    out: PathBuf,
    plist: Option<PathBuf>,
    remaps: Vec<(PathBuf, String)>,
}

#[derive(Debug)]
struct Built {
    core: PathBuf,
    library: PathBuf,
    /// The hash the core was built to demand of the library.
    pin: Option<String>,
    version: String,
    inputs: inputs::Inputs,
}

/// `--out` belongs to this run: the manifest goes first and comes back last, so it never
/// describes files a failed run left behind.
pub fn run(args: Vec<String>) -> Result<(), String> {
    let options = parse(args)?;
    let manifest = options.out.join(MANIFEST);
    fs::create_dir_all(&options.out).map_err(at(&options.out))?;
    absent(fs::remove_file(&manifest)).map_err(at(&manifest))?;
    publish(&options, &build(&options)?)
}

fn at(path: &Path) -> impl FnOnce(io::Error) -> String {
    let path = path.display().to_string();
    move |err| format!("{path}: {err}")
}

fn parse(args: Vec<String>) -> Result<Options, String> {
    let absolute =
        |path: String| std::path::absolute(&path).map_err(|err| format!("{path}: {err}"));
    let (mut target, mut out, mut plist, mut remaps) = (None, None, None, Vec::new());
    let mut args = args.into_iter();
    while let Some(flag) = args.next() {
        let value = args.next().ok_or(USAGE)?;
        match flag.as_str() {
            "--target" => target = Some(value),
            "--out" => out = Some(absolute(value)?),
            "--macos-info-plist" => plist = Some(absolute(value)?),
            "--remap" => {
                let (directory, name) = value.rsplit_once('=').ok_or(USAGE)?;
                // C compilers take their flags split on whitespace, which no quoting undoes, and
                // encoded rustflags are split at U+001F.
                if name.contains(char::is_whitespace) || value.contains('\x1f') {
                    return Err(format!(
                        "--remap {value:?}: the name has whitespace, or U+001F"
                    ));
                }
                remaps.push((absolute(directory.to_string())?, name.to_string()));
            }
            _ => return Err(USAGE.to_string()),
        }
    }
    Ok(Options {
        target: target.ok_or(USAGE)?,
        out: out.ok_or(USAGE)?,
        plist,
        remaps,
    })
}

fn android(target: &str) -> bool {
    target.contains("-android")
}

fn build(options: &Options) -> Result<Built, String> {
    let xtask = Path::new(env!("CARGO_MANIFEST_DIR"));
    let workspace = xtask.parent().ok_or("xtask has no workspace")?;
    let deployment =
        environment::deployment_target(&options.target, |name| std::env::var(name).ok());
    let deployment = deployment.as_deref();
    let metadata = metadata(workspace, &options.target, deployment)?;
    let request = environment::Request {
        workspace,
        target: &options.target,
        remaps: &options.remaps,
        build_dirs: &metadata.build_dirs,
        plist: options.plist.as_deref(),
    };
    let toolchain = environment::Toolchain::of(workspace, deployment)?;
    let changes = environment::release(&request, &toolchain, |name| std::env::var(name).ok())?;

    let package = if android(&options.target) {
        "android"
    } else {
        "desktop"
    };
    let mut cargo = build_command(workspace, &options.target, package, &changes, deployment);
    if let Some(sdk) = macos_sdk(&options.target)? {
        cargo.env("SDKROOT", sdk);
    }
    let output = cargo
        .stderr(Stdio::inherit())
        .stdout(Stdio::piped())
        .output()
        .map_err(|err| format!("cargo build: {err}"))?;
    if !output.status.success() {
        return Err("the release build failed".to_string());
    }
    let manifest = workspace.join("bins").join(package).join("Cargo.toml");
    let artifacts = artifacts(&String::from_utf8_lossy(&output.stdout), &manifest)?;

    // A binary's dep-info names every local source and every path a build script watches.
    let this = std::env::current_exe().map_err(|err| format!("xtask's own path: {err}"))?;
    let mut listed = Vec::new();
    for artifact in [&artifacts.core, &this] {
        let path = artifact.with_extension("d");
        let text = fs::read_to_string(&path).map_err(|err| format!("{}: {err}", path.display()))?;
        listed.extend(inputs::dep_info(&text).map_err(|err| format!("{}: {err}", path.display()))?);
    }
    let cargo_home = environment::cargo_home(|name| std::env::var(name).ok());
    let inputs = watched(workspace, &metadata, listed, cargo_home.as_deref())
        .map_err(|err| format!("collecting inputs: {err}"))?;
    Ok(Built {
        core: artifacts.core,
        library: artifacts.library,
        pin: artifacts.pin,
        version: artifacts.version,
        inputs,
    })
}

fn build_command(
    workspace: &Path,
    target: &str,
    package: &str,
    changes: &[(String, OsString)],
    deployment: Option<&str>,
) -> Command {
    let mut cargo = Command::new(env!("CARGO"));
    environment::pin_deployment_target(&mut cargo, deployment)
        .current_dir(workspace)
        .args(["build", "--release", "--locked", "--target", target])
        .args(["-p", &format!("concord-{package}")])
        .arg("--message-format=json-render-diagnostics")
        .envs(changes.iter().map(|(name, value)| (name, value)));
    cargo
}

/// Xcode's build phases put the toolchain's clang, which has no default SDK, ahead of
/// `/usr/bin/clang` on PATH, and Flutter's hook runner drops `SDKROOT`.
fn macos_sdk(target: &str) -> Result<Option<OsString>, String> {
    let wanted = target.ends_with("-apple-darwin") && cfg!(target_os = "macos");
    if !wanted || std::env::var_os("SDKROOT").is_some() {
        return Ok(None);
    }
    let output = Command::new("xcrun")
        .args(["--sdk", "macosx", "--show-sdk-path"])
        .output()
        .map_err(|err| format!("xcrun: {err}"))?;
    if !output.status.success() {
        return Err("xcrun found no macOS SDK".to_string());
    }
    Ok(Some(String::from_utf8_lossy(&output.stdout).trim().into()))
}

#[derive(Debug)]
struct Artifacts {
    core: PathBuf,
    library: PathBuf,
    pin: Option<String>,
    version: String,
}

fn artifacts(messages: &str, manifest: &Path) -> Result<Artifacts, String> {
    let (mut core, mut library) = (None, None);
    for line in messages.lines() {
        let Ok(message) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        let text = |value: &Value| value.as_str().unwrap_or_default().to_string();
        let id = text(&message["package_id"]);
        match message["reason"].as_str() {
            Some("compiler-artifact")
                if message["target"]["name"] == "concord"
                    && Path::new(&text(&message["manifest_path"])) == manifest =>
            {
                // The Android package is also an rlib; the host loads the shared object.
                let path = message["executable"].as_str().or_else(|| {
                    let files = message["filenames"].as_array()?;
                    files
                        .iter()
                        .filter_map(Value::as_str)
                        .find(|file| file.ends_with(".so"))
                });
                if let Some(path) = path {
                    let version = id.rsplit(['#', '@']).next().unwrap_or_default();
                    core = Some((PathBuf::from(path), version.to_string()));
                }
            }
            Some("build-script-executed") if id.contains("#concord-tsnet@") => {
                let value = |name: &str| {
                    let pairs = message["env"].as_array()?;
                    let found = pairs.iter().find(|pair| pair[0] == name)?;
                    found[1].as_str().map(str::to_string)
                };
                if let Some(file) = value("CONCORD_TSNET_LIBRARY") {
                    let path = Path::new(&text(&message["out_dir"])).join(file);
                    library = Some((path, value("CONCORD_TSNET_SHA256")));
                }
            }
            _ => {}
        }
    }
    let (core, version) = core.ok_or("cargo reported no core")?;
    let (library, pin) = library.ok_or("cargo reported no Tailscale library")?;
    let pin = pin.ok_or("the Tailscale build script reported no pin")?;
    Ok(Artifacts {
        core,
        library,
        pin: Some(pin).filter(|pin| !pin.is_empty()),
        version,
    })
}

/// What dep-info lists, with what cargo reads besides: its configuration and the manifests of
/// local packages, whose features and dependencies change the build; `collect` decides which
/// lie outside the workspace.
fn watched(
    workspace: &Path,
    metadata: &Metadata,
    mut listed: Vec<PathBuf>,
    cargo_home: Option<&Path>,
) -> io::Result<inputs::Inputs> {
    listed.extend(cargo_configs(workspace, cargo_home));
    listed.extend(metadata.local_manifests.iter().cloned());
    inputs::collect(workspace, &metadata.build_dirs, &listed)
}

/// Every place cargo reads configuration from for a build run in `workspace`.
fn cargo_configs(workspace: &Path, cargo_home: Option<&Path>) -> Vec<PathBuf> {
    workspace
        .ancestors()
        .map(|dir| dir.join(".cargo"))
        .chain(cargo_home.map(Path::to_path_buf))
        .flat_map(|dir| [dir.join("config.toml"), dir.join("config")])
        .collect()
}

struct Metadata {
    /// Where cargo writes, which a workspace walk must not take for sources.
    build_dirs: Vec<PathBuf>,
    local_manifests: Vec<PathBuf>,
}

/// Resolved for `target` alone, so a host that fetched only that target's dependencies can
/// run it offline.
fn metadata_command(workspace: &Path, target: &str, deployment: Option<&str>) -> Command {
    let mut cargo = Command::new(env!("CARGO"));
    environment::pin_deployment_target(&mut cargo, deployment)
        .current_dir(workspace)
        .args(["metadata", "--format-version", "1", "--locked"])
        .args(["--filter-platform", target]);
    cargo
}

fn metadata(workspace: &Path, target: &str, deployment: Option<&str>) -> Result<Metadata, String> {
    let output = metadata_command(workspace, target, deployment)
        .stderr(Stdio::inherit())
        .stdout(Stdio::piped())
        .output()
        .map_err(|err| format!("cargo metadata: {err}"))?;
    if !output.status.success() {
        return Err("cargo metadata failed".to_string());
    }
    let metadata: Value =
        serde_json::from_slice(&output.stdout).map_err(|err| format!("cargo metadata: {err}"))?;
    Ok(read_metadata(&metadata))
}

fn read_metadata(metadata: &Value) -> Metadata {
    let path = |value: &Value| value.as_str().map(PathBuf::from);
    let mut build_dirs: Vec<PathBuf> = ["target_directory", "build_directory"]
        .iter()
        .filter_map(|key| path(&metadata[key]))
        .collect();
    build_dirs.dedup();
    let local_manifests = metadata["packages"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|package| package["source"].is_null())
        .filter_map(|package| path(&package["manifest_path"]))
        .collect();
    Metadata {
        build_dirs,
        local_manifests,
    }
}

fn publish(options: &Options, built: &Built) -> Result<(), String> {
    let out = &options.out;
    let manifest = out.join(MANIFEST);
    let staging = out.join(".staging");
    absent(fs::remove_dir_all(&staging)).map_err(at(&staging))?;
    fs::create_dir_all(&staging).map_err(at(&staging))?;
    let stage = |source: &Path| {
        let name = source.file_name().ok_or("an artifact without a name")?;
        let staged = staging.join(name);
        fs::copy(source, &staged).map_err(at(source))?;
        let bytes = fs::read(&staged).map_err(at(&staged))?;
        let hash: String = Sha256::digest(&bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        Ok::<_, String>((name.to_os_string(), bytes, hash))
    };
    let core = stage(&built.core)?;
    let library = stage(&built.library)?;
    match (android(&options.target), &built.pin) {
        (true, Some(_)) => return Err("an Android build pins no library".to_string()),
        (false, None) => return Err("the core does not pin the Tailscale library".to_string()),
        (false, Some(pin)) if *pin != library.2 => {
            return Err(format!(
                "the core pins {pin}, not the library's {}",
                library.2
            ));
        }
        _ => {}
    }
    for (name, bytes, _) in [&core, &library] {
        let destination = out.join(name);
        let staged = staging.join(name);
        // An unchanged file keeps its modification time, so the host sees nothing new.
        if published(&destination, &staged, bytes) {
            continue;
        }
        fs::rename(&staged, &destination).map_err(at(&destination))?;
    }

    let name = |name: &OsStr| name.to_string_lossy().into_owned();
    let content = json!({
        "schema": 1,
        "target": options.target,
        "version": built.version,
        "core": { "file": name(&core.0), "sha256": core.2 },
        "tsnet": {
            "file": name(&library.0),
            "sha256": library.2,
            "pinned": built.pin.is_some(),
        },
        "inputs": {
            "files": listed(&built.inputs.files)?,
            "directories": listed(&built.inputs.directories)?,
        },
    });
    let partial = staging.join(MANIFEST);
    fs::write(&partial, format!("{content:#}\n")).map_err(at(&partial))?;
    fs::rename(&partial, &manifest).map_err(at(&manifest))?;
    // The next run clears what is left, so a failure here does not undo the manifest.
    let _ = fs::remove_dir_all(&staging);
    println!("{}", manifest.display());
    Ok(())
}

/// What is there already is the staged file: a regular file, not a link to one, with its bytes
/// and, on Unix, its permissions: an archive that dropped the execute bit gave back a core that
/// does not start.
fn published(destination: &Path, staged: &Path, bytes: &[u8]) -> bool {
    let (Ok(found), Ok(wanted)) = (fs::symlink_metadata(destination), fs::metadata(staged)) else {
        return false;
    };
    found.file_type().is_file()
        && same_permissions(&found, &wanted)
        && fs::read(destination).is_ok_and(|read| read == bytes)
}

#[cfg(unix)]
fn same_permissions(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    a.permissions().mode() == b.permissions().mode()
}

#[cfg(not(unix))]
fn same_permissions(_: &fs::Metadata, _: &fs::Metadata) -> bool {
    true
}

fn listed(paths: &BTreeSet<PathBuf>) -> Result<Vec<&str>, String> {
    paths
        .iter()
        .map(|path| {
            path.to_str()
                .ok_or_else(|| format!("{} is not UTF-8", path.display()))
        })
        .collect()
}

fn absent(result: io::Result<()>) -> io::Result<()> {
    match result {
        Err(err) if err.kind() != io::ErrorKind::NotFound => Err(err),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OTHER_PIN: &str = "d2fc4bcc4b1b24ee4ad6b4a35ac1e4d9d3d6a4b4a0a8b7a9c0fbd6b0a9c0a111";

    fn options(out: &Path, target: &str) -> Options {
        Options {
            target: target.to_string(),
            out: out.to_path_buf(),
            plist: None,
            remaps: Vec::new(),
        }
    }

    fn built(dir: &Path, pin: Option<String>) -> Built {
        fs::write(dir.join("concord"), "core").unwrap();
        fs::write(dir.join("libconcord_tsnet.so"), "library").unwrap();
        let mut inputs = inputs::Inputs::default();
        inputs.files.insert(dir.join("main.rs"));
        inputs.directories.insert(dir.to_path_buf());
        Built {
            core: dir.join("concord"),
            library: dir.join("libconcord_tsnet.so"),
            pin,
            version: "0.1.0".to_string(),
            inputs,
        }
    }

    fn hash(bytes: &str) -> String {
        Sha256::digest(bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    fn manifest(out: &Path) -> Value {
        serde_json::from_slice(&fs::read(out.join(MANIFEST)).unwrap()).unwrap()
    }

    #[test]
    fn the_manifest_describes_what_was_put_beside_it() {
        let temp = tempfile::tempdir().unwrap();
        let out = temp.path().join("out");
        fs::create_dir_all(&out).unwrap();
        let options = options(&out, "x86_64-unknown-linux-gnu");
        let run = || publish(&options, &built(temp.path(), Some(hash("library"))));
        run().unwrap();
        let found = manifest(&out);
        assert_eq!(found["schema"], 1);
        assert_eq!(found["target"], "x86_64-unknown-linux-gnu");
        assert_eq!(found["version"], "0.1.0");
        assert_eq!(
            found["core"],
            json!({ "file": "concord", "sha256": hash("core") })
        );
        assert_eq!(found["tsnet"]["sha256"], hash("library"));
        assert_eq!(found["tsnet"]["pinned"], true);
        assert_eq!(
            found["inputs"]["directories"],
            json!([temp.path().to_str().unwrap()])
        );
        assert_eq!(fs::read(out.join("concord")).unwrap(), b"core");
        assert!(!out.join(".staging").exists());

        let first = fs::metadata(out.join("concord"))
            .unwrap()
            .modified()
            .unwrap();
        run().unwrap();
        let second = fs::metadata(out.join("concord"))
            .unwrap()
            .modified()
            .unwrap();
        assert_eq!(first, second, "an unchanged core is left alone");
    }

    #[cfg(unix)]
    #[test]
    fn a_published_file_is_kept_only_if_it_is_the_staged_one() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let out = temp.path().join("out");
        fs::create_dir_all(&out).unwrap();
        let options = options(&out, "x86_64-unknown-linux-gnu");
        let pin = Some(hash("library"));
        let made = built(temp.path(), pin.clone());
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        let set = |path: &Path, bits| {
            fs::set_permissions(path, fs::Permissions::from_mode(bits)).unwrap();
        };
        set(&made.core, 0o755);
        publish(&options, &made).unwrap();
        assert_eq!(mode(&out.join("concord")), 0o755);

        // The same bytes that an archive gave back without the execute bit.
        set(&out.join("concord"), 0o644);
        publish(&options, &made).unwrap();
        assert_eq!(mode(&out.join("concord")), 0o755);

        // The same bytes behind a link.
        fs::remove_file(out.join("concord")).unwrap();
        std::os::unix::fs::symlink(&made.core, out.join("concord")).unwrap();
        publish(&options, &made).unwrap();
        let found = fs::symlink_metadata(out.join("concord")).unwrap();
        assert!(
            found.file_type().is_file(),
            "a link is replaced by the file"
        );

        // What is right is left alone, with its modification time.
        let before = fs::metadata(out.join("concord"))
            .unwrap()
            .modified()
            .unwrap();
        publish(&options, &made).unwrap();
        let after = fs::metadata(out.join("concord"))
            .unwrap()
            .modified()
            .unwrap();
        assert_eq!(before, after);
    }

    #[cfg(windows)]
    const ERROR_PRIVILEGE_NOT_HELD: i32 = 1314;

    #[cfg(windows)]
    #[test]
    fn a_link_to_the_staged_bytes_is_not_a_published_file() {
        let temp = tempfile::tempdir().unwrap();
        let out = temp.path().join("out");
        fs::create_dir_all(&out).unwrap();
        let options = options(&out, "x86_64-unknown-linux-gnu");
        let made = built(temp.path(), Some(hash("library")));
        match std::os::windows::fs::symlink_file(&made.core, out.join("concord")) {
            Ok(()) => {}
            Err(err) if err.raw_os_error() == Some(ERROR_PRIVILEGE_NOT_HELD) => {
                eprintln!(
                    "skipping: symlink_file returned ERROR_PRIVILEGE_NOT_HELD (1314); \
                     run as SYSTEM/Admin or enable Developer Mode"
                );
                return;
            }
            Err(err) => panic!("symlink_file failed unexpectedly: {err}"),
        }
        publish(&options, &made).unwrap();
        let found = fs::symlink_metadata(out.join("concord")).unwrap();
        assert!(
            found.file_type().is_file(),
            "a link is replaced by the file"
        );
    }

    #[test]
    fn a_pin_that_does_not_fit_the_target_is_refused() {
        let temp = tempfile::tempdir().unwrap();
        let out = temp.path().join("out");
        fs::create_dir_all(&out).unwrap();
        let publish_to = |target: &str, pin: Option<String>| {
            publish(&options(&out, target), &built(temp.path(), pin))
        };
        let library = Some(hash("library"));
        publish_to("aarch64-apple-darwin", library.clone()).unwrap();
        publish_to("armv7-linux-androideabi", None).unwrap();
        assert_eq!(manifest(&out)["tsnet"]["pinned"], false);
        for (target, pin) in [
            ("aarch64-apple-darwin", Some(OTHER_PIN.to_string())),
            ("aarch64-apple-darwin", None),
            ("armv7-linux-androideabi", library),
        ] {
            assert!(publish_to(target, pin.clone()).is_err(), "{target} {pin:?}");
        }
    }

    #[test]
    fn a_build_that_fails_leaves_no_manifest() {
        let temp = tempfile::tempdir().unwrap();
        let out = temp.path().join("out");
        fs::create_dir_all(&out).unwrap();
        fs::write(out.join(MANIFEST), "from an earlier run").unwrap();
        let args = ["--target", "not-a-target", "--out"]
            .map(String::from)
            .into_iter()
            .chain([out.display().to_string()])
            .collect();
        assert!(run(args).is_err());
        assert!(!out.join(MANIFEST).exists());
    }

    #[test]
    fn the_core_and_library_are_taken_from_cargo_messages() {
        let message = |value: Value| value.to_string();
        let script = |pin: &str| {
            message(json!({
                "reason": "build-script-executed",
                "package_id": "path+file:///w/crates/tsnet#concord-tsnet@0.1.0",
                "out_dir": "/t/build/tsnet/out",
                "env": [
                    ["CONCORD_TSNET_LIBRARY", "libconcord_tsnet.so"],
                    ["CONCORD_TSNET_SHA256", pin],
                ],
            }))
        };
        let core = message(json!({
            "reason": "compiler-artifact",
            "package_id": "path+file:///w/bins/android#concord-android@0.2.0",
            "manifest_path": "/w/bins/android/Cargo.toml",
            "target": { "name": "concord" },
            "filenames": ["/t/release/libconcord.rlib", "/t/release/libconcord.so"],
            "executable": null,
        }));
        let manifest = Path::new("/w/bins/android/Cargo.toml");
        let found = artifacts(&[script(""), core.clone()].join("\n"), manifest).unwrap();
        assert_eq!(found.core, Path::new("/t/release/libconcord.so"));
        assert_eq!(
            found.library,
            Path::new("/t/build/tsnet/out/libconcord_tsnet.so")
        );
        assert_eq!((found.version.as_str(), found.pin), ("0.2.0", None));
        let pinned = artifacts(&[script("ab12"), core.clone()].join("\n"), manifest).unwrap();
        assert_eq!(pinned.pin.as_deref(), Some("ab12"));
        let silent = json!({
            "reason": "build-script-executed",
            "package_id": "path+file:///w/crates/tsnet#concord-tsnet@0.1.0",
            "out_dir": "/t/build/tsnet/out",
            "env": [["CONCORD_TSNET_LIBRARY", "libconcord_tsnet.so"]],
        });
        assert!(artifacts(&[silent.to_string(), core].join("\n"), manifest).is_err());
        assert!(artifacts("", manifest).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn cargo_configs_from_the_workspace_up_and_in_cargo_home_are_read() {
        let found = cargo_configs(Path::new("/a/b/w"), Some(Path::new("/h/.cargo")));
        let expected = [
            "/a/b/w/.cargo/config.toml",
            "/a/b/w/.cargo/config",
            "/a/b/.cargo/config.toml",
            "/a/b/.cargo/config",
            "/a/.cargo/config.toml",
            "/a/.cargo/config",
            "/.cargo/config.toml",
            "/.cargo/config",
            "/h/.cargo/config.toml",
            "/h/.cargo/config",
        ];
        assert_eq!(found, expected.map(PathBuf::from));
    }

    #[test]
    fn metadata_names_the_build_directories_and_every_local_package() {
        let found = read_metadata(&json!({
            "workspace_root": "/w",
            "target_directory": "/w/target",
            "build_directory": "/w/target",
            "packages": [
                {"source": null, "manifest_path": "/w/crates/a/Cargo.toml"},
                {"source": null, "manifest_path": "/fork/b/Cargo.toml"},
                {
                    "source": "registry+https://github.com/rust-lang/crates.io-index",
                    "manifest_path": "/h/.cargo/registry/src/c/Cargo.toml"
                },
            ],
        }));
        assert_eq!(found.build_dirs, [PathBuf::from("/w/target")]);
        let local = ["/w/crates/a/Cargo.toml", "/fork/b/Cargo.toml"];
        assert_eq!(found.local_manifests, local.map(PathBuf::from));
    }

    #[test]
    fn what_cargo_reads_besides_dep_info_is_watched() {
        let temp = tempfile::tempdir().unwrap();
        let workspace = temp.path().join("w");
        let home = temp.path().join("h/.cargo");
        let files = [
            workspace.join("Cargo.toml"),
            workspace.join(".cargo/config.toml"),
            temp.path().join(".cargo/config"),
            home.join("config.toml"),
            temp.path().join("fork/Cargo.toml"),
            workspace.join("crates/a/Cargo.toml"),
        ];
        for file in &files {
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            fs::write(file, "x").unwrap();
        }
        let metadata = Metadata {
            build_dirs: vec![workspace.join("target")],
            local_manifests: vec![
                temp.path().join("fork/Cargo.toml"),
                workspace.join("crates/a/Cargo.toml"),
            ],
        };
        let inputs = watched(&workspace, &metadata, Vec::new(), Some(&home)).unwrap();
        for file in &files {
            assert!(
                inputs.files.contains(file),
                "{} is not watched",
                file.display()
            );
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn every_tool_of_a_macos_build_sees_one_deployment_target() {
        let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        let target = "x86_64-apple-darwin";
        assert!(environment::Toolchain::of(workspace, Some("")).is_err());
        for (host, wanted) in [(None, "13.0"), (Some(""), "13.0"), (Some("14.0"), "14.0")] {
            let deployment = environment::deployment_target(target, |name| {
                (name == "MACOSX_DEPLOYMENT_TARGET").then(|| host.map(str::to_string))?
            });
            assert_eq!(deployment.as_deref(), Some(wanted));
            environment::Toolchain::of(workspace, deployment.as_deref()).unwrap();
            for command in [
                metadata_command(workspace, target, deployment.as_deref()),
                build_command(workspace, target, "desktop", &[], deployment.as_deref()),
            ] {
                let seen = command
                    .get_envs()
                    .find(|(name, _)| *name == "MACOSX_DEPLOYMENT_TARGET");
                assert_eq!(
                    seen,
                    Some((
                        OsStr::new("MACOSX_DEPLOYMENT_TARGET"),
                        Some(OsStr::new(wanted))
                    ))
                );
            }
        }
    }

    #[test]
    fn metadata_resolves_the_target_alone() {
        let cargo = metadata_command(Path::new("/w"), "aarch64-linux-android", None);
        let args: Vec<&OsStr> = cargo.get_args().collect();
        let filter = args.windows(2).find(|pair| pair[0] == "--filter-platform");
        assert_eq!(
            filter.map(|pair| pair[1]),
            Some(OsStr::new("aarch64-linux-android"))
        );
    }

    #[test]
    fn arguments_are_read_and_unknown_ones_refused() {
        let args = |args: &[&str]| parse(args.iter().map(ToString::to_string).collect());
        let found = args(&[
            "--target",
            "x86_64-apple-darwin",
            "--out",
            "o",
            "--remap",
            "/a=b=.",
        ])
        .unwrap();
        assert!(found.out.is_absolute());
        assert_eq!(found.remaps[0].1, ".");
        assert!(found.remaps[0].0.ends_with("a=b"));
        assert!(args(&["--target", "t"]).is_err());
        assert!(args(&["--out", "o"]).is_err());
        assert!(args(&["--target", "t", "--out", "o", "--what", "x"]).is_err());
        assert!(args(&["--target", "t", "--out", "o", "--remap", "/a=b c"]).is_err());
        assert!(args(&["--target", "t", "--out", "o", "--remap", "/a\u{1f}=b"]).is_err());
    }
}
