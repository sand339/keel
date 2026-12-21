//! Guest images a release built once and pinned in `spikes/guest-images.lock`.
//!
//! The lock is part of the signed source, so an image that matches it is as
//! trustworthy as the tag. It applies only to a checkout whose image inputs
//! hash to the lock's `inputs`; any other checkout builds its images locally.

use super::CliError;
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    fmt::Write as _,
    fs,
    path::{Path, PathBuf},
    process::Command,
};

/// The lock, relative to the source root. The digest skips it, so the commit
/// that adds it leaves the images matching.
pub(crate) const LOCK: &str = "spikes/guest-images.lock";
const LOCK_VERSION: u8 = 1;
const INPUTS_DOMAIN: &[u8] = b"keel-guest-inputs-v1\0";
/// Everything the image build reads, and more: a change outside the guest
/// costs a local build, while a missed input would install a stale image.
const INPUT_ROOTS: [&str; 6] = [
    "Cargo.toml",
    "Cargo.lock",
    "rust-toolchain.toml",
    "crates",
    "spikes",
    "images",
];
/// The files setup installs from a guest image directory.
pub(crate) const FILES: [&str; 4] = [
    "kernel/Image",
    "kernel/release",
    "keel-phase1-rootfs.squashfs",
    "keel-phase1-initramfs.cpio.zst",
];

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Lock {
    version: u8,
    release: String,
    inputs: String,
    base_url: String,
    images: BTreeMap<String, BTreeMap<String, Asset>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Asset {
    file: String,
    sha256: String,
}

/// Where this setup's guest images come from.
pub(crate) enum Plan {
    /// Download the release's images for this architecture.
    Download(Lock),
    /// Build them locally with Docker, for the stated reason.
    Build(String),
}

/// The guest architecture of this host, as the image build names it.
pub(crate) const fn guest_arch() -> &'static str {
    if cfg!(target_arch = "x86_64") {
        "x86_64"
    } else {
        "aarch64"
    }
}

/// Where the image build writes this architecture's images.
pub(crate) fn image_root(source: &Path) -> PathBuf {
    source.join(if guest_arch() == "x86_64" {
        ".phase1-x86_64"
    } else {
        ".phase1"
    })
}

/// SHA-256 of the image build's inputs: each file under the input roots,
/// except Markdown, hidden paths, `target` directories, and the lock, framed
/// by its relative path. A symbolic link contributes its target, unfollowed.
pub(crate) fn inputs_digest(source: &Path) -> Result<String, CliError> {
    let mut files = Vec::new();
    for root in INPUT_ROOTS {
        collect(source, Path::new(root), &mut files)?;
    }
    files.sort();
    let mut context = ring::digest::Context::new(&ring::digest::SHA256);
    context.update(INPUTS_DOMAIN);
    for relative in files {
        let path = source.join(&relative);
        let metadata = fs::symlink_metadata(&path).map_err(|error| io(&path, &error))?;
        let bytes = if metadata.file_type().is_symlink() {
            let target = fs::read_link(&path).map_err(|error| io(&path, &error))?;
            format!("link:{}", target.display()).into_bytes()
        } else {
            fs::read(&path).map_err(|error| io(&path, &error))?
        };
        for field in [relative.as_bytes(), &bytes] {
            context.update(&(field.len() as u64).to_be_bytes());
            context.update(field);
        }
    }
    Ok(hex(context.finish().as_ref()))
}

fn collect(source: &Path, relative: &Path, files: &mut Vec<String>) -> Result<(), CliError> {
    let path = source.join(relative);
    let Ok(metadata) = fs::symlink_metadata(&path) else {
        return Ok(());
    };
    let name = relative
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default();
    let text = relative.to_str().ok_or_else(|| {
        CliError::new(format!(
            "image input path is not UTF-8: {}",
            relative.display()
        ))
    })?;
    if name.starts_with('.') || name == "target" || text == LOCK {
        return Ok(());
    }
    if metadata.is_dir() {
        for entry in fs::read_dir(&path).map_err(|error| io(&path, &error))? {
            let entry = entry.map_err(|error| io(&path, &error))?;
            collect(source, &relative.join(entry.file_name()), files)?;
        }
    } else if !Path::new(name)
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("md"))
    {
        files.push(text.replace(std::path::MAIN_SEPARATOR, "/"));
    }
    Ok(())
}

/// Decides between the release's images and a local build. A lock that does
/// not parse is an error, not a reason to build: it is part of the source.
pub(crate) fn plan(source: &Path, build_images: bool) -> Result<Plan, CliError> {
    if build_images {
        return Ok(Plan::Build("--build-images was given".to_owned()));
    }
    let path = source.join(LOCK);
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Plan::Build(format!("{LOCK} is absent")));
        }
        Err(error) => return Err(io(&path, &error)),
    };
    let lock: Lock = serde_json::from_slice(&bytes)
        .map_err(|error| CliError::new(format!("{LOCK}: {error}")))?;
    if lock.version != LOCK_VERSION {
        return Err(CliError::new(format!(
            "{LOCK}: format version {} is not {LOCK_VERSION}",
            lock.version
        )));
    }
    if !lock.images.contains_key(guest_arch()) {
        return Ok(Plan::Build(format!(
            "release {} has no {} guest images",
            lock.release,
            guest_arch()
        )));
    }
    if inputs_digest(source)? != lock.inputs {
        return Ok(Plan::Build(format!(
            "this checkout's image inputs differ from release {}",
            lock.release
        )));
    }
    Ok(Plan::Download(lock))
}

/// Downloads each of this architecture's files into the image directory and
/// checks it against the lock. A file that does not match is deleted and
/// fails setup: it was substituted, so building instead would hide that.
pub(crate) fn download(source: &Path, lock: &Lock) -> Result<String, CliError> {
    let assets = &lock.images[guest_arch()];
    if let Some(extra) = assets.keys().find(|name| !FILES.contains(&name.as_str())) {
        return Err(CliError::new(format!(
            "{LOCK}: unknown guest file {extra:?}"
        )));
    }
    let root = image_root(source);
    for name in FILES {
        let asset = assets.get(name).ok_or_else(|| {
            CliError::new(format!("{LOCK}: no {} entry for {name}", guest_arch()))
        })?;
        if asset.file.is_empty()
            || !asset
                .file
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
            || asset.sha256.len() != 64
            || !asset
                .sha256
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(CliError::new(format!("{LOCK}: malformed entry for {name}")));
        }
        let destination = root.join(name);
        if let Some(parent) = destination.parent() {
            fs::create_dir_all(parent).map_err(|error| io(parent, &error))?;
        }
        let partial = destination.with_extension("partial");
        let _ = fs::remove_file(&partial);
        let url = format!("{}/{}", lock.base_url.trim_end_matches('/'), asset.file);
        let fetched = Command::new("curl")
            .args([
                "--fail",
                "--location",
                "--silent",
                "--show-error",
                "--proto",
                "=https,file",
            ])
            .arg("--output")
            .arg(&partial)
            .arg(&url)
            .status()
            .is_ok_and(|status| status.success());
        if !fetched {
            let _ = fs::remove_file(&partial);
            return Err(CliError::new(format!("could not download {url}")));
        }
        let actual = super::setup::sha256_file(&partial)?;
        if actual != asset.sha256 {
            let _ = fs::remove_file(&partial);
            return Err(CliError::new(format!(
                "{url} does not match {LOCK}: expected {}, got {actual}",
                asset.sha256
            )));
        }
        fs::rename(&partial, &destination).map_err(|error| io(&destination, &error))?;
    }
    Ok(format!(
        "Guest images: release {} for {}, checked against {LOCK}",
        lock.release,
        guest_arch()
    ))
}

/// After a local build, whether it reproduced the release's images: `None`
/// when no lock applies to this checkout. The image build is reproducible,
/// so a difference is worth reporting, though not an error: the local
/// images are what this checkout built.
pub(crate) fn compare(source: &Path) -> Result<Option<String>, CliError> {
    let Plan::Download(lock) = plan(source, false)? else {
        return Ok(None);
    };
    let assets = &lock.images[guest_arch()];
    let root = image_root(source);
    let mut differing = Vec::new();
    for name in FILES {
        let path = root.join(name);
        let matches = assets.get(name).is_some_and(|asset| {
            super::setup::sha256_file(&path).is_ok_and(|actual| actual == asset.sha256)
        });
        if !matches {
            differing.push(name);
        }
    }
    Ok(Some(if differing.is_empty() {
        format!(
            "the local build reproduced release {}'s images",
            lock.release
        )
    } else {
        format!(
            "the local build differs from release {}'s images in {}",
            lock.release,
            differing.join(", ")
        )
    }))
}

fn io(path: &Path, error: &std::io::Error) -> CliError {
    CliError::new(format!("{}: {error}", path.display()))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut output, byte| {
        let _ = write!(output, "{byte:02x}");
        output
    })
}

#[cfg(test)]
mod tests {
    use super::{
        FILES, LOCK, Plan, compare, download, guest_arch, image_root, inputs_digest, plan,
    };
    use std::{
        fs,
        path::{Path, PathBuf},
    };

    fn checkout(name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!("keel-images-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        for (path, text) in [
            ("Cargo.toml", "[workspace]\n"),
            ("crates/a/src/lib.rs", "pub fn a() {}\n"),
            ("spikes/build.sh", "echo build\n"),
        ] {
            let path = root.join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        }
        root
    }

    #[test]
    fn the_digest_covers_the_build_and_skips_what_cannot_change_an_image() {
        let root = checkout("digest");
        let before = inputs_digest(&root).unwrap();
        for (path, text) in [
            ("spikes/README.md", "docs"),
            ("crates/a/.swap", "editor"),
            ("crates/a/target/out", "build output"),
            ("docs/notes.txt", "outside the roots"),
            (LOCK, "{}"),
        ] {
            let path = root.join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        }
        assert_eq!(inputs_digest(&root).unwrap(), before);
        fs::write(root.join("spikes/build.sh"), "echo changed\n").unwrap();
        assert_ne!(inputs_digest(&root).unwrap(), before);
        fs::remove_dir_all(root).unwrap();
    }

    /// A lock naming each file under `release/` in the checkout, by `file://`.
    fn lock(root: &Path, inputs: &str, tamper: Option<&str>) -> String {
        let release = root.join("release");
        fs::create_dir_all(&release).unwrap();
        let mut entries = Vec::new();
        for name in FILES {
            let file = name.replace('/', "-");
            fs::write(release.join(&file), format!("image {name}")).unwrap();
            let sha256 = crate::setup::sha256_file(&release.join(&file)).unwrap();
            if tamper == Some(name) {
                fs::write(release.join(&file), "substituted").unwrap();
            }
            entries.push(format!(
                r#""{name}":{{"file":"{file}","sha256":"{sha256}"}}"#
            ));
        }
        format!(
            r#"{{"version":1,"release":"0.2.0","inputs":"{inputs}","base_url":"file://{}","images":{{"{}":{{{}}}}}}}"#,
            release.display(),
            guest_arch(),
            entries.join(",")
        )
    }

    #[test]
    fn a_matching_checkout_downloads_and_checks_each_image() {
        let root = checkout("download");
        assert!(
            matches!(plan(&root, false).unwrap(), Plan::Build(reason) if reason.contains("absent"))
        );
        let inputs = inputs_digest(&root).unwrap();
        fs::write(root.join(LOCK), lock(&root, &inputs, None)).unwrap();
        assert!(matches!(plan(&root, true).unwrap(), Plan::Build(_)));
        let Plan::Download(pinned) = plan(&root, false).unwrap() else {
            panic!("a matching checkout should download");
        };
        let summary = download(&root, &pinned).unwrap();
        assert!(summary.contains("release 0.2.0"), "{summary}");
        for name in FILES {
            assert_eq!(
                fs::read_to_string(image_root(&root).join(name)).unwrap(),
                format!("image {name}")
            );
        }
        // What was downloaded is what a reproducing local build would hold.
        let reproduced = compare(&root).unwrap().unwrap();
        assert!(
            reproduced.contains("reproduced release 0.2.0"),
            "{reproduced}"
        );
        fs::write(image_root(&root).join("kernel/release"), "6.12.0-other").unwrap();
        let differs = compare(&root).unwrap().unwrap();
        assert!(differs.ends_with("in kernel/release"), "{differs}");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_substituted_image_fails_setup_and_leaves_nothing() {
        let root = checkout("tamper");
        let inputs = inputs_digest(&root).unwrap();
        fs::write(
            root.join(LOCK),
            lock(&root, &inputs, Some("keel-phase1-rootfs.squashfs")),
        )
        .unwrap();
        let Plan::Download(pinned) = plan(&root, false).unwrap() else {
            panic!("a matching checkout should download");
        };
        let error = download(&root, &pinned).unwrap_err().to_string();
        assert!(error.contains("does not match"), "{error}");
        let installed = image_root(&root).join("keel-phase1-rootfs.squashfs");
        assert!(!installed.exists() && !installed.with_extension("partial").exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_changed_checkout_builds_and_a_malformed_lock_is_an_error() {
        let root = checkout("stale");
        fs::write(root.join(LOCK), lock(&root, &"0".repeat(64), None)).unwrap();
        assert!(
            matches!(plan(&root, false).unwrap(), Plan::Build(reason) if reason.contains("differ"))
        );
        let mut extra: serde_json::Value =
            serde_json::from_str(&lock(&root, &"0".repeat(64), None)).unwrap();
        extra["mirror"] = "https://example.invalid".into();
        fs::write(root.join(LOCK), extra.to_string()).unwrap();
        assert!(plan(&root, false).is_err());
        extra.as_object_mut().unwrap().remove("mirror");
        extra["version"] = 2.into();
        fs::write(root.join(LOCK), extra.to_string()).unwrap();
        assert!(plan(&root, false).is_err());
        fs::remove_dir_all(root).unwrap();
    }
}
