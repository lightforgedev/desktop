// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Connected folders: host folders attached to running Docker sandboxes
//! without a restart. Read-only unless the attach explicitly asks otherwise.
//!
//! Every sandbox created while the feature is enabled gets one driver-owned
//! bind of `/var/lib/openshell-connected/<sandbox_id>` (a path inside the
//! Docker daemon's mount namespace) at `<workspace>/connected`, read-only with
//! `rslave` propagation. The share directory is a self-bind made `rshared`.
//!
//! Attach runs a short-lived privileged helper container that enters the
//! daemon's mount namespace and binds the host folder into a private stage
//! directory, remounts it read-only (skipped only for an explicit read-write
//! attach), makes it private and moves it into the share. The running sandbox
//! receives the already staged mount through propagation, and the helper
//! verifies its mode there. Re-attaching a folder in the other mode replaces
//! the mount. Detach lazily unmounts it.
//!
//! The helper never receives a shell string built from input: it runs a fixed
//! script and every value is a separate, driver-validated argv entry.

use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use bollard::Docker;
use bollard::models::{
    ContainerCreateBody, HostConfig, Mount, MountBindOptions, MountBindOptionsPropagationEnum,
    MountTypeEnum,
};
use bollard::query_parameters::{CreateContainerOptionsBuilder, RemoveContainerOptionsBuilder};
use futures::StreamExt;
use openshell_core::proto::compute::v1::DriverConnectedFolder;
use tonic::Status;

/// Root of the per-sandbox share directories inside the daemon's mount namespace.
pub const VM_ROOT: &str = "/var/lib/openshell-connected";
/// Directory name under the workspace root where connected folders appear.
pub const MOUNT_DIR_NAME: &str = "connected";
/// Container label marking sandboxes created with the share bind.
pub const LABEL_CONNECTED_FOLDERS: &str = "openshell.ai/connected-folders";
/// Value of [`LABEL_CONNECTED_FOLDERS`] for the current share layout.
pub const LABEL_CONNECTED_FOLDERS_VALUE: &str = "v1";
pub(crate) const LABEL_CONNECTED_TARGET: &str = "openshell.ai/connected-folder-target";
/// Isolation-role label value for helper containers.
pub const LABEL_ISOLATION_ROLE_CONNECTED_FOLDERS: &str = "connected-folders";
/// Pinned helper image (`alpine:3.22`). It must provide `sh`, `pidof` and
/// `nsenter`; mount tools come from the daemon's own mount namespace.
pub const DEFAULT_HELPER_IMAGE: &str =
    "alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f";
/// Maximum connected folders per sandbox.
pub const MAX_CONNECTED_FOLDERS: usize = 16;
/// Maximum folder name length.
pub const MAX_NAME_LEN: usize = 40;
/// Maximum host path length.
pub const MAX_HOST_PATH_LEN: usize = 1024;
const MAX_SANDBOX_ID_LEN: usize = 128;
const HELPER_TIMEOUT: Duration = Duration::from_mins(1);

/// Operator policy for connected folders, configured under
/// `[openshell.drivers.docker.connected_folders]`.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConnectedFoldersConfig {
    /// Host directories under which folders may be attached. Required when
    /// the feature is enabled. A root itself is never attachable.
    pub allowed_roots: Vec<PathBuf>,
    /// Extra denied host paths. Each denies its subtree and its ancestors.
    pub denied_paths: Vec<PathBuf>,
    /// Helper image reference. Must be pinned by digest. Defaults to
    /// [`DEFAULT_HELPER_IMAGE`].
    pub helper_image: Option<String>,
}

impl ConnectedFoldersConfig {
    /// Validate operator configuration. Called only when the feature is enabled.
    pub fn validate(&self) -> Result<(), String> {
        if self.allowed_roots.is_empty() {
            return Err(
                "connected_folders.allowed_roots must list at least one host directory".into(),
            );
        }
        for root in &self.allowed_roots {
            normalize_host_path(&path_str(root)?)
                .map_err(|error| format!("connected_folders.allowed_roots: {error}"))?;
            if root == Path::new("/") {
                return Err("connected_folders.allowed_roots must not contain '/'".into());
            }
        }
        for denied in &self.denied_paths {
            normalize_host_path(&path_str(denied)?)
                .map_err(|error| format!("connected_folders.denied_paths: {error}"))?;
        }
        if let Some(image) = self.helper_image.as_deref()
            && !is_digest_pinned(image)
        {
            return Err(
                "connected_folders.helper_image must be pinned by a full @sha256:<64 hex> digest"
                    .into(),
            );
        }
        Ok(())
    }

    #[must_use]
    pub fn helper_image(&self) -> &str {
        self.helper_image.as_deref().unwrap_or(DEFAULT_HELPER_IMAGE)
    }

    pub fn policy(&self) -> Result<FolderPolicy, String> {
        Ok(FolderPolicy {
            roots: self
                .allowed_roots
                .iter()
                .map(|root| path_str(root))
                .collect::<Result<_, _>>()?,
            extra_denied: self
                .denied_paths
                .iter()
                .map(|path| path_str(path))
                .collect::<Result<_, _>>()?,
        })
    }
}

/// `true` when `image` ends in `@sha256:` followed by exactly 64 lowercase hex digits.
#[must_use]
pub fn is_digest_pinned(image: &str) -> bool {
    let Some((name, digest)) = image.rsplit_once("@sha256:") else {
        return false;
    };
    !name.is_empty()
        && digest.len() == 64
        && digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn path_str(path: &Path) -> Result<String, String> {
    path.to_str()
        .map(str::to_string)
        .ok_or_else(|| format!("path is not valid UTF-8: {}", path.display()))
}

/// Validate a connected folder name: `[a-z0-9-]{1,40}`.
pub fn validate_folder_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > MAX_NAME_LEN {
        return Err(format!(
            "connected folder name must be 1-{MAX_NAME_LEN} characters"
        ));
    }
    if !name
        .bytes()
        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    {
        return Err("connected folder name may contain only [a-z0-9-]".into());
    }
    Ok(())
}

/// Require an absolute, lexically canonical host path: no empty, `.` or `..`
/// segments, no trailing slash, no control characters.
pub fn normalize_host_path(path: &str) -> Result<String, String> {
    if path.is_empty() {
        return Err("host path is required".into());
    }
    if path.len() > MAX_HOST_PATH_LEN {
        return Err(format!(
            "host path exceeds maximum length ({MAX_HOST_PATH_LEN})"
        ));
    }
    if path.chars().any(char::is_control) {
        return Err("host path must not contain control characters".into());
    }
    if !path.starts_with('/') {
        return Err("host path must be absolute".into());
    }
    if path != "/" && (path.ends_with('/') || path.contains("//")) {
        return Err("host path must be canonical (no empty segments or trailing '/')".into());
    }
    for component in Path::new(path).components() {
        match component {
            Component::RootDir | Component::Normal(_) => {}
            _ => return Err("host path must not contain '.' or '..' segments".into()),
        }
    }
    if path
        .split('/')
        .any(|segment| segment == "." || segment == "..")
    {
        return Err("host path must not contain '.' or '..' segments".into());
    }
    Ok(path.to_string())
}

/// Host path policy: allowed roots plus the denylist.
#[derive(Debug, Clone)]
pub struct FolderPolicy {
    roots: Vec<String>,
    extra_denied: Vec<String>,
}

impl FolderPolicy {
    /// Allowed roots, as configured.
    #[must_use]
    pub fn roots(&self) -> &[String] {
        &self.roots
    }

    /// Check a normalized host path against the policy.
    ///
    /// Denied: anything outside every allowed root; an allowed root itself;
    /// `<root>/Library` and its subtree; every top-level dot-directory under a
    /// root and its subtree; configured denied paths and their subtrees; and
    /// any ancestor of a denied path. Denylist comparisons ignore ASCII case
    /// because macOS file systems are case-insensitive by default.
    pub fn check(&self, path: &str) -> Result<(), String> {
        let path = normalize_host_path(path)?;
        let lower = path.to_ascii_lowercase();
        if !self
            .roots
            .iter()
            .any(|root| is_strict_descendant(&path, root))
        {
            return Err("host path is outside the allowed connected folder roots".into());
        }
        // A root itself (and anything above one) is never attachable.
        for root in &self.roots {
            let root = root.to_ascii_lowercase();
            if lower == root || is_strict_descendant(&root, &lower) {
                return Err("host path is an allowed root or one of its ancestors".into());
            }
        }
        // Subtree denials: `<root>/Library` and configured denied paths.
        let mut denied: Vec<String> = self
            .roots
            .iter()
            .map(|root| format!("{}/library", root.to_ascii_lowercase()))
            .collect();
        denied.extend(self.extra_denied.iter().map(|p| p.to_ascii_lowercase()));
        for entry in &denied {
            if lower == *entry || is_strict_descendant(&lower, entry) {
                return Err(format!("host path is denied by policy ({entry})"));
            }
            if is_strict_descendant(entry, &lower) {
                return Err("host path is an ancestor of a denied path".into());
            }
        }
        // Top-level dot-directories under any root that contains the path.
        for root in self
            .roots
            .iter()
            .filter(|root| is_strict_descendant(&lower, &root.to_ascii_lowercase()))
        {
            let rest = &lower[root.len() + 1..];
            if rest.starts_with('.') {
                return Err("host path is inside a hidden top-level directory".into());
            }
        }
        Ok(())
    }
}

fn is_strict_descendant(path: &str, ancestor: &str) -> bool {
    path.len() > ancestor.len()
        && path.starts_with(ancestor)
        && path.as_bytes()[ancestor.len()] == b'/'
}

/// Root of Docker Desktop's raw virtiofs file shares in the daemon's VM.
///
/// Each Docker Desktop file share (`/Users`, `/Volumes`, `/private`, `/tmp`,
/// `/var/folders` by default) is its own `virtiofs` mount below this root,
/// at the share's host path. `/host_mnt` is a `fakeowner` layer over the same
/// shares; Landlock denies every open through `fakeowner`, so connected
/// folders bind from the raw share instead.
pub const DESKTOP_VIRTIOFS_ROOT: &str = "/run/host_virtiofs";

/// macOS top-level symlinks: `/tmp`, `/var` and `/etc` point into
/// `/private`. Docker Desktop shares some of them separately, so an aliased
/// path would reach the same folder through a share the policy never checked.
const MACOS_ROOT_ALIASES: &[&str] = &["/tmp", "/var", "/etc"];

/// How host paths map into the Docker daemon's mount namespace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DockerHostKind {
    /// Docker Desktop shares host paths as virtiofs mounts under
    /// [`DESKTOP_VIRTIOFS_ROOT`].
    DockerDesktop,
    /// Native Linux daemon: host paths are used as-is.
    Native,
}

impl DockerHostKind {
    /// Classify from `docker info`. `None` means the platform is unsupported.
    #[must_use]
    pub fn detect(operating_system: Option<&str>, os_type: Option<&str>) -> Option<Self> {
        if os_type.is_some_and(|os| os != "linux") {
            return None;
        }
        if operating_system == Some("Docker Desktop") {
            Some(Self::DockerDesktop)
        } else {
            Some(Self::Native)
        }
    }

    /// Path of a normalized `host_path` inside the daemon's mount namespace.
    ///
    /// On Docker Desktop the path must be the canonical macOS path (what
    /// `realpath` returns on the Mac): a path under `/tmp`, `/var` or `/etc`
    /// is refused, because those are symlinks into `/private` and the
    /// policy must see the same path that is mounted.
    pub fn daemon_path(self, host_path: &str) -> Result<String, String> {
        match self {
            Self::DockerDesktop => {
                let lower = host_path.to_ascii_lowercase();
                if let Some(alias) = MACOS_ROOT_ALIASES
                    .iter()
                    .find(|alias| lower == **alias || is_strict_descendant(&lower, alias))
                {
                    return Err(format!(
                        "host path must be the canonical macOS path ({alias} is a symlink into /private{alias})"
                    ));
                }
                Ok(format!("{DESKTOP_VIRTIOFS_ROOT}{host_path}"))
            }
            Self::Native => Ok(host_path.to_string()),
        }
    }

    /// `true` when the helper must find, bind from and verify a virtiofs share.
    #[must_use]
    pub fn uses_virtiofs(self) -> bool {
        self == Self::DockerDesktop
    }
}

/// Check `host_path` against the policy and map it into the daemon's mount
/// namespace. The policy checks exactly the path that is mapped; aliases
/// that would make them differ are refused first.
pub fn checked_daemon_source(
    policy: &FolderPolicy,
    host_kind: DockerHostKind,
    host_path: &str,
) -> Result<String, String> {
    let host_path = normalize_host_path(host_path)?;
    let source = host_kind.daemon_path(&host_path)?;
    policy.check(&host_path)?;
    Ok(source)
}

/// Validate a sandbox ID before using it as a path segment.
pub fn validate_sandbox_id(sandbox_id: &str) -> Result<(), Status> {
    if sandbox_id.is_empty()
        || sandbox_id.len() > MAX_SANDBOX_ID_LEN
        || sandbox_id.starts_with('.')
        || !sandbox_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        return Err(Status::invalid_argument(
            "sandbox id is not usable for connected folders",
        ));
    }
    Ok(())
}

/// Share directory for one sandbox inside the daemon's mount namespace.
#[must_use]
pub fn share_dir(sandbox_id: &str) -> String {
    format!("{VM_ROOT}/{sandbox_id}")
}

/// Container path where connected folders appear.
pub fn container_target(workspace_root: &str) -> Result<String, Status> {
    let root = workspace_root.trim_end_matches('/');
    if !workspace_root.starts_with('/')
        || !root
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'.' | b'_' | b'-'))
        || root.split('/').any(|segment| segment == "..")
    {
        return Err(Status::failed_precondition(
            "sandbox workspace path is not supported for connected folders",
        ));
    }
    Ok(format!("{root}/{MOUNT_DIR_NAME}"))
}

/// The driver-owned share mount added to every sandbox when enabled.
pub fn share_mount(sandbox_id: &str, workspace_root: &str) -> Result<Mount, Status> {
    validate_sandbox_id(sandbox_id)?;
    Ok(Mount {
        target: Some(container_target(workspace_root)?),
        source: Some(share_dir(sandbox_id)),
        typ: Some(MountTypeEnum::BIND),
        read_only: Some(true),
        bind_options: Some(MountBindOptions {
            propagation: Some(MountBindOptionsPropagationEnum::RSLAVE),
            ..Default::default()
        }),
        ..Default::default()
    })
}

/// Validate the driver-recorded target and the corresponding Docker mount.
pub(crate) fn inspected_share_target(
    container: &bollard::models::ContainerInspectResponse,
) -> Result<Option<&str>, Status> {
    let labels = container
        .config
        .as_ref()
        .and_then(|config| config.labels.as_ref());
    let Some(labels) = labels else {
        return Ok(None);
    };
    let Some(version) = labels.get(LABEL_CONNECTED_FOLDERS) else {
        return Ok(None);
    };
    let invalid =
        || Status::failed_precondition("Docker connected folder share provenance changed");
    let id = labels
        .get(openshell_core::driver_utils::LABEL_SANDBOX_ID)
        .ok_or_else(invalid)?;
    validate_sandbox_id(id)?;
    let target = labels.get(LABEL_CONNECTED_TARGET).ok_or_else(invalid)?;
    let source = share_dir(id);
    let mut candidates = container
        .mounts
        .as_deref()
        .unwrap_or_default()
        .iter()
        .filter(|mount| {
            mount.destination.as_deref() == Some(target) || mount.source.as_deref() == Some(&source)
        });
    let mount = candidates.next().ok_or_else(invalid)?;
    if version != LABEL_CONNECTED_FOLDERS_VALUE
        || candidates.next().is_some()
        || mount.typ != Some(bollard::models::MountPointTypeEnum::BIND)
        || mount.source.as_deref() != Some(&source)
        || mount.destination.as_deref() != Some(target)
        || mount.rw != Some(false)
        || mount.propagation.as_deref() != Some("rslave")
    {
        return Err(invalid());
    }
    Ok(Some(target))
}

/// The folder as replay attaches it: always read-only, whatever the caller
/// sent. Read-write is a per-session consent and is never restored.
#[must_use]
pub fn for_replay(folder: &DriverConnectedFolder) -> DriverConnectedFolder {
    DriverConnectedFolder {
        read_only: Some(true),
        ..folder.clone()
    }
}

/// Outer script, run by the helper image's `sh`. `$1` is the inner script.
/// It locates the single `dockerd` process and enters its mount namespace.
const OUTER_SCRIPT: &str = r#"set -eu
inner=$1
shift
pid=$(pidof dockerd || true)
case "$pid" in
  ''|*' '*) echo "expected exactly one dockerd process" >&2; exit 20 ;;
esac
exec nsenter -t "$pid" -m -- /bin/sh -c "$inner" openshell-connected-folders "$@"
"#;

/// Inner script, run inside the daemon's mount namespace with the daemon
/// host's own `mount` tools. Every value arrives as a positional argument.
const INNER_SCRIPT: &str = r#"set -eu
ROOT=/var/lib/openshell-connected
STAGE=$ROOT/.stage
VFS=/run/host_virtiofs

# BEGIN share functions
# Find the virtiofs share holding $1 in mountinfo file $2: the longest
# virtiofs mount point under $VFS, mounted at its file system root, that is
# $1 or an ancestor of it. Matched by mount point, not first segment
# (var/folders is two deep). Sets share and share_dev.
find_share() {
  share=; share_dev=
  while read -r _ _ dev root mp rest; do
    fs=${rest#* - }; fs=${fs%% *}
    case "$fs" in virtiofs*) ;; *) continue ;; esac
    [ "$root" = / ] || continue
    case "$mp" in "$VFS"/*) ;; *) continue ;; esac
    case "$1" in
      "$mp"|"$mp"/*)
        if [ ${#mp} -gt ${#share} ]; then share=$mp; share_dev=$dev; fi ;;
    esac
  done < "$2"
  [ -n "$share" ]
}

# True when the top mount at $2 in mountinfo file $1 is a virtiofs mount of
# $share_dev whose root is $want_root.
mount_matches() {
  m_dev=; m_root=; m_fs=
  while read -r _ _ dev root mp rest; do
    [ "$mp" = "$2" ] || continue
    fs=${rest#* - }
    m_dev=$dev; m_root=$root; m_fs=${fs%% *}
  done < "$1"
  case "$m_fs" in virtiofs*) ;; *) return 1 ;; esac
  [ "$m_dev" = "$share_dev" ] && [ "$m_root" = "$want_root" ]
}

# Print $1 escaped the way mountinfo escapes paths (space, backslash; host
# paths carry no control characters).
mountinfo_escape() {
  printf '%s' "$1" | sed -e 's/\\/\\134/g' -e 's/ /\\040/g'
}

mount_is_read_only() {
  flags=
  while read -r _ _ _ _ mp opts _; do
    [ "$mp" = "$2" ] || continue
    flags=$opts
  done < "$1"
  case ",$flags," in *,ro,*) return 0 ;; *) return 1 ;; esac
}

# True when the mount at $2 in mountinfo file $1 is present and writable (its
# per-mount options carry rw). A missing mount is not writable.
mount_is_read_write() {
  flags=
  while read -r _ _ _ _ mp opts _; do
    [ "$mp" = "$2" ] || continue
    flags=$opts
  done < "$1"
  case ",$flags," in *,rw,*) return 0 ;; *) return 1 ;; esac
}

# True when the mount at $2 in mountinfo file $1 has the requested $mode:
# read-only for ro, writable for rw. Any other mode never matches.
mount_has_mode() {
  case "$mode" in
    ro) mount_is_read_only "$1" "$2" ;;
    rw) mount_is_read_write "$1" "$2" ;;
    *) return 1 ;;
  esac
}

# Refuse $1 unless every component of the absolute path is a real directory
# right now. Each parent is read (readdir) first: on Docker Desktop the virtiofs
# dentry cache (entry_timeout=3600) answers stat and lstat from stale entries,
# and only a readdir of the parent refreshes it. Then every component is
# lstat'ed and any symlink, or any component that cannot be read, is refused.
check_components() {
  case "$1" in /*) ;; *) return 1 ;; esac
  rest=${1#/}
  cur=
  while [ -n "$rest" ]; do
    comp=${rest%%/*}
    if [ "$rest" = "$comp" ]; then rest=; else rest=${rest#*/}; fi
    [ -n "$comp" ] || return 1
    ls -a "${cur:-/}" >/dev/null 2>&1 || return 1
    cur=$cur/$comp
    [ -d "$cur" ] || return 1
    [ ! -L "$cur" ] || return 1
  done
  [ -n "$cur" ]
}

prune_share() {
  share=$1
  shift
  for dir in "$share"/*; do
    [ -d "$dir" ] || continue
    for name in "$@"; do
      [ "${dir##*/}" != "$name" ] || continue 2
    done
    unmount_dir "$dir"
  done
}
# END share functions

ensure_root() {
  mkdir -p "$ROOT" "$STAGE"
  if ! mountpoint -q "$STAGE"; then mount --bind "$STAGE" "$STAGE"; fi
  mount --make-private "$STAGE"
}

ensure_share() {
  share=$ROOT/$1
  mkdir -p "$share"
  if ! mountpoint -q "$share"; then mount --bind "$share" "$share"; fi
  mount --make-rshared "$share"
}

# Unmount $1 without MNT_DETACH. A lazy unmount would leave every open file
# and working directory under the mount alive and writable, so a new
# read-only mount would prove nothing. The unmount propagates into the
# sandbox, and the kernel refuses it (EBUSY) while any process there still
# holds a reference under the mount: exit 19, and the driver then stops the
# workload before retrying.
unmount_dir() {
  if mountpoint -q "$1"; then
    if ! umount "$1"; then
      echo "connected folder mount is busy" >&2
      exit 19
    fi
  fi
  if [ -d "$1" ]; then rmdir "$1" 2>/dev/null || true; fi
}

remove_share() {
  share=$ROOT/$1
  for stage in "$STAGE/$1."*; do
    [ -d "$stage" ] || continue
    unmount_dir "$stage"
  done
  [ -d "$share" ] || return 0
  for dir in "$share"/*; do
    [ -d "$dir" ] || continue
    unmount_dir "$dir"
  done
  unmount_dir "$share"
}

op=$1
shift
case "$op" in
  init)
    n=$1
    shift
    while [ "$n" -gt 0 ]; do
      if ! find_share "$1" /proc/self/mountinfo; then
        echo "Docker Desktop virtiofs file share not found under $VFS" >&2
        exit 16
      fi
      shift
      n=$((n - 1))
    done
    ensure_root
    ;;
  ensure)
    ensure_root
    ensure_share "$1"
    ;;
  attach)
    id=$1; name=$2; src=$3; pid=$4; target=$5; kind=$6; mode=$7
    case "$mode" in ro|rw) ;; *) echo "unknown connected folder mode" >&2; exit 2 ;; esac
    dst=$ROOT/$id/$name
    if [ "$kind" = virtiofs ]; then
      if ! find_share "$src" /proc/self/mountinfo; then
        unmount_dir "$dst"
        echo "Docker Desktop virtiofs file share not found for the host folder" >&2
        exit 16
      fi
      want_root=${src#"$share"}
      [ -n "$want_root" ] || want_root=/
      want_root=$(mountinfo_escape "$want_root")
    fi
    if [ ! -d "$src" ]; then
      unmount_dir "$dst"
      echo "host folder is not a directory visible to the Docker daemon" >&2
      exit 11
    fi
    if ! check_components "$src"; then
      unmount_dir "$dst"
      echo "host folder path has a symlink or unreadable component" >&2
      exit 10
    fi
    real=$(realpath -e "$src" 2>/dev/null || true)
    if [ "$real" != "$src" ]; then
      unmount_dir "$dst"
      echo "host folder path is not canonical (symlink or alias)" >&2
      exit 10
    fi
    # Hold the selected directory open until staged provenance is verified.
    exec 9<"$src"
    source_fd=/proc/$$/fd/9
    if [ "$(readlink "$source_fd")" != "$src" ]; then
      unmount_dir "$dst"
      echo "host folder changed during connected folder admission" >&2
      exit 10
    fi
    source_identity=$(stat -Lc '%d:%i' "$source_fd")
    ensure_root
    ensure_share "$id"
    if mountpoint -q "$dst"; then
      if [ "$(stat -Lc '%d:%i' "$dst")" != "$source_identity" ] \
        || ! mount_has_mode /proc/self/mountinfo "$dst" \
        || { [ "$kind" = virtiofs ] && ! mount_matches /proc/self/mountinfo "$dst"; }; then
        # A mount in the other mode is replaced, never changed in place.
        unmount_dir "$dst"
      fi
    fi
    if ! mountpoint -q "$dst"; then
      stage=$STAGE/$id.$name
      unmount_dir "$stage"
      mkdir -p "$stage"
      mount --bind "$source_fd" "$stage"
      if [ "$mode" = ro ]; then
        if ! mount -o remount,bind,ro "$stage"; then
          unmount_dir "$stage"
          echo "failed to make connected folder read-only" >&2
          exit 14
        fi
      fi
      if [ "$(stat -Lc '%d:%i' "$stage")" != "$source_identity" ] \
        || ! mount_has_mode /proc/self/mountinfo "$stage" \
        || { [ "$kind" = virtiofs ] && ! mount_matches /proc/self/mountinfo "$stage"; }; then
        unmount_dir "$stage"
        echo "staged mount did not match the admitted folder and mode" >&2
        exit 17
      fi
      mount --make-private "$stage"
      mkdir -p "$dst"
      if ! mount --move "$stage" "$dst"; then
        unmount_dir "$stage"
        unmount_dir "$dst"
        echo "failed to move connected folder into the share" >&2
        exit 15
      fi
      rmdir "$stage" 2>/dev/null || true
    fi
    if [ "$kind" = virtiofs ] && ! mount_matches /proc/self/mountinfo "$dst"; then
      unmount_dir "$dst"
      echo "connected folder mount did not match the expected virtiofs share" >&2
      exit 17
    fi
    # The mount is in place: repeat the path checks, so a component swapped
    # for a symlink between the first check and the bind is caught, and verify
    # the resulting mode and the source identity once more. Anything that
    # changed unmounts the folder and refuses it.
    if ! check_components "$src" \
      || [ "$(stat -Lc '%d:%i' "$src" 2>/dev/null || true)" != "$source_identity" ] \
      || [ "$(stat -Lc '%d:%i' "$dst")" != "$source_identity" ]; then
      unmount_dir "$dst"
      echo "host folder changed during connected folder admission" >&2
      exit 10
    fi
    if ! mount_has_mode /proc/self/mountinfo "$dst"; then
      unmount_dir "$dst"
      echo "connected folder mount is not in the requested mode" >&2
      exit 17
    fi
    if [ "$pid" != 0 ]; then
      if ! mount_has_mode "/proc/$pid/mountinfo" "$target/$name"; then
        unmount_dir "$dst"
        echo "connected folder did not propagate into the sandbox in the requested mode" >&2
        exit 13
      fi
      if [ "$kind" = virtiofs ] \
        && ! mount_matches "/proc/$pid/mountinfo" "$target/$name"; then
        unmount_dir "$dst"
        echo "connected folder mount in the sandbox did not match the expected virtiofs share" >&2
        exit 17
      fi
    fi
    ;;
  detach)
    unmount_dir "$ROOT/$1/$2"
    ;;
  prune)
    share=$ROOT/$1
    shift
    prune_share "$share" "$@"
    ;;
  remove)
    remove_share "$1"
    ;;
  *)
    echo "unknown operation" >&2
    exit 2
    ;;
esac
"#;

/// One helper invocation. Values are validated before construction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HelperOp {
    /// Require a virtiofs share for each of `virtiofs_sources` (Docker
    /// Desktop only; empty on native Linux), then prepare the private stage.
    Init { virtiofs_sources: Vec<String> },
    /// Create a sandbox's share directory and make it `rshared`.
    Ensure { sandbox_id: String },
    /// Attach one folder. `container_pid` 0 skips the in-sandbox check.
    /// With `virtiofs`, the source must lie in a virtiofs share and the
    /// mount is verified against that share after binding.
    Attach {
        sandbox_id: String,
        name: String,
        daemon_source: String,
        container_pid: i64,
        container_target: String,
        virtiofs: bool,
        /// Mount mode. False only for an explicit read-write attach.
        read_only: bool,
    },
    /// Detach one folder.
    Detach { sandbox_id: String, name: String },
    /// Unmount folders omitted from the gateway's authoritative list.
    Prune {
        sandbox_id: String,
        keep: Vec<String>,
    },
    /// Remove all folders and the share directory of one sandbox.
    Remove { sandbox_id: String },
}

impl HelperOp {
    /// Full container command: fixed scripts followed by argv values.
    #[must_use]
    pub fn command(&self) -> Vec<String> {
        let mut command = vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            OUTER_SCRIPT.to_string(),
            "openshell-connected-folders".to_string(),
            INNER_SCRIPT.to_string(),
        ];
        match self {
            Self::Init { virtiofs_sources } => {
                command.push("init".into());
                command.push(virtiofs_sources.len().to_string());
                command.extend(virtiofs_sources.iter().cloned());
            }
            Self::Ensure { sandbox_id } => {
                command.extend(["ensure".into(), sandbox_id.clone()]);
            }
            Self::Attach {
                sandbox_id,
                name,
                daemon_source,
                container_pid,
                container_target,
                virtiofs,
                read_only,
            } => command.extend([
                "attach".into(),
                sandbox_id.clone(),
                name.clone(),
                daemon_source.clone(),
                container_pid.to_string(),
                container_target.clone(),
                if *virtiofs { "virtiofs" } else { "native" }.into(),
                if *read_only { "ro" } else { "rw" }.into(),
            ]),
            Self::Detach { sandbox_id, name } => {
                command.extend(["detach".into(), sandbox_id.clone(), name.clone()]);
            }
            Self::Prune { sandbox_id, keep } => {
                command.extend(["prune".into(), sandbox_id.clone()]);
                command.extend(keep.iter().cloned());
            }
            Self::Remove { sandbox_id } => {
                command.extend(["remove".into(), sandbox_id.clone()]);
            }
        }
        command
    }

    /// The same operation for a sandbox that is no longer running: an attach
    /// skips the in-sandbox check (`container_pid` 0).
    #[must_use]
    pub fn without_sandbox_check(&self) -> Self {
        match self {
            Self::Attach {
                sandbox_id,
                name,
                daemon_source,
                container_target,
                virtiofs,
                read_only,
                ..
            } => Self::Attach {
                sandbox_id: sandbox_id.clone(),
                name: name.clone(),
                daemon_source: daemon_source.clone(),
                container_pid: 0,
                container_target: container_target.clone(),
                virtiofs: *virtiofs,
                read_only: *read_only,
            },
            other => other.clone(),
        }
    }

    fn sandbox_id(&self) -> Option<&str> {
        match self {
            Self::Init { .. } => None,
            Self::Ensure { sandbox_id }
            | Self::Attach { sandbox_id, .. }
            | Self::Detach { sandbox_id, .. }
            | Self::Prune { sandbox_id, .. }
            | Self::Remove { sandbox_id } => Some(sandbox_id),
        }
    }
}

/// True for the status [`helper_exit_status`] gives a non-lazy unmount that
/// the kernel refused because something in the sandbox still holds the mount.
#[must_use]
pub fn is_folder_busy(status: &Status) -> bool {
    status.code() == tonic::Code::Aborted && status.message().starts_with("folder_busy")
}

/// Map a helper exit code to a gRPC status.
#[must_use]
pub fn helper_exit_status(code: i64, log_tail: &str) -> Status {
    let detail = log_tail.lines().last().unwrap_or_default();
    match code {
        10 => Status::failed_precondition(
            "connected folder refused: host path must be canonical with no symlinks",
        ),
        11 => Status::failed_precondition(
            "connected folder refused: host path is not a directory visible to Docker (check Docker file sharing)",
        ),
        19 => Status::aborted(
            "folder_busy: a process still holds a reference under the connected folder",
        ),
        13 => Status::failed_precondition(
            "recreate_required: sandbox was created without a working connected folder share",
        ),
        16 => Status::failed_precondition(
            "connected folders: no Docker Desktop virtiofs file share holds this host path (check Docker Desktop file sharing)",
        ),
        17 => Status::failed_precondition(
            "connected folder refused: the mounted source did not match the expected Docker Desktop file share",
        ),
        20 => Status::unavailable("connected folders: Docker daemon process not found"),
        _ => Status::internal(format!(
            "connected folder helper failed (exit {code}): {}",
            detail.chars().take(256).collect::<String>()
        )),
    }
}

/// Run one helper container to completion and remove it.
#[allow(clippy::implicit_hasher)]
pub async fn run_helper(
    docker: &Docker,
    image: &str,
    labels: HashMap<String, String>,
    op: &HelperOp,
) -> Result<(), Status> {
    // Reserve one Docker name per sandbox through helper exit and cleanup.
    // If cleanup cannot be confirmed, Docker rejects the next mount mutation.
    let name = match op.sandbox_id() {
        Some(id) => {
            validate_sandbox_id(id)?;
            format!("openshell-connected-{id}")
        }
        None => format!("openshell-connected-init-{:08x}", rand::random::<u32>()),
    };
    let body = ContainerCreateBody {
        image: Some(image.to_string()),
        entrypoint: Some(Vec::new()),
        cmd: Some(op.command()),
        labels: Some(labels),
        network_disabled: Some(true),
        host_config: Some(HostConfig {
            privileged: Some(true),
            pid_mode: Some("host".to_string()),
            network_mode: Some("none".to_string()),
            auto_remove: Some(false),
            ..Default::default()
        }),
        ..Default::default()
    };
    docker
        .create_container(
            Some(CreateContainerOptionsBuilder::default().name(&name).build()),
            body,
        )
        .await
        .map_err(|error| Status::internal(format!("create connected folder helper: {error}")))?;
    let result = tokio::time::timeout(HELPER_TIMEOUT, async {
        docker
            .start_container(&name, None)
            .await
            .map_err(|error| Status::internal(format!("start connected folder helper: {error}")))?;
        let mut wait = docker.wait_container(
            &name,
            None::<bollard::query_parameters::WaitContainerOptions>,
        );
        let code = match wait.next().await {
            Some(Ok(response)) => response.status_code,
            Some(Err(bollard::errors::Error::DockerContainerWaitError { code, .. })) => code,
            Some(Err(error)) => {
                return Err(Status::internal(format!(
                    "wait for connected folder helper: {error}"
                )));
            }
            None => {
                return Err(Status::internal(
                    "connected folder helper exited without status",
                ));
            }
        };
        if code == 0 {
            return Ok(());
        }
        let log_tail = super::docker_container_log_tail(docker, &name).await;
        Err(helper_exit_status(code, &log_tail))
    })
    .await
    .unwrap_or_else(|_| {
        Err(Status::deadline_exceeded(
            "connected folder helper timed out",
        ))
    });
    docker
        .remove_container(
            &name,
            Some(RemoveContainerOptionsBuilder::default().force(true).build()),
        )
        .await
        .or_else(|error| {
            if super::is_not_found_error(&error) {
                Ok(())
            } else {
                Err(error)
            }
        })
        .map_err(|error| {
            Status::unavailable(format!(
                "could not confirm connected folder helper cleanup: {error}"
            ))
        })?;
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> FolderPolicy {
        ConnectedFoldersConfig {
            allowed_roots: vec![PathBuf::from("/Users/dev")],
            denied_paths: vec![PathBuf::from("/Users/dev/work/secrets")],
            helper_image: None,
        }
        .policy()
        .unwrap()
    }

    #[test]
    fn folder_names_are_restricted() {
        assert!(validate_folder_name("docs").is_ok());
        assert!(validate_folder_name("a-1").is_ok());
        assert!(validate_folder_name(&"a".repeat(40)).is_ok());
        for bad in ["", "Docs", "a_b", "a/b", "..", "a b", &"a".repeat(41)] {
            assert!(validate_folder_name(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn host_paths_must_be_canonical() {
        assert!(normalize_host_path("/Users/dev/code").is_ok());
        for bad in [
            "",
            "relative/path",
            "/Users/dev/",
            "/Users//dev",
            "/Users/dev/./x",
            "/Users/dev/../x",
            "/Users/dev/x\n",
        ] {
            assert!(normalize_host_path(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn policy_allows_ordinary_folders_under_root() {
        let policy = policy();
        assert!(policy.check("/Users/dev/code").is_ok());
        assert!(policy.check("/Users/dev/code/project/.git").is_ok());
        assert!(policy.check("/Users/dev/work/other").is_ok());
    }

    #[test]
    fn policy_denies_root_outside_and_ancestors() {
        let policy = policy();
        assert!(policy.check("/Users/dev").is_err(), "root itself");
        assert!(policy.check("/Users").is_err(), "outside root");
        assert!(policy.check("/etc").is_err(), "outside root");
        assert!(policy.check("/Users/devx/code").is_err(), "sibling prefix");
        assert!(
            policy.check("/Users/dev/work").is_err(),
            "ancestor of a denied path"
        );
        assert!(policy.check("/Users/dev/work/secrets").is_err());
        assert!(policy.check("/Users/dev/work/secrets/a").is_err());
    }

    #[test]
    fn policy_denies_library_and_dot_dirs_case_insensitively() {
        let policy = policy();
        for denied in [
            "/Users/dev/Library",
            "/Users/dev/library/Keychains",
            "/Users/dev/LIBRARY/Application Support",
            "/Users/dev/.ssh",
            "/Users/dev/.aegis/connect",
            "/Users/dev/.config/gh",
            "/Users/dev/Work/Secrets",
        ] {
            assert!(policy.check(denied).is_err(), "{denied}");
        }
    }

    /// Owner-only Mac modes do not protect anything from the agent, so the
    /// policy is the only bound on secrets: with `$HOME` as the root, `$HOME`
    /// itself, every secret location, its children and every directory
    /// containing one are refused, with no configured `denied_paths`.
    #[test]
    fn policy_refuses_home_and_secret_locations() {
        let policy = ConnectedFoldersConfig {
            allowed_roots: vec![PathBuf::from("/Users/dev")],
            denied_paths: Vec::new(),
            helper_image: None,
        }
        .policy()
        .unwrap();
        let desktop = DockerHostKind::DockerDesktop;
        for refused in [
            "/Users/dev",
            "/Users",
            "/",
            "/Users/dev/.ssh",
            "/Users/dev/.ssh/keys",
            "/Users/dev/.aws",
            "/Users/dev/.aws/sso",
            "/Users/dev/.gnupg",
            "/Users/dev/.gnupg/private-keys-v1.d",
            "/Users/dev/Library",
            "/Users/dev/Library/Keychains",
            "/Users/dev/Library/Keychains/x",
            "/Users/dev/.config",
            "/Users/dev/.config/gh",
            "/Users/dev/.config/gh/hosts",
            "/Users/dev/.netrc",
            "/Users/dev/.SSH",
            "/Users/dev/library/keychains",
        ] {
            assert!(policy.check(refused).is_err(), "{refused}");
            assert!(
                checked_daemon_source(&policy, desktop, refused).is_err(),
                "{refused}"
            );
        }
        // Ordinary folders beside them stay attachable.
        assert!(policy.check("/Users/dev/code").is_ok());
        assert!(policy.check("/Users/dev/code/.netrc-docs").is_ok());
    }

    #[test]
    fn config_requires_roots_and_pinned_helper() {
        let mut config = ConnectedFoldersConfig::default();
        assert!(config.validate().is_err());
        config.allowed_roots = vec![PathBuf::from("/Users/dev")];
        assert!(config.validate().is_ok());
        config.helper_image = Some("alpine:3.22".into());
        assert!(config.validate().is_err());
        config.helper_image = Some("alpine@sha256:abc".into());
        assert!(config.validate().is_err(), "short digest");
        config.helper_image = Some(format!("alpine@sha256:{}", "A".repeat(64)));
        assert!(config.validate().is_err(), "uppercase digest");
        config.helper_image = Some(format!("alpine@sha256:{}x", "a".repeat(64)));
        assert!(config.validate().is_err(), "trailing garbage");
        config.helper_image = Some(format!("@sha256:{}", "a".repeat(64)));
        assert!(config.validate().is_err(), "no repository");
        config.helper_image = Some(DEFAULT_HELPER_IMAGE.into());
        assert!(config.validate().is_ok());
        assert!(is_digest_pinned(DEFAULT_HELPER_IMAGE));
        config.allowed_roots = vec![PathBuf::from("/")];
        assert!(config.validate().is_err());
        config.allowed_roots = vec![PathBuf::from("relative")];
        assert!(config.validate().is_err());
    }

    #[test]
    fn host_kind_translates_paths() {
        assert_eq!(
            DockerHostKind::detect(Some("Docker Desktop"), Some("linux")),
            Some(DockerHostKind::DockerDesktop)
        );
        assert_eq!(
            DockerHostKind::detect(Some("Ubuntu 24.04"), Some("linux")),
            Some(DockerHostKind::Native)
        );
        assert_eq!(
            DockerHostKind::detect(Some("Windows"), Some("windows")),
            None
        );
        assert_eq!(
            DockerHostKind::DockerDesktop.daemon_path("/Users/dev/code"),
            Ok("/run/host_virtiofs/Users/dev/code".to_string())
        );
        assert_eq!(
            DockerHostKind::DockerDesktop.daemon_path("/private/var/folders/ab/T/x"),
            Ok("/run/host_virtiofs/private/var/folders/ab/T/x".to_string())
        );
        assert_eq!(
            DockerHostKind::DockerDesktop.daemon_path("/Volumes/ext/code"),
            Ok("/run/host_virtiofs/Volumes/ext/code".to_string())
        );
        // macOS aliases into /private are refused, never mapped.
        for alias in [
            "/tmp",
            "/tmp/x",
            "/TMP/x",
            "/var/folders/ab/T/x",
            "/Var/folders/x",
            "/etc/ssh",
        ] {
            assert!(
                DockerHostKind::DockerDesktop.daemon_path(alias).is_err(),
                "{alias}"
            );
        }
        assert_eq!(
            DockerHostKind::DockerDesktop.daemon_path("/tmpfoo/x"),
            Ok("/run/host_virtiofs/tmpfoo/x".to_string()),
            "a sibling of an alias is not an alias"
        );
        assert_eq!(
            DockerHostKind::Native.daemon_path("/home/dev/code"),
            Ok("/home/dev/code".to_string())
        );
        assert_eq!(
            DockerHostKind::Native.daemon_path("/tmp/x"),
            Ok("/tmp/x".to_string()),
            "native Linux paths are unchanged"
        );
        assert!(DockerHostKind::DockerDesktop.uses_virtiofs());
        assert!(!DockerHostKind::Native.uses_virtiofs());
    }

    #[test]
    fn denylisted_path_through_alias_is_refused() {
        let aliased = ConnectedFoldersConfig {
            allowed_roots: vec![PathBuf::from("/private/tmp"), PathBuf::from("/tmp")],
            denied_paths: vec![PathBuf::from("/private/tmp/secret")],
            helper_image: None,
        }
        .policy()
        .unwrap();
        let desktop = DockerHostKind::DockerDesktop;
        assert!(checked_daemon_source(&aliased, desktop, "/private/tmp/secret").is_err());
        assert!(checked_daemon_source(&aliased, desktop, "/private/tmp/secret/a").is_err());
        // The same folder through the /tmp alias: the lexical policy would
        // allow it (no /tmp/secret denial), so the alias must be refused.
        assert!(aliased.check("/tmp/secret").is_ok());
        let error = checked_daemon_source(&aliased, desktop, "/tmp/secret").unwrap_err();
        assert!(error.contains("canonical macOS path"), "{error}");
        assert_eq!(
            checked_daemon_source(&aliased, desktop, "/private/tmp/ok"),
            Ok("/run/host_virtiofs/private/tmp/ok".to_string())
        );
        // Policy refusals still apply to canonical paths.
        assert!(checked_daemon_source(&policy(), desktop, "/Users/dev/.ssh").is_err());
        assert_eq!(
            checked_daemon_source(&policy(), desktop, "/Users/dev/code"),
            Ok("/run/host_virtiofs/Users/dev/code".to_string())
        );
        assert!(checked_daemon_source(&policy(), desktop, "/Users/dev/code/").is_err());
    }

    /// Run the helper's share functions under `sh` against a fake mountinfo.
    fn run_share_functions(mountinfo: &str, script: &str) -> (bool, String) {
        let start = INNER_SCRIPT.find("# BEGIN share functions").unwrap();
        let end = INNER_SCRIPT.find("# END share functions").unwrap();
        let functions = &INNER_SCRIPT[start..end];
        let dir = tempfile::TempDir::new().unwrap();
        let file = dir.path().join("mountinfo");
        std::fs::write(&file, mountinfo).unwrap();
        let output = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(format!(
                "set -eu\nVFS=/run/host_virtiofs\n{functions}\n{script}"
            ))
            .arg("sh")
            .arg(&file)
            .output()
            .unwrap();
        (
            output.status.success(),
            String::from_utf8_lossy(&output.stdout).trim().to_string(),
        )
    }

    #[test]
    fn read_only_mount_requires_the_exact_target_and_read_only_flag() {
        let mountinfo = concat!(
            "1 0 8:1 / /workxdir/connected/code ro,nosuid - ext4 /dev/root rw\n",
            "2 0 8:1 / /work.dir/connected/code rw,nosuid - ext4 /dev/root ro\n",
        );
        let (matched, _) = run_share_functions(
            mountinfo,
            r#"mount_is_read_only "$1" /work.dir/connected/code"#,
        );
        assert!(!matched);
        let (matched, _) = run_share_functions(
            mountinfo,
            r#"mount_is_read_only "$1" /workxdir/connected/code"#,
        );
        assert!(matched);
    }

    #[test]
    fn prune_removes_folders_absent_from_the_authoritative_list() {
        let (ok, output) = run_share_functions(
            "",
            r#"
share=${1%/*}/share
mkdir -p "$share/approved" "$share/obsolete"
unmount_dir() { printf '%s\n' "${1##*/}"; }
prune_share "$share" approved
printf '%s\n' '-- empty list --'
prune_share "$share"
"#,
        );
        assert!(ok);
        assert_eq!(output, "obsolete\n-- empty list --\napproved\nobsolete");
    }

    /// Docker Desktop 4.67 VM mountinfo shape (trimmed): one virtiofs device
    /// per share, a fakeowner `host_mark` and `host_mnt` layer over each.
    const DESKTOP_MOUNTINFO: &str = "\
51 32 0:43 / /run/host_virtiofs/Users rw,nosuid,nodev,relatime shared:20 - virtiofs.virtiofs0 virtiofs0 rw
52 32 0:44 / /run/host_mark/Users rw,nosuid,nodev,relatime shared:21 - fakeowner /run/host_virtiofs/Users rw,mark,fakeowner
53 34 0:45 / /host_mnt/Users rw,nosuid,nodev,relatime shared:22 - fakeowner /run/host_mark/Users rw,fakeowner
54 32 0:46 / /run/host_virtiofs/Volumes rw,nosuid,nodev,relatime shared:23 - virtiofs.virtiofs1 virtiofs1 rw
57 32 0:49 / /run/host_virtiofs/private rw,nosuid,nodev,relatime shared:26 - virtiofs.virtiofs2 virtiofs2 rw
60 32 0:52 / /run/host_virtiofs/tmp rw,nosuid,nodev,relatime shared:29 - virtiofs.virtiofs3 virtiofs3 rw
63 32 0:55 / /run/host_virtiofs/var/folders rw,nosuid,nodev,relatime shared:32 - virtiofs.virtiofs4 virtiofs4 rw
70 32 254:1 /fake /run/host_virtiofs/Users/dev/notashare rw,relatime - ext4 /dev/vda1 rw
71 32 0:43 /dev /run/host_virtiofs/Users/dev/rebind rw,relatime - virtiofs.virtiofs0 virtiofs0 rw
200 199 0:43 /dev/my\\040docs /var/lib/openshell-connected/s1/docs ro,nosuid,nodev,relatime master:40 - virtiofs.virtiofs0 virtiofs0 rw
201 199 0:45 /dev/code /var/lib/openshell-connected/s1/old ro,nosuid,nodev,relatime master:41 - fakeowner /run/host_mark/Users rw,fakeowner
202 199 0:43 /dev/code /var/lib/openshell-connected/s1/stacked ro,relatime master:42 - virtiofs.virtiofs0 virtiofs0 rw
203 199 254:1 /x /var/lib/openshell-connected/s1/stacked ro,relatime master:43 - ext4 /dev/vda1 rw
";

    #[test]
    fn helper_finds_share_by_mount_point() {
        let find = |path: &str| {
            run_share_functions(
                DESKTOP_MOUNTINFO,
                &format!("find_share '{path}' \"$1\" && echo \"$share $share_dev\""),
            )
        };
        assert_eq!(
            find("/run/host_virtiofs/Users/dev/code"),
            (true, "/run/host_virtiofs/Users 0:43".into())
        );
        assert_eq!(
            find("/run/host_virtiofs/Volumes/ext/code"),
            (true, "/run/host_virtiofs/Volumes 0:46".into())
        );
        assert_eq!(
            find("/run/host_virtiofs/private/var/folders/ab/T/x"),
            (true, "/run/host_virtiofs/private 0:49".into())
        );
        // var/folders is two levels deep: matched by its mount point.
        assert_eq!(
            find("/run/host_virtiofs/var/folders/ab/T/x"),
            (true, "/run/host_virtiofs/var/folders 0:55".into())
        );
        // Not a share: /var itself, a sibling prefix, an unshared top, or
        // anything only reachable through fakeowner or a non-virtiofs mount.
        for path in [
            "/run/host_virtiofs/var/other",
            "/run/host_virtiofs/Usersx/dev",
            "/run/host_virtiofs/Applications/X.app",
            "/run/host_virtiofs",
            "/host_mnt/Users/dev/code",
            "/run/host_mark/Users/dev/code",
        ] {
            assert!(!find(path).0, "{path}");
        }
        // A non-virtiofs mount or a sub-bind inside a share never becomes
        // the share: the longest root-of-filesystem virtiofs mount wins.
        assert_eq!(
            find("/run/host_virtiofs/Users/dev/notashare/x"),
            (true, "/run/host_virtiofs/Users 0:43".into())
        );
        assert_eq!(
            find("/run/host_virtiofs/Users/dev/rebind/x"),
            (true, "/run/host_virtiofs/Users 0:43".into())
        );
        // No share layout at all fails closed.
        assert!(
            !run_share_functions(
                "1 0 254:1 / / rw - ext4 /dev/vda1 rw\n",
                "find_share /run/host_virtiofs/Users/dev \"$1\""
            )
            .0
        );
    }

    #[test]
    fn helper_escapes_roots_like_mountinfo() {
        let (ok, out) = run_share_functions("", r"mountinfo_escape '/dev/My Docs/a\b'");
        assert!(ok);
        assert_eq!(out, r"/dev/My\040Docs/a\134b");
    }

    #[test]
    fn helper_verifies_mount_source_and_root() {
        let check = |mount_point: &str, want_root: &str| {
            run_share_functions(
                DESKTOP_MOUNTINFO,
                &format!(
                    "share_dev=0:43; want_root='{want_root}'; mount_matches \"$1\" '{mount_point}'"
                ),
            )
            .0
        };
        let docs = "/var/lib/openshell-connected/s1/docs";
        assert!(check(docs, "/dev/my\\040docs"));
        assert!(!check(docs, "/dev/other"), "wrong subpath");
        assert!(!check(docs, "/"), "share root");
        assert!(
            !check("/var/lib/openshell-connected/s1/old", "/dev/code"),
            "fakeowner source"
        );
        assert!(
            !check("/var/lib/openshell-connected/s1/stacked", "/dev/code"),
            "the top mount of a stack is checked"
        );
        assert!(
            !check("/var/lib/openshell-connected/s1/missing", "/dev/code"),
            "no mount"
        );
        let (ok, _) = run_share_functions(
            DESKTOP_MOUNTINFO,
            "share_dev=0:46; want_root=/dev/my\\\\040docs; mount_matches \"$1\" /var/lib/openshell-connected/s1/docs",
        );
        assert!(!ok, "wrong device");
    }

    #[test]
    fn mount_mode_requires_the_exact_target_and_the_requested_mode() {
        let mountinfo = concat!(
            "1 0 8:1 / /w/connected/ro-dir ro,nosuid - ext4 /dev/root rw\n",
            "2 0 8:1 / /w/connected/rw-dir rw,nosuid - ext4 /dev/root rw\n",
        );
        let check = |mode: &str, target: &str| {
            run_share_functions(
                mountinfo,
                &format!("mode={mode}; mount_has_mode \"$1\" {target}"),
            )
            .0
        };
        assert!(check("ro", "/w/connected/ro-dir"));
        assert!(!check("ro", "/w/connected/rw-dir"));
        assert!(check("rw", "/w/connected/rw-dir"));
        assert!(!check("rw", "/w/connected/ro-dir"));
        // A missing mount has neither mode, and an unknown mode never matches.
        assert!(!check("ro", "/w/connected/absent"));
        assert!(!check("rw", "/w/connected/absent"));
        assert!(!check("", "/w/connected/rw-dir"));
        assert!(!check("rwx", "/w/connected/rw-dir"));
        // Prefix of another mount point is not the mount.
        assert!(!check("rw", "/w/connected/rw"));
    }

    /// Run `check_components` on `path` under `sh`; true when it passes.
    fn components_pass(path: &str) -> bool {
        let start = INNER_SCRIPT.find("# BEGIN share functions").unwrap();
        let end = INNER_SCRIPT.find("# END share functions").unwrap();
        let output = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(format!(
                "set -eu\n{}\ncheck_components \"$1\"",
                &INNER_SCRIPT[start..end]
            ))
            .arg("sh")
            .arg(path)
            .output()
            .unwrap();
        output.status.success()
    }

    #[test]
    fn path_components_must_be_real_directories() {
        let dir = tempfile::TempDir::new().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let real = root.join("real");
        std::fs::create_dir_all(real.join("docs")).unwrap();
        std::fs::write(real.join("file"), "x").unwrap();
        std::os::unix::fs::symlink(&real, root.join("link")).unwrap();
        std::os::unix::fs::symlink(real.join("docs"), real.join("docs-link")).unwrap();
        let path = |p: &Path| p.to_str().unwrap().to_string();

        assert!(components_pass(&path(&real.join("docs"))));
        // A symlink as the final component, or as any parent, is refused.
        assert!(!components_pass(&path(&real.join("docs-link"))));
        assert!(!components_pass(&path(&root.join("link").join("docs"))));
        assert!(!components_pass(&path(&root.join("link"))));
        // Not a directory, missing, relative, empty components.
        assert!(!components_pass(&path(&real.join("file"))));
        assert!(!components_pass(&path(&real.join("absent"))));
        assert!(!components_pass("real/docs"));
        assert!(!components_pass(""));
        assert!(!components_pass(&format!("{}//docs", real.display())));
    }

    #[test]
    fn a_directory_that_cannot_be_read_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::TempDir::new().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let locked = root.join("locked");
        std::fs::create_dir_all(locked.join("docs")).unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        let passes = components_pass(locked.join("docs").to_str().unwrap());
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
        // Root can read anything; everyone else is refused.
        let is_root = std::process::Command::new("id")
            .arg("-u")
            .output()
            .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).trim() == "0");
        assert!(!passes || is_root);
    }

    #[test]
    fn the_path_checks_run_before_and_after_the_bind() {
        // First check before the source is opened and the mount staged, the
        // repeat after the folder is in the share and its mode is verified.
        let first = INNER_SCRIPT.find("check_components \"$src\"").unwrap();
        let open = INNER_SCRIPT.find("exec 9<\"$src\"").unwrap();
        let bind = INNER_SCRIPT.find("mount --bind \"$source_fd\"").unwrap();
        let moved = INNER_SCRIPT.find("mount --move").unwrap();
        let second = INNER_SCRIPT.rfind("check_components \"$src\"").unwrap();
        assert!(first < open && open < bind && bind < moved && moved < second);
        assert_eq!(INNER_SCRIPT.matches("check_components \"$src\"").count(), 2);
    }

    #[test]
    fn the_read_only_remount_is_skipped_only_for_mode_rw() {
        // The remount sits inside the mode gate and the staged mount is
        // verified in whichever mode was asked for.
        let gate = INNER_SCRIPT
            .find("if [ \"$mode\" = ro ]; then\n        if ! mount -o remount,bind,ro")
            .expect("remount is gated on the mode");
        let remount = INNER_SCRIPT.find("mount -o remount,bind,ro").unwrap();
        assert!(gate < remount);
        assert_eq!(INNER_SCRIPT.matches("mount -o remount,bind,ro").count(), 1);
        assert!(INNER_SCRIPT.contains("case \"$mode\" in ro|rw) ;; *)"));
        assert!(!INNER_SCRIPT.contains("mount_is_read_only /proc/self/mountinfo \"$dst\""));
    }

    #[test]
    fn unmounts_are_never_lazy_and_busy_has_its_own_status() {
        assert!(!INNER_SCRIPT.contains("umount -l"));
        assert!(!INNER_SCRIPT.contains("umount --lazy"));
        let busy = helper_exit_status(19, "connected folder mount is busy");
        assert!(is_folder_busy(&busy), "{busy:?}");
        assert!(!is_folder_busy(&helper_exit_status(10, "")));
        assert!(!is_folder_busy(&Status::aborted("other")));
    }

    #[test]
    fn replay_is_always_read_only() {
        for read_only in [None, Some(true), Some(false)] {
            let folder = DriverConnectedFolder {
                name: "docs".into(),
                host_path: "/Users/dev/docs".into(),
                read_only,
            };
            let replayed = for_replay(&folder);
            assert_eq!(replayed.read_only, Some(true));
            assert_eq!(replayed.name, "docs");
            assert_eq!(replayed.host_path, "/Users/dev/docs");
        }
    }

    #[test]
    fn share_mount_is_read_only_rslave_at_workspace_connected() {
        let mount = share_mount("abc-123", "/sandbox").unwrap();
        assert_eq!(
            mount.source.as_deref(),
            Some("/var/lib/openshell-connected/abc-123")
        );
        assert_eq!(mount.target.as_deref(), Some("/sandbox/connected"));
        assert_eq!(mount.typ, Some(MountTypeEnum::BIND));
        assert_eq!(mount.read_only, Some(true));
        assert_eq!(
            mount.bind_options.and_then(|options| options.propagation),
            Some(MountBindOptionsPropagationEnum::RSLAVE)
        );
        assert!(share_mount("../x", "/sandbox").is_err());
        assert!(share_mount(".stage", "/sandbox").is_err());
        assert!(container_target("/work space").is_err());
        assert_eq!(container_target("/work/").unwrap(), "/work/connected");
    }

    #[test]
    fn helper_command_passes_values_as_separate_argv() {
        let op = HelperOp::Attach {
            sandbox_id: "abc".into(),
            name: "docs".into(),
            daemon_source: "/host_mnt/Users/dev/my docs; rm -rf /".into(),
            container_pid: 42,
            container_target: "/sandbox/connected".into(),
            virtiofs: true,
            read_only: true,
        };
        let command = op.command();
        assert_eq!(&command[..2], &["/bin/sh", "-c"]);
        assert_eq!(command[2], OUTER_SCRIPT);
        assert_eq!(command[4], INNER_SCRIPT);
        assert_eq!(
            &command[5..],
            &[
                "attach",
                "abc",
                "docs",
                "/host_mnt/Users/dev/my docs; rm -rf /",
                "42",
                "/sandbox/connected",
                "virtiofs",
                "ro"
            ]
        );
        // Only an explicit read-write attach asks the helper for rw.
        let rw = HelperOp::Attach {
            sandbox_id: "abc".into(),
            name: "docs".into(),
            daemon_source: "/host_mnt/Users/dev/docs".into(),
            container_pid: 0,
            container_target: "/sandbox/connected".into(),
            virtiofs: false,
            read_only: false,
        }
        .command();
        assert_eq!(rw.last().map(String::as_str), Some("rw"));
        let init = HelperOp::Init {
            virtiofs_sources: vec!["/run/host_virtiofs/Users/dev".into()],
        }
        .command();
        assert_eq!(&init[5..], &["init", "1", "/run/host_virtiofs/Users/dev"]);
        let init = HelperOp::Init {
            virtiofs_sources: Vec::new(),
        }
        .command();
        assert_eq!(&init[5..], &["init", "0"]);
        // Neither script interpolates input into another shell string.
        assert!(!OUTER_SCRIPT.contains("eval"));
        assert!(!INNER_SCRIPT.contains("eval"));
    }

    #[test]
    fn helper_exit_codes_map_to_statuses() {
        assert_eq!(
            helper_exit_status(10, "").code(),
            tonic::Code::FailedPrecondition
        );
        assert!(
            helper_exit_status(13, "")
                .message()
                .starts_with("recreate_required")
        );
        assert_eq!(helper_exit_status(20, "").code(), tonic::Code::Unavailable);
        let status = helper_exit_status(16, "");
        assert_eq!(status.code(), tonic::Code::FailedPrecondition);
        assert!(
            status.message().contains("virtiofs file share"),
            "{status:?}"
        );
        let status = helper_exit_status(17, "");
        assert_eq!(status.code(), tonic::Code::FailedPrecondition);
        assert!(status.message().contains("did not match"), "{status:?}");
        assert!(
            !helper_exit_status(11, "").message().contains("virtiofs"),
            "exit 11 is only a missing folder"
        );
        assert_eq!(helper_exit_status(1, "boom").code(), tonic::Code::Internal);
    }
}
