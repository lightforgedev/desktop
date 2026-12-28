// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Docker-gated end-to-end check of the connected folder mechanism.
//!
//! Ignored by default. Run with a local Docker daemon:
//! `cargo test -p openshell-driver-docker --test connected_folders_docker -- --ignored`
//!
//! Every resource uses a unique `openshell-cf-it-*` name and is removed by
//! exact name, including on failure.

use std::path::Path;
use std::process::Command;

use bollard::Docker;
use openshell_driver_docker::connected_folders::{
    DEFAULT_HELPER_IMAGE, DockerHostKind, HelperOp, run_helper, share_dir,
};

struct Cleanup {
    container: String,
    sandbox_id: String,
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = Command::new("docker")
            .args(["rm", "-f", &self.container])
            .output();
        // Remove the share through a fresh runtime: Drop cannot await.
        let sandbox_id = self.sandbox_id.clone();
        let _ = std::thread::spawn(move || {
            let runtime = tokio::runtime::Runtime::new().unwrap();
            runtime.block_on(async {
                let docker = docker();
                let _ = run_helper(
                    &docker,
                    DEFAULT_HELPER_IMAGE,
                    labels(),
                    &HelperOp::Remove { sandbox_id },
                )
                .await;
            });
        })
        .join();
    }
}

fn docker() -> Docker {
    let socket = openshell_driver_docker::detect_socket().expect("local Docker socket");
    Docker::connect_with_socket(socket.to_str().unwrap(), 120, bollard::API_DEFAULT_VERSION)
        .expect("connect to Docker")
}

fn labels() -> std::collections::HashMap<String, String> {
    std::collections::HashMap::from([(
        "openshell.ai/test".to_string(),
        "connected-folders".to_string(),
    )])
}

fn docker_cli(args: &[&str]) -> (bool, String) {
    let output = Command::new("docker")
        .args(args)
        .output()
        .expect("docker CLI");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    (output.status.success(), text)
}

fn sh(container: &str, script: &str) -> (bool, String) {
    docker_cli(&["exec", container, "sh", "-c", script])
}

fn container_pid(container: &str) -> i64 {
    let (ok, out) = docker_cli(&["inspect", "-f", "{{.State.Pid}}", container]);
    assert!(ok, "{out}");
    out.trim().parse().unwrap()
}

async fn attach(
    docker: &Docker,
    host_kind: DockerHostKind,
    sandbox_id: &str,
    name: &str,
    host_path: &str,
    container: &str,
) -> Result<(), tonic::Status> {
    run_helper(
        docker,
        DEFAULT_HELPER_IMAGE,
        labels(),
        &HelperOp::Attach {
            sandbox_id: sandbox_id.to_string(),
            name: name.to_string(),
            daemon_source: host_kind
                .daemon_path(host_path)
                .map_err(tonic::Status::permission_denied)?,
            container_pid: container_pid(container),
            container_target: "/sandbox/connected".to_string(),
            virtiofs: host_kind.uses_virtiofs(),
            read_only: true,
        },
    )
    .await
}

#[tokio::test]
#[ignore = "requires a local Docker daemon with privileged containers"]
async fn connected_folder_attach_is_live_read_only_and_survives_restart() {
    let docker = docker();
    let info = docker.info().await.expect("docker info");
    let host_kind =
        DockerHostKind::detect(info.operating_system.as_deref(), info.os_type.as_deref())
            .expect("supported Docker platform");

    let suffix: u32 = rand::random();
    let sandbox_id = format!("cf-it-{suffix:08x}");
    let container = format!("openshell-cf-it-{suffix:08x}");
    let _cleanup = Cleanup {
        container: container.clone(),
        sandbox_id: sandbox_id.clone(),
    };

    // Host folder: canonical path (macOS temp dirs live under /private).
    let temp = tempfile::TempDir::new().unwrap();
    let host_dir = temp.path().canonicalize().unwrap().join("docs");
    std::fs::create_dir(&host_dir).unwrap();
    std::fs::write(host_dir.join("probe.txt"), "v1\n").unwrap();
    let host_path = host_dir.to_str().unwrap().to_string();

    // Share exists before the container is created.
    run_helper(
        &docker,
        DEFAULT_HELPER_IMAGE,
        labels(),
        &HelperOp::Ensure {
            sandbox_id: sandbox_id.clone(),
        },
    )
    .await
    .expect("ensure share");

    let mount = format!(
        "type=bind,source={},target=/sandbox/connected,readonly,bind-propagation=rslave",
        share_dir(&sandbox_id)
    );
    let (ok, out) = docker_cli(&[
        "run",
        "-d",
        "--name",
        &container,
        "--network",
        "none",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--user",
        "1000:1000",
        "--mount",
        &mount,
        "alpine:3.22",
        "sleep",
        "600",
    ]);
    assert!(ok, "create target: {out}");

    // Attach into the running container.
    attach(
        &docker,
        host_kind,
        &sandbox_id,
        "docs",
        &host_path,
        &container,
    )
    .await
    .expect("attach");
    let (ok, out) = sh(&container, "cat /sandbox/connected/docs/probe.txt");
    assert!(ok && out.contains("v1"), "{out}");

    // Read-only even for a world-writable file.
    let mut perms = std::fs::metadata(host_dir.join("probe.txt"))
        .unwrap()
        .permissions();
    std::os::unix::fs::PermissionsExt::set_mode(&mut perms, 0o666);
    std::fs::set_permissions(host_dir.join("probe.txt"), perms).unwrap();
    let (ok, out) = sh(&container, "echo x >> /sandbox/connected/docs/probe.txt");
    assert!(!ok, "write must be refused");
    assert!(out.contains("Read-only file system"), "{out}");
    let (ok, out) = sh(&container, "touch /sandbox/connected/docs/new-from-sandbox");
    assert!(!ok && out.contains("Read-only file system"), "{out}");

    // Host-created files are visible without restart.
    std::fs::write(host_dir.join("new.txt"), "fresh\n").unwrap();
    let mut seen = false;
    for _ in 0..10 {
        let (_, out) = sh(&container, "ls /sandbox/connected/docs");
        if out.contains("new.txt") {
            seen = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
    assert!(seen, "host-created file must be visible");

    // Symlinked paths are refused.
    let link = temp.path().canonicalize().unwrap().join("docs-link");
    std::os::unix::fs::symlink(&host_dir, &link).unwrap();
    let error = attach(
        &docker,
        host_kind,
        &sandbox_id,
        "linked",
        link.to_str().unwrap(),
        &container,
    )
    .await
    .expect_err("symlink must be refused");
    assert_eq!(error.code(), tonic::Code::FailedPrecondition, "{error:?}");
    let (ok, _) = sh(&container, "test -e /sandbox/connected/linked");
    assert!(!ok, "refused folder must not appear");

    // Detach while running.
    run_helper(
        &docker,
        DEFAULT_HELPER_IMAGE,
        labels(),
        &HelperOp::Detach {
            sandbox_id: sandbox_id.clone(),
            name: "docs".to_string(),
        },
    )
    .await
    .expect("detach");
    let (ok, _) = sh(&container, "test -e /sandbox/connected/docs/probe.txt");
    assert!(!ok, "detached folder must disappear");

    // Re-attach, then stop/start: replay (ensure + attach) restores it read-only.
    attach(
        &docker,
        host_kind,
        &sandbox_id,
        "docs",
        &host_path,
        &container,
    )
    .await
    .expect("re-attach");
    let started_before = docker_cli(&["inspect", "-f", "{{.State.StartedAt}}", &container]).1;
    let (ok, out) = docker_cli(&["stop", "-t", "1", &container]);
    assert!(ok, "{out}");
    run_helper(
        &docker,
        DEFAULT_HELPER_IMAGE,
        labels(),
        &HelperOp::Ensure {
            sandbox_id: sandbox_id.clone(),
        },
    )
    .await
    .expect("ensure before start");
    let (ok, out) = docker_cli(&["start", &container]);
    assert!(ok, "{out}");
    assert_ne!(
        started_before,
        docker_cli(&["inspect", "-f", "{{.State.StartedAt}}", &container]).1
    );
    attach(
        &docker,
        host_kind,
        &sandbox_id,
        "docs",
        &host_path,
        &container,
    )
    .await
    .expect("replay after start");
    let (ok, out) = sh(&container, "cat /sandbox/connected/docs/new.txt");
    assert!(ok && out.contains("fresh"), "{out}");
    let (ok, out) = sh(&container, "echo x >> /sandbox/connected/docs/probe.txt");
    assert!(!ok && out.contains("Read-only file system"), "{out}");

    // Remove clears the share directory.
    let (ok, out) = docker_cli(&["rm", "-f", &container]);
    assert!(ok, "{out}");
    run_helper(
        &docker,
        DEFAULT_HELPER_IMAGE,
        labels(),
        &HelperOp::Remove {
            sandbox_id: sandbox_id.clone(),
        },
    )
    .await
    .expect("remove share");
    assert!(!Path::new(&host_path).join("new-from-sandbox").exists());
}

/// Script run by the Landlocked launcher inside the target container. It
/// waits (stat only) for the folder, then lists, reads and writes it.
const LANDLOCKED_PROBE: &str = r#"echo READY
i=0
while [ ! -e /sandbox/connected/docs/probe.txt ]; do
  i=$((i + 1))
  if [ "$i" -gt 600 ]; then echo TIMEOUT; exit 9; fi
  sleep 0.1
done
echo "LS:$(ls /sandbox/connected/docs 2>&1 | tr '\n' ' ')"
echo "CAT:$(cat /sandbox/connected/docs/probe.txt 2>&1)"
echo "WRITE:$(touch /sandbox/connected/docs/new-from-sandbox 2>&1)"
echo "VFS:$(ls /run/host_virtiofs 2>&1)"
echo "VFSMOUNTS:$(cut -d ' ' -f 5 /proc/self/mountinfo | grep -c '^/run/host_virtiofs' || true)"
echo "MOUNT:$(grep ' /sandbox/connected/docs ' /proc/self/mountinfo)"
"#;

/// Linux `policy-exec` launcher built from `openshell-sandbox`
/// (`cargo build -p openshell-sandbox --example policy-exec` for the
/// daemon's Linux target). It applies the capability-free Landlock baseline,
/// the Connect agent filesystem policy and seccomp, then execs the probe.
fn policy_exec() -> String {
    let path = std::env::var("OPENSHELL_CF_IT_POLICY_EXEC").expect(
        "set OPENSHELL_CF_IT_POLICY_EXEC to a Linux build of the openshell-sandbox policy-exec example",
    );
    assert!(Path::new(&path).is_file(), "{path} is not a file");
    path
}

/// Create (not start) a target container whose main process is the
/// Landlocked probe.
fn create_landlocked_target(container: &str, sandbox_id: &str, launcher: &str) {
    let share = format!(
        "type=bind,source={},target=/sandbox/connected,readonly,bind-propagation=rslave",
        share_dir(sandbox_id)
    );
    let launcher = format!("type=bind,source={launcher},target=/it/policy-exec,readonly");
    let (ok, out) = docker_cli(&[
        "create",
        "--name",
        container,
        "--network",
        "none",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--user",
        "10002:10002",
        "--mount",
        &share,
        "--mount",
        &launcher,
        "--entrypoint",
        "/it/policy-exec",
        "alpine:3.22",
        "/bin/sh",
        "-c",
        LANDLOCKED_PROBE,
    ]);
    assert!(ok, "create target: {out}");
}

/// Wait for the probe to exit and return its output.
fn probe_output(container: &str) -> String {
    let (ok, code) = docker_cli(&["wait", container]);
    assert!(ok, "{code}");
    let (_, logs) = docker_cli(&["logs", container]);
    assert_eq!(code.trim(), "0", "probe exit: {logs}");
    logs
}

fn assert_landlocked_read_only(logs: &str) {
    let line = |key: &str| {
        logs.lines()
            .find_map(|line| line.strip_prefix(key))
            .unwrap_or_else(|| panic!("{key} missing: {logs}"))
            .to_string()
    };
    assert!(line("LS:").contains("probe.txt"), "list: {logs}");
    assert_eq!(line("CAT:"), "v1", "read: {logs}");
    assert!(
        line("WRITE:").contains("Read-only file system"),
        "write must fail with EROFS: {logs}"
    );
    assert!(
        line("VFS:").contains("No such file or directory"),
        "/run/host_virtiofs must not be visible: {logs}"
    );
    assert_eq!(line("VFSMOUNTS:"), "0", "{logs}");
    let mount = line("MOUNT:");
    assert!(mount.contains(" ro,"), "read-only mount: {mount}");
    assert!(
        mount.contains(" - virtiofs"),
        "raw virtiofs source: {mount}"
    );
}

/// rcqmb: a process under the agent's Landlock stack lists and reads a
/// folder attached before and after it started, and cannot write it.
#[tokio::test]
#[ignore = "requires Docker Desktop and OPENSHELL_CF_IT_POLICY_EXEC"]
async fn connected_folder_is_readable_under_sandbox_landlock() {
    let launcher = policy_exec();
    let docker = docker();
    let info = docker.info().await.expect("docker info");
    let host_kind =
        DockerHostKind::detect(info.operating_system.as_deref(), info.os_type.as_deref())
            .expect("supported Docker platform");
    assert_eq!(
        host_kind,
        DockerHostKind::DockerDesktop,
        "Docker Desktop only"
    );

    let suffix: u32 = rand::random();
    // One folder under the home directory (the /Users share, as in
    // production) and one under the temp directory (another share).
    let home = std::env::var("HOME").expect("HOME");
    let home_temp = tempfile::Builder::new()
        .prefix("openshell-cf-it-")
        .tempdir_in(&home)
        .unwrap();
    let temp = tempfile::TempDir::new().unwrap();
    let mut cases = Vec::new();
    for (place, root) in [("home", home_temp.path()), ("temp", temp.path())] {
        // A space in the host path exercises the mountinfo escaping.
        let host_dir = root.canonicalize().unwrap().join("my docs");
        std::fs::create_dir(&host_dir).unwrap();
        std::fs::write(host_dir.join("probe.txt"), "v1\n").unwrap();
        cases.push((format!("{place}-before"), false, host_dir.clone()));
        cases.push((format!("{place}-after"), true, host_dir));
    }

    for (case, attach_after_start, host_dir) in cases {
        let host_path = host_dir.to_str().unwrap().to_string();
        let sandbox_id = format!("cf-it-ll-{case}-{suffix:08x}");
        let container = format!("openshell-cf-it-ll-{case}-{suffix:08x}");
        let _cleanup = Cleanup {
            container: container.clone(),
            sandbox_id: sandbox_id.clone(),
        };
        run_helper(
            &docker,
            DEFAULT_HELPER_IMAGE,
            labels(),
            &HelperOp::Ensure {
                sandbox_id: sandbox_id.clone(),
            },
        )
        .await
        .expect("ensure share");
        create_landlocked_target(&container, &sandbox_id, &launcher);
        if attach_after_start {
            let (ok, out) = docker_cli(&["start", &container]);
            assert!(ok, "{out}");
            // The probe is Landlocked before the folder exists.
            let mut ready = false;
            for _ in 0..50 {
                if docker_cli(&["logs", &container]).1.contains("READY") {
                    ready = true;
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
            assert!(ready, "probe did not start");
            attach(
                &docker,
                host_kind,
                &sandbox_id,
                "docs",
                &host_path,
                &container,
            )
            .await
            .expect("attach after start");
        } else {
            attach(
                &docker,
                host_kind,
                &sandbox_id,
                "docs",
                &host_path,
                &container,
            )
            .await
            .expect("attach before start");
            let (ok, out) = docker_cli(&["start", &container]);
            assert!(ok, "{out}");
        }
        let logs = probe_output(&container);
        eprintln!("attach {case} start:\n{logs}");
        assert_landlocked_read_only(&logs);
        assert!(!host_dir.join("new-from-sandbox").exists(), "{case}");
    }

    // Fail closed: a host path outside every Docker Desktop share is refused
    // with the share error, and nothing falls back to /host_mnt.
    let sandbox_id = format!("cf-it-ll-noshare-{suffix:08x}");
    let container = format!("openshell-cf-it-ll-noshare-{suffix:08x}");
    let _cleanup = Cleanup {
        container: container.clone(),
        sandbox_id: sandbox_id.clone(),
    };
    run_helper(
        &docker,
        DEFAULT_HELPER_IMAGE,
        labels(),
        &HelperOp::Ensure {
            sandbox_id: sandbox_id.clone(),
        },
    )
    .await
    .expect("ensure share");
    create_landlocked_target(&container, &sandbox_id, &launcher);
    let error = attach(
        &docker,
        host_kind,
        &sandbox_id,
        "docs",
        "/Applications",
        &container,
    )
    .await
    .expect_err("unshared path must be refused");
    assert_eq!(error.code(), tonic::Code::FailedPrecondition, "{error:?}");
    assert!(error.message().contains("virtiofs file share"), "{error:?}");
}

/// A symlink as the folder itself, or as any component of its path, is
/// refused at attach and at replay (stop, ensure, start, attach).
///
/// Not covered: a folder swapped for a symlink on the Mac after the VM looked
/// it up. Docker Desktop's virtiofs caches entries (`entry_timeout=3600`),
/// so `realpath` in the VM can miss the swap; the same holds for `/host_mnt`
/// on 394b93d7. Tracked separately.
#[tokio::test]
#[ignore = "requires a local Docker daemon with privileged containers"]
async fn connected_folder_symlinks_are_refused_at_attach_and_replay() {
    let docker = docker();
    let info = docker.info().await.expect("docker info");
    let host_kind =
        DockerHostKind::detect(info.operating_system.as_deref(), info.os_type.as_deref())
            .expect("supported Docker platform");

    let suffix: u32 = rand::random();
    let sandbox_id = format!("cf-it-link-{suffix:08x}");
    let container = format!("openshell-cf-it-link-{suffix:08x}");
    let _cleanup = Cleanup {
        container: container.clone(),
        sandbox_id: sandbox_id.clone(),
    };

    let temp = tempfile::TempDir::new().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let real = root.join("real");
    std::fs::create_dir_all(real.join("docs")).unwrap();
    std::fs::write(real.join("docs/probe.txt"), "v1\n").unwrap();
    // The folder itself is a symlink.
    let link_folder = root.join("link-folder");
    std::os::unix::fs::symlink(real.join("docs"), &link_folder).unwrap();
    // A parent component is a symlink.
    let link_parent = root.join("link-parent");
    std::os::unix::fs::symlink(&real, &link_parent).unwrap();
    let via_parent = link_parent.join("docs");

    run_helper(
        &docker,
        DEFAULT_HELPER_IMAGE,
        labels(),
        &HelperOp::Ensure {
            sandbox_id: sandbox_id.clone(),
        },
    )
    .await
    .expect("ensure share");
    let mount = format!(
        "type=bind,source={},target=/sandbox/connected,readonly,bind-propagation=rslave",
        share_dir(&sandbox_id)
    );
    let (ok, out) = docker_cli(&[
        "run",
        "-d",
        "--name",
        &container,
        "--network",
        "none",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--user",
        "1000:1000",
        "--mount",
        &mount,
        "alpine:3.22",
        "sleep",
        "600",
    ]);
    assert!(ok, "create target: {out}");

    let links = [
        ("link-folder", link_folder.to_str().unwrap().to_string()),
        ("link-parent", via_parent.to_str().unwrap().to_string()),
    ];
    let assert_refused = |error: tonic::Status, what: &str| {
        assert_eq!(
            error.code(),
            tonic::Code::FailedPrecondition,
            "{what}: {error:?}"
        );
        assert!(error.message().contains("canonical"), "{what}: {error:?}");
    };

    // Attach while running.
    for (name, path) in &links {
        let error = attach(&docker, host_kind, &sandbox_id, name, path, &container)
            .await
            .expect_err("symlink must be refused at attach");
        assert_refused(error, name);
        let (present, _) = sh(&container, &format!("test -e /sandbox/connected/{name}"));
        assert!(!present, "{name} must not appear");
    }

    // Replay after a restart.
    let (ok, out) = docker_cli(&["stop", "-t", "1", &container]);
    assert!(ok, "{out}");
    run_helper(
        &docker,
        DEFAULT_HELPER_IMAGE,
        labels(),
        &HelperOp::Ensure {
            sandbox_id: sandbox_id.clone(),
        },
    )
    .await
    .expect("ensure before start");
    let (ok, out) = docker_cli(&["start", &container]);
    assert!(ok, "{out}");
    for (name, path) in &links {
        let error = attach(&docker, host_kind, &sandbox_id, name, path, &container)
            .await
            .err()
            .unwrap_or_else(|| panic!("{name}: symlink must be refused at replay"));
        assert_refused(error, name);
        let (present, _) = sh(
            &container,
            &format!("test -e /sandbox/connected/{name}/probe.txt"),
        );
        assert!(!present, "{name} must not be mounted after replay refusal");
    }
}
