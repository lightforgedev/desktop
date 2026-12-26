// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! AEGIS Connect agent-data admission (Connect design `agent-data-host-folder.md` §5.2).
//!
//! A Connect agent keeps its home in a host folder (`~/.aegis/agent-homes/...`), attached
//! through a Manager-created `local` bind-backed volume. Bind mounts stay disabled
//! (`enable_bind_mounts = false`); this one shared predicate admits exactly that volume, at
//! create admission and at re-admission (restart, recovery), and nothing else.

use sha2::{Digest as _, Sha256};

/// Prefix of a Connect agent home volume name; the rest is the 24-hex home key.
pub const AGENT_HOME_VOLUME_PREFIX: &str = "aegis-connect-agent-";

/// Operator configuration under `[openshell.drivers.docker.trusted_agent_data]`.
///
/// Rendered by Connect: `root` is the daemon-side path of the agent-homes folder
/// (`/run/host_virtiofs<canonical host home>/.aegis/agent-homes`) and `target` the in-sandbox
/// mount point (`/sandbox/.aegis/agent-data`).
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedAgentDataConfig {
    pub root: String,
    pub target: String,
}

impl TrustedAgentDataConfig {
    /// Both paths absolute and normal: no trailing `/`, no empty, `.` or `..` segment.
    pub fn validate(&self) -> Result<(), String> {
        for (field, path) in [("root", &self.root), ("target", &self.target)] {
            if !is_normal_absolute(path) || path == "/" {
                return Err(format!(
                    "trusted_agent_data.{field} must be an absolute normal path other than '/'"
                ));
            }
        }
        Ok(())
    }
}

fn is_normal_absolute(path: &str) -> bool {
    path.strip_prefix('/').is_some_and(|rest| {
        rest.is_empty()
            || rest
                .split('/')
                .all(|segment| !segment.is_empty() && segment != "." && segment != "..")
    })
}

fn is_lower_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn is_lower_uuid(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 36
        && bytes.iter().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => *byte == b'-',
            _ => byte.is_ascii_digit() || (b'a'..=b'f').contains(byte),
        })
}

/// How the volume is mounted into the sandbox, from the create request or the inspected
/// container.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgentDataMount<'a> {
    pub target: &'a str,
    pub read_only: bool,
    /// A subpath of the volume (create request only); any subpath refuses.
    pub subpath: Option<&'a str>,
    /// How many mounts of this sandbox use the same volume.
    pub mounts_of_volume: usize,
}

/// §5.2: true only for a Connect agent home volume mounted exactly as Connect mounts it:
/// - `config` is set;
/// - `Driver=local`, options exactly `{type: none, o: bind, device}`;
/// - `device` is `<root>/<cp_key>/<org_id>/<agent_instance_id>/d-<nonce>` (`cp_key` and
///   `nonce` 16 lowercase hex, the ids lowercase UUIDs), nothing more or less;
/// - the name is `aegis-connect-agent-<sha256("<cp_key>:<org_id>:<agent_instance_id>")[:24]>`
///   recomputed from those segments;
/// - the mount target is `config.target`, read-write, no subpath, the only mount of it.
pub fn trusted_agent_data_volume(
    volume: &bollard::models::Volume,
    mount: AgentDataMount<'_>,
    config: Option<&TrustedAgentDataConfig>,
) -> bool {
    let Some(config) = config else {
        return false;
    };
    if volume.driver != "local"
        || volume.options.len() != 3
        || volume.options.get("type").map(String::as_str) != Some("none")
        || volume.options.get("o").map(String::as_str) != Some("bind")
    {
        return false;
    }
    let Some(device) = volume.options.get("device") else {
        return false;
    };
    let Some(rest) = device
        .strip_prefix(config.root.as_str())
        .and_then(|rest| rest.strip_prefix('/'))
    else {
        return false;
    };
    let segments: Vec<&str> = rest.split('/').collect();
    let [cp_key, org_id, agent_instance_id, incarnation] = segments.as_slice() else {
        return false;
    };
    if !is_lower_hex(cp_key, 16)
        || !is_lower_uuid(org_id)
        || !is_lower_uuid(agent_instance_id)
        || !incarnation
            .strip_prefix("d-")
            .is_some_and(|nonce| is_lower_hex(nonce, 16))
    {
        return false;
    }
    let digest = format!(
        "{:x}",
        Sha256::digest(format!("{cp_key}:{org_id}:{agent_instance_id}").as_bytes())
    );
    if volume.name != format!("{AGENT_HOME_VOLUME_PREFIX}{}", &digest[..24]) {
        return false;
    }
    mount.target == config.target
        && !mount.read_only
        && mount.subpath.is_none()
        && mount.mounts_of_volume == 1
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    const ROOT: &str = "/run/host_virtiofs/Users/dev/.aegis/agent-homes";
    const TARGET: &str = "/sandbox/.aegis/agent-data";
    const CP: &str = "0123456789abcdef";
    const ORG: &str = "11111111-1111-4111-8111-111111111111";
    const INSTANCE: &str = "22222222-2222-4222-8222-222222222222";
    const NONCE: &str = "fedcba9876543210";

    fn config() -> TrustedAgentDataConfig {
        TrustedAgentDataConfig {
            root: ROOT.into(),
            target: TARGET.into(),
        }
    }

    fn name_for(cp: &str, org: &str, instance: &str) -> String {
        let digest = format!(
            "{:x}",
            Sha256::digest(format!("{cp}:{org}:{instance}").as_bytes())
        );
        format!("{AGENT_HOME_VOLUME_PREFIX}{}", &digest[..24])
    }

    fn volume(name: &str, options: &[(&str, &str)]) -> bollard::models::Volume {
        bollard::models::Volume {
            name: name.into(),
            driver: "local".into(),
            mountpoint: String::new(),
            created_at: None,
            status: None,
            labels: HashMap::new(),
            scope: None,
            cluster_volume: None,
            options: options
                .iter()
                .map(|(key, value)| ((*key).to_string(), (*value).to_string()))
                .collect(),
            usage_data: None,
        }
    }

    fn home(device: &str) -> bollard::models::Volume {
        volume(
            &name_for(CP, ORG, INSTANCE),
            &[("type", "none"), ("o", "bind"), ("device", device)],
        )
    }

    fn device() -> String {
        format!("{ROOT}/{CP}/{ORG}/{INSTANCE}/d-{NONCE}")
    }

    fn rw() -> AgentDataMount<'static> {
        AgentDataMount {
            target: TARGET,
            read_only: false,
            subpath: None,
            mounts_of_volume: 1,
        }
    }

    #[test]
    fn admits_exactly_the_connect_agent_home() {
        assert!(trusted_agent_data_volume(
            &home(&device()),
            rw(),
            Some(&config())
        ));
    }

    #[test]
    fn refuses_without_the_config() {
        assert!(!trusted_agent_data_volume(&home(&device()), rw(), None));
    }

    #[test]
    fn refuses_any_other_device() {
        for device in [
            ROOT.to_string(),
            format!("{ROOT}/"),
            format!("{ROOT}/{CP}"),
            format!("{ROOT}/{CP}/{ORG}/{INSTANCE}"),
            format!("{ROOT}/{CP}/{ORG}/{INSTANCE}/d-{NONCE}/extra"),
            format!("{ROOT}/{CP}/{ORG}/{INSTANCE}/d-{NONCE}/"),
            format!("{ROOT}/custody.sqlite"),
            format!("{ROOT}/.trash/{CP}/{ORG}/{INSTANCE}/d-{NONCE}"),
            format!("{ROOT}/{CP}/{ORG}/{INSTANCE}/../{INSTANCE}/d-{NONCE}"),
            format!("{ROOT}/{CP}/{ORG}/{INSTANCE}/d-FEDCBA9876543210"),
            format!("{ROOT}/{CP}/{ORG}/{INSTANCE}/x-{NONCE}"),
            format!("{ROOT}x/{CP}/{ORG}/{INSTANCE}/d-{NONCE}"),
            format!(
                "/run/host_virtiofs/Users/other/.aegis/agent-homes/{CP}/{ORG}/{INSTANCE}/d-{NONCE}"
            ),
            format!("{ROOT}/0123456789ABCDEF/{ORG}/{INSTANCE}/d-{NONCE}"),
            format!("{ROOT}/{CP}/AAAAAAAA-1111-4111-8111-111111111111/{INSTANCE}/d-{NONCE}"),
        ] {
            assert!(
                !trusted_agent_data_volume(&home(&device), rw(), Some(&config())),
                "{device}"
            );
        }
    }

    #[test]
    fn refuses_a_name_not_derived_from_the_device() {
        let other_instance = "33333333-3333-4333-8333-333333333333";
        // The device of another instance under this instance's name.
        let swapped = format!("{ROOT}/{CP}/{ORG}/{other_instance}/d-{NONCE}");
        assert!(!trusted_agent_data_volume(
            &home(&swapped),
            rw(),
            Some(&config())
        ));
        for name in [
            "aegis-connect-agent-000000000000000000000000".to_string(),
            name_for(CP, ORG, INSTANCE).replace(AGENT_HOME_VOLUME_PREFIX, "aegis-connect-x-"),
            format!("{}0", name_for(CP, ORG, INSTANCE)),
        ] {
            let mut volume = home(&device());
            volume.name = name.clone();
            assert!(
                !trusted_agent_data_volume(&volume, rw(), Some(&config())),
                "{name}"
            );
        }
    }

    #[test]
    fn refuses_other_drivers_and_options() {
        let device = device();
        let name = name_for(CP, ORG, INSTANCE);
        for options in [
            vec![
                ("type", "none"),
                ("o", "rbind"),
                ("device", device.as_str()),
            ],
            vec![
                ("type", "none"),
                ("o", "bind,ro"),
                ("device", device.as_str()),
            ],
            vec![("type", "nfs"), ("o", "bind"), ("device", device.as_str())],
            vec![("o", "bind"), ("device", device.as_str())],
            vec![
                ("type", "none"),
                ("o", "bind"),
                ("device", device.as_str()),
                ("size", "1g"),
            ],
        ] {
            assert!(
                !trusted_agent_data_volume(&volume(&name, &options), rw(), Some(&config())),
                "{options:?}"
            );
        }
        let mut other = home(&device);
        other.driver = "nfs".into();
        assert!(!trusted_agent_data_volume(&other, rw(), Some(&config())));
    }

    #[test]
    fn refuses_any_other_mount_shape() {
        let volume = home(&device());
        for mount in [
            AgentDataMount {
                target: "/sandbox",
                ..rw()
            },
            AgentDataMount {
                target: "/sandbox/.aegis/agent-data/sub",
                ..rw()
            },
            AgentDataMount {
                read_only: true,
                ..rw()
            },
            AgentDataMount {
                subpath: Some("d"),
                ..rw()
            },
            AgentDataMount {
                mounts_of_volume: 2,
                ..rw()
            },
        ] {
            assert!(
                !trusted_agent_data_volume(&volume, mount, Some(&config())),
                "{mount:?}"
            );
        }
    }

    #[test]
    fn config_paths_are_absolute_and_normal() {
        assert!(config().validate().is_ok());
        for (root, target) in [
            ("relative/agent-homes", TARGET),
            ("/run/host_virtiofs/x/", TARGET),
            ("/run/host_virtiofs/../x", TARGET),
            ("/", TARGET),
            (ROOT, "/sandbox//agent-data"),
            (ROOT, ""),
        ] {
            assert!(
                TrustedAgentDataConfig {
                    root: root.into(),
                    target: target.into()
                }
                .validate()
                .is_err(),
                "{root} {target}"
            );
        }
    }
}
