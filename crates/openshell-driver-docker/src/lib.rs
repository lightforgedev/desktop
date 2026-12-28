// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Docker compute driver.

#![allow(clippy::result_large_err)]

pub mod connected_folders;
pub use connected_folders::ConnectedFoldersConfig;
pub mod trusted_agent_data;
pub use trusted_agent_data::TrustedAgentDataConfig;
mod image_update;
mod isolation;
pub mod launch;
pub mod otel_tracing;
mod shared;
mod workspace;

use bollard::Docker;
use bollard::errors::Error as BollardError;
use bollard::models::{
    ContainerCreateBody, ContainerState, ContainerStateStatusEnum, ContainerSummary,
    ContainerSummaryStateEnum, ContainerWaitResponse, CreateImageInfo, DeviceRequest, HealthConfig,
    HealthStatusEnum, HostConfig, Mount, MountTmpfsOptions, MountTypeEnum, MountVolumeOptions,
    ProgressDetail, SystemInfo, SystemVersion, VolumeCreateRequest,
};
use bollard::query_parameters::{
    CreateContainerOptionsBuilder, CreateImageOptions, DownloadFromContainerOptionsBuilder,
    ListContainersOptionsBuilder, ListVolumesOptionsBuilder, LogsOptionsBuilder,
    RemoveContainerOptionsBuilder, StopContainerOptionsBuilder, UploadToContainerOptionsBuilder,
};
use bytes::Bytes;
use futures::{Stream, StreamExt};
use openshell_core::config::DEFAULT_STOP_TIMEOUT_SECS;
use openshell_core::driver_mounts;
use openshell_core::driver_utils::{
    CONDITION_EXITED, CONDITION_RUNTIME_RESTART, CONDITION_WORKSPACE_VALIDATION_FAILED,
    LABEL_MANAGED_BY, LABEL_MANAGED_BY_VALUE, LABEL_SANDBOX_ID, LABEL_SANDBOX_NAME,
    LABEL_SANDBOX_NAMESPACE, LABEL_SANDBOX_WORKSPACE, SUPERVISOR_EXIT_WORKSPACE_VALIDATION_FAILED,
    WORKSPACE_VALIDATION_FAILED_MESSAGE, extract_first_tar_entry, supervisor_image_should_refresh,
    temp_extract_container_name, validate_linux_elf_binary,
};
use openshell_core::gpu::{
    CdiGpuDefaultSelector, CdiGpuInventory, CdiGpuSelectionError, driver_gpu_requirements,
    effective_driver_gpu_count, validate_cdi_device_names, validate_cdi_gpu_device_request,
};
use openshell_core::progress::{
    PROGRESS_STEP_PULLING_IMAGE, PROGRESS_STEP_REQUESTING_SANDBOX, PROGRESS_STEP_STARTING_SANDBOX,
    format_bytes, mark_progress_active, mark_progress_complete, mark_progress_detail,
};
use openshell_core::proto::compute::v1::{
    AttachConnectedFolderRequest, AttachConnectedFolderResponse, CpuResourceCapabilities,
    CreateSandboxRequest, CreateSandboxResponse, DeleteSandboxRequest, DeleteSandboxResponse,
    DeleteWorkspaceRequest, DeleteWorkspaceResponse, DetachConnectedFolderRequest,
    DetachConnectedFolderResponse, DriverCondition, DriverConnectedFolder, DriverPlatformEvent,
    DriverSandbox, DriverSandboxStatus, DriverSandboxTemplate, EnsureWorkspaceRequest,
    EnsureWorkspaceResponse, GetCapabilitiesRequest, GetCapabilitiesResponse, GetSandboxRequest,
    GetSandboxResponse, GpuResourceCapabilities, GpuResourceRequirements, ListSandboxesRequest,
    ListSandboxesResponse, MemoryResourceCapabilities, ResourceCapabilities, StartSandboxRequest,
    StartSandboxResponse, StopSandboxRequest, StopSandboxResponse, SuspendSandboxRequest,
    SuspendSandboxResponse, ValidateSandboxCreateRequest, ValidateSandboxCreateResponse,
    WatchSandboxesDeletedEvent, WatchSandboxesEvent, WatchSandboxesPlatformEvent,
    WatchSandboxesRequest, WatchSandboxesSandboxEvent, compute_driver_server::ComputeDriver,
    watch_sandboxes_event,
};
use openshell_core::proto_struct::{deserialize_optional_non_empty_string_list, from_struct};
use openshell_core::{
    AppArmorProfile, Error, ImagePullPolicy, NetworkSupervisorTrustBundle, Result as CoreResult,
    SupervisorIpv6EgressConfig, UpstreamProxyConfig,
};
use openshell_isolation_interface::contract::ResolvedWorkloadIdentity;
use openshell_sandbox_backend::boundary_protocol::{
    BoundaryConfig, GatewayVerificationKey, SandboxRuntimeDescriptor, SandboxTlsClientConfig,
    SandboxTlsServerConfig, generate_sandbox_tls_material,
};
use opentelemetry::trace::TraceContextExt as _;
use sha2::{Digest as _, Sha256};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
#[cfg(unix)]
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;

use openshell_container_runtime::shared_supervisor::SharedSupervisor;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::io::AsyncWriteExt as _;
use tokio::sync::{Mutex, broadcast, mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status};
use tracing::{Instrument as _, debug, info, warn};
use tracing_opentelemetry::OpenTelemetrySpanExt as _;
use url::Url;

const WATCH_BUFFER: usize = 128;
const WATCH_POLL_INTERVAL: Duration = Duration::from_secs(2);
const WATCH_POLL_MAX_BACKOFF: Duration = Duration::from_secs(30);
// The gateway closes a supervisor session as soon as it commits a sandbox to
// Stopping, just before the compute-driver StopSandbox RPC arrives. Give that
// request a bounded opportunity to mark the control exit intentional before
// publishing a fail-closed runtime error.
const SUPERVISOR_INTENTIONAL_SHUTDOWN_GRACE: Duration = Duration::from_secs(1);
// Longer than the supervisor's own bound on stopping its workload, so it
// finishes stopping before Docker kills it.
const SUPERVISOR_STOP_TIMEOUT_SECS: i32 = 10;
const SUPERVISOR_HEALTH_INTERVAL_NS: i64 = 30_000_000_000;
// Docker probes at this interval only before the first healthy result and
// within the start period.
const SUPERVISOR_HEALTH_START_INTERVAL_NS: i64 = 250_000_000;
const SUPERVISOR_HEALTH_TIMEOUT_NS: i64 = 2_000_000_000;
const SUPERVISOR_HEALTH_START_PERIOD_NS: i64 = 60_000_000_000;
const HOST_GATEWAY_RESOLUTION_TIMEOUT: Duration = Duration::from_secs(30);
const HOST_GATEWAY_CLEANUP_TIMEOUT: Duration = Duration::from_secs(10);

const SANDBOX_BINARY_PATH: &str = "/.openshell/runtime/openshell-sandbox";
const SUPERVISOR_IMAGE_CONTROL_BINARY_PATH: &str = "/openshell-supervisor";
const SUPERVISOR_HEALTH_SOCKET_PATH: &str = "/run/openshell/health.sock";
const SUPERVISOR_UID: u32 = 65_534;
const SUPERVISOR_GID: u32 = 65_534;
const BOUNDARY_MOUNT_PATH: &str = "/.openshell/channel";
const BOUNDARY_CONFIG_MOUNT_PATH: &str = "/.openshell/channel/sandbox/bootstrap.json";
const BOUNDARY_CONTROL_MOUNT_PATH: &str = "/.openshell/channel/control";
const BOUNDARY_SOCKET_MOUNT_PATH: &str = "/.openshell/channel/control/supervisor/control.sock";
const BOUNDARY_CERTIFICATE_MOUNT_PATH: &str = "/.openshell/channel/sandbox/server.crt";
const BOUNDARY_PRIVATE_KEY_MOUNT_PATH: &str = "/.openshell/channel/sandbox/server.key";
const SUPERVISOR_STATE_MOUNT_PATH: &str = "/.openshell/supervisor";
const SUPERVISOR_PROXY_AUTH_MOUNT_PATH: &str = "/.openshell/supervisor/upstream-proxy-auth";
const SUPERVISOR_PROXY_CA_BUNDLE_MOUNT_PATH: &str =
    "/.openshell/supervisor/upstream-proxy-ca-bundle.pem";
const PROVIDER_SPIFFE_WORKLOAD_API_SOCKET_MOUNT_DIR: &str =
    openshell_core::driver_utils::PROVIDER_SPIFFE_WORKLOAD_API_SOCKET_MOUNT_DIR;
const DRIVER_ADMITTED_BACKEND: &str = openshell_sandbox_backend::BACKEND_NAME;
const LABEL_ISOLATION_BACKEND: &str = "openshell.ai/isolation-backend";
const LABEL_ISOLATION_BACKEND_OPEN_SHELL: &str = openshell_sandbox_backend::BACKEND_NAME;
const LABEL_ISOLATION_ROLE: &str = "openshell.ai/isolation-role";
const LABEL_ISOLATION_ROLE_SANDBOX: &str = "sandbox";
const LABEL_ISOLATION_ROLE_SUPERVISOR: &str = "supervisor";
const LABEL_ISOLATION_ROLE_STAGING: &str = "staging";
const LABEL_ISOLATION_ROLE_IDENTITY: &str = "identity";
const LABEL_SHARED_SUPERVISOR: &str = "openshell.ai/shared-supervisor";
const RUNTIME_DESCRIPTOR_FILE: &str = "runtime-descriptor.json";
const MAIN_PROCESS_SPEC_FILE: &str = "main-process.json";
const WORKSPACE_ROOT_FILE: &str = "workspace-root";
const BOUNDARY_CONFIG_FILE: &str = "boundary-bootstrap.json";
const BOUNDARY_CERTIFICATE_FILE: &str = "boundary-server.crt";
const BOUNDARY_PRIVATE_KEY_FILE: &str = "boundary-server.key";
const SUPERVISOR_AUTH_BUNDLE_FILE: &str = "supervisor-auth.json";
const START_GENERATION_FILE: &str = "start-generation";
const HOST_OPEN_SHELL_INTERNAL: &str = "host.openshell.internal";
const HOST_DOCKER_INTERNAL: &str = "host.docker.internal";
/// Fixed in-container path for the gateway-owned additional destination trust.
/// It is mounted only into the separate trusted supervisor container.
const ADDITIONAL_CA_MOUNT_PATH: &str = openshell_core::driver_utils::ADDITIONAL_CA_MOUNT_PATH;

fn provisioning_span(
    parent: &opentelemetry::Context,
    sandbox: &DriverSandbox,
    image_ref: &str,
) -> tracing::Span {
    let span = tracing::info_span!(
        parent: None,
        "docker.provision",
        otel.name = "docker.provision",
        otel.status_code = tracing::field::Empty,
        sandbox.id = %sandbox.id,
        sandbox.name = %sandbox.name,
        image.ref = %image_ref,
    );
    let parent_span_context = parent.span().span_context().clone();
    if parent_span_context.is_valid() {
        let parent = opentelemetry::Context::new().with_remote_span_context(parent_span_context);
        let _ = span.set_parent(parent);
    }
    span
}

/// Operator-owned networking mode for the trusted supervisor companion.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DockerSupervisorNetworkMode {
    /// Use the default host networking mode.
    Auto,
    #[default]
    Host,
    Bridge,
}

/// Gateway-local configuration for the Docker compute driver.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
#[allow(clippy::struct_excessive_bools)] // Independent operator settings.
pub struct DockerComputeConfig {
    /// Permit caller-supplied driver JSON. Does not waive resource admission.
    pub allow_driver_config: bool,
    /// Operator-owned external attachment approval policy.
    pub resource_admission: openshell_core::resource_admission::ResourceAdmissionConfig,
    /// Docker API Unix socket. When unset, use the socket selected by gateway
    /// auto-detection, falling back to `/var/run/docker.sock` for an explicitly
    /// configured Docker driver.
    pub socket_path: Option<PathBuf>,

    /// Default OCI image for sandboxes.
    pub default_image: String,

    /// Image pull policy for sandbox images.
    pub image_pull_policy: ImagePullPolicy,

    /// Value of the `openshell.sandbox_namespace` label applied to Docker sandboxes.
    pub sandbox_label: String,

    /// Gateway gRPC endpoint the sandbox connects back to.
    pub grpc_endpoint: String,

    /// Networking mode for the supervisor only. Workloads always use network=none.
    pub supervisor_network_mode: DockerSupervisorNetworkMode,

    /// Override the trusted host address. Bridge mode otherwise resolves Docker's host-gateway.
    pub host_gateway_ip: Option<IpAddr>,

    /// OTLP exports passed to supervisors. The gateway supplies them from
    /// `[otlp]`; driver TOML cannot set them.
    #[serde(skip)]
    pub supervisor_otlp: openshell_core::sandbox_env::SupervisorOtlp,

    /// Gateway name passed to supervisors for their telemetry. The gateway
    /// supplies its own name; driver TOML cannot set it.
    #[serde(skip)]
    pub supervisor_gateway_name: Option<String>,

    /// Required host path to the static Linux `openshell-sandbox` binary.
    ///
    /// `supervisor_bin` is the deprecated name of this key.
    #[serde(alias = "supervisor_bin")]
    pub sandbox_runtime_path: Option<PathBuf>,

    /// Removed. This image no longer supplies the sandbox binary; use
    /// `sandbox_runtime_path`. The key stays accepted so an existing table gets
    /// a message that says so instead of an unknown-field error.
    pub sandbox_runtime_image: Option<String>,

    /// Image containing the trusted `openshell-supervisor` binary.
    pub supervisor_image: Option<String>,

    /// Host-side CA certificate for sandbox-to-gateway TLS.
    pub guest_tls_ca: Option<PathBuf>,

    /// Deprecated. Sandboxes authenticate with bearer tokens and must not
    /// receive a user client certificate.
    pub guest_tls_cert: Option<PathBuf>,

    /// Deprecated. Sandboxes authenticate with bearer tokens and must not
    /// receive a user client private key.
    pub guest_tls_key: Option<PathBuf>,

    /// Unix socket path used for interactive sandbox access.
    pub ssh_socket_path: String,

    /// Container cgroup PID limit for Docker-managed sandboxes.
    ///
    /// Omit the field to use `OpenShell`'s default sandbox process limit.
    /// Explicit zero is invalid.
    #[serde(
        default = "openshell_core::config::default_sandbox_pids_limit",
        skip_serializing_if = "Option::is_none"
    )]
    pub sandbox_pids_limit: Option<std::num::NonZeroI64>,

    /// Allow sandbox requests to attach host bind mounts through
    /// `template.driver_config`.
    #[serde(default)]
    pub enable_bind_mounts: bool,

    /// Give newly created default /sandbox workspaces dedicated persistent storage.
    /// Existing writable-layer workspaces are not migrated by this setting.
    pub persist_workspace: bool,

    /// Give every new sandbox a driver-owned read-only share at
    /// `<workspace>/connected` and allow `AttachConnectedFolder`. Independent
    /// of `enable_bind_mounts`.
    #[serde(default)]
    pub enable_connected_folders: bool,

    /// Host path policy and helper image for connected folders.
    #[serde(default)]
    pub connected_folders: ConnectedFoldersConfig,

    /// AEGIS Connect agent homes: admits exactly a Connect agent-home bind-backed
    /// volume at its fixed target without `enable_bind_mounts`
    /// ([`trusted_agent_data::trusted_agent_data_volume`]). Absent: no such admission.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trusted_agent_data: Option<TrustedAgentDataConfig>,

    /// Corporate forward-proxy settings supplied to the supervisor.
    #[serde(flatten)]
    pub upstream_proxy: UpstreamProxyConfig,

    /// Gateway-host PEM CA bundle for a corporate proxy or, without a proxy,
    /// for direct connections to private upstreams.
    pub proxy_ca_bundle: Option<PathBuf>,
    /// Policy DNS IPv6 egress mode and NAT64 prefixes supplied to the
    /// supervisor.
    #[serde(flatten)]
    pub ipv6_egress: SupervisorIpv6EgressConfig,

    /// Host UNIX socket projected into the supervisor for provider identity.
    pub provider_spiffe_workload_api_socket: Option<PathBuf>,

    /// `AppArmor` confinement requested for the workload container.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_armor_profile: Option<AppArmorProfile>,

    /// Shared supervisor that replaces the per-sandbox supervisor container.
    /// Set by the hosting process, never by configuration.
    #[serde(skip)]
    pub shared_supervisor: Option<Arc<dyn SharedSupervisor>>,
}

impl DockerComputeConfig {
    /// Validate startup configuration without connecting to Docker.
    pub fn validate_configuration(&self, gateway_bind_address: SocketAddr) -> CoreResult<()> {
        self.validate_table()?;
        if gateway_bind_address.port() == 0 {
            return Err(Error::config(
                "docker compute driver requires a fixed non-zero gateway bind port",
            ));
        }
        Ok(())
    }

    /// Resolve the required sandbox binary before driver startup.
    pub fn required_sandbox_runtime_path(&self) -> Result<&Path, String> {
        let removed_image_is_set =
            openshell_container_runtime::removed_settings::sandbox_runtime_image_is_set(
                self.sandbox_runtime_image.as_deref(),
            );
        if let Some(path) = self.sandbox_runtime_path.as_deref() {
            if removed_image_is_set {
                tracing::warn!(
                    "{}",
                    openshell_container_runtime::removed_settings::SANDBOX_RUNTIME_IMAGE_REMOVED
                );
            }
            return Ok(path);
        }
        let mut message = "sandbox_runtime_path is required: set it in \
             [openshell.drivers.docker] or pass --sandbox-runtime-path"
            .to_string();
        if removed_image_is_set {
            message.push_str(". ");
            message.push_str(
                openshell_container_runtime::removed_settings::SANDBOX_RUNTIME_IMAGE_REMOVED,
            );
        }
        Err(message)
    }

    /// Apply the standalone driver flag over the table.
    pub fn override_sandbox_runtime_path(&mut self, value: Option<PathBuf>) {
        if let Some(path) = value.filter(|path| !path.as_os_str().is_empty()) {
            self.sandbox_runtime_path = Some(path);
        }
    }

    /// The checks that need neither the gateway nor Docker: everything about
    /// the operator's table.
    pub fn validate_table(&self) -> CoreResult<()> {
        self.resource_admission.validate().map_err(Error::config)?;
        if let Some(socket_path) = self.socket_path.as_deref()
            && socket_path.to_str().is_none()
        {
            return Err(Error::config(format!(
                "Docker socket path is not valid UTF-8: {}",
                socket_path.display()
            )));
        }
        validate_sandbox_pids_limit(self.sandbox_pids_limit)?;
        validate_image_pull_policy(self.image_pull_policy)?;
        self.upstream_proxy.validate().map_err(Error::config)?;
        validate_docker_proxy_auth_file(&self.upstream_proxy)?;
        validate_docker_proxy_ca_bundle(self)?;
        if let Some(trusted) = &self.trusted_agent_data {
            trusted.validate().map_err(Error::config)?;
        }
        if self.enable_connected_folders {
            self.connected_folders.validate().map_err(Error::config)?;
        }
        self.ipv6_egress.validate().map_err(Error::config)?;
        if let Some(socket) = self.provider_spiffe_workload_api_socket.as_deref() {
            openshell_core::driver_utils::validate_provider_spiffe_unix_socket(socket)
                .map_err(Error::config)?;
        }
        Ok(())
    }
}

impl Default for DockerComputeConfig {
    fn default() -> Self {
        Self {
            socket_path: None,
            allow_driver_config: false,
            resource_admission:
                openshell_core::resource_admission::ResourceAdmissionConfig::default(),
            default_image: openshell_core::image::default_sandbox_image(),
            image_pull_policy: ImagePullPolicy::default(),
            sandbox_label: "default".to_string(),
            grpc_endpoint: String::new(),
            supervisor_network_mode: DockerSupervisorNetworkMode::Host,
            host_gateway_ip: None,
            supervisor_otlp: openshell_core::sandbox_env::SupervisorOtlp::default(),
            supervisor_gateway_name: None,
            sandbox_runtime_path: None,
            sandbox_runtime_image: None,
            supervisor_image: None,
            guest_tls_ca: None,
            guest_tls_cert: None,
            guest_tls_key: None,
            ssh_socket_path: openshell_core::container_paths::SSH_SOCKET_PATH.to_string(),
            sandbox_pids_limit: openshell_core::config::default_sandbox_pids_limit(),
            enable_bind_mounts: false,
            enable_connected_folders: false,
            connected_folders: ConnectedFoldersConfig::default(),
            trusted_agent_data: None,

            persist_workspace: false,
            upstream_proxy: UpstreamProxyConfig::default(),
            proxy_ca_bundle: None,
            ipv6_egress: SupervisorIpv6EgressConfig::default(),
            provider_spiffe_workload_api_socket: None,
            app_armor_profile: None,
            shared_supervisor: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DockerGuestTlsPaths {
    pub(crate) ca: PathBuf,
}

#[derive(Debug, Clone)]
struct DockerDriverRuntimeConfig {
    allow_driver_config: bool,
    resource_admission: openshell_core::resource_admission::ResourceAdmissionConfig,
    default_image: String,
    image_pull_policy: ImagePullPolicy,
    sandbox_namespace: String,
    stop_timeout_secs: u32,
    log_level: String,
    sandbox_binary: Arc<Vec<u8>>,
    supervisor_image_id: String,
    supervisor_grpc_endpoint: String,
    supervisor_network_mode: DockerSupervisorNetworkMode,
    supervisor_endpoint_explicit: bool,
    bridge_default_endpoint: Option<String>,
    host_gateway_ip: Option<IpAddr>,
    supervisor_otlp: openshell_core::sandbox_env::SupervisorOtlp,
    supervisor_gateway_name: Option<String>,
    ssh_socket_path: String,
    guest_tls: Option<DockerGuestTlsPaths>,
    gpu: DockerGpuRuntimeCapabilities,
    sandbox_pids_limit: Option<std::num::NonZeroI64>,
    enable_bind_mounts: bool,
    trusted_agent_data: Option<TrustedAgentDataConfig>,
    workspace_storage: workspace::Storage,
    upstream_proxy: UpstreamProxyConfig,
    proxy_ca_bundle: Option<PathBuf>,
    ipv6_egress: SupervisorIpv6EgressConfig,
    provider_spiffe_workload_api_socket: Option<PathBuf>,
    app_armor_profile: Option<AppArmorProfile>,
    connected_folders: Option<Arc<ConnectedFoldersRuntime>>,
    /// Immutable gateway-normalized additional destination trust. This is
    /// deliberately separate from `DockerComputeConfig` and sandbox input.
    network_trust: Option<NetworkSupervisorTrustBundle>,
    /// Shared supervisor that replaces the per-sandbox supervisor container.
    shared_supervisor: Option<Arc<dyn SharedSupervisor>>,
}

/// Effective connected folder settings after the startup self-test.
#[derive(Debug)]
struct ConnectedFoldersRuntime {
    policy: connected_folders::FolderPolicy,
    host_kind: connected_folders::DockerHostKind,
    helper_image: String,
}

#[derive(Debug, Clone, Copy)]
struct DockerGpuRuntimeCapabilities {
    cdi_supported: bool,
    wsl_all_gpu_fallback_enabled: bool,
}

#[derive(Clone)]
pub struct DockerComputeDriver {
    docker: Arc<Docker>,
    config: DockerDriverRuntimeConfig,
    events: broadcast::Sender<WatchSandboxesEvent>,
    pending: Arc<Mutex<HashMap<String, PendingSandboxRecord>>>,
    gpu_selector: Arc<CdiGpuDefaultSelector>,
    lifecycle_event_fences: DockerLifecycleEventFences,
    control_processes: Arc<Mutex<HashMap<String, DockerControlProcess>>>,
    runtime_failures: Arc<Mutex<HashMap<String, DockerRuntimeFailure>>>,
    image_update_gates: Arc<image_update::Gates>,
}

pub(crate) enum DockerControlProcess {
    Dedicated {
        supervisor_id: String,
        shutdown: Option<oneshot::Sender<()>>,
        intentional_shutdown: Arc<AtomicBool>,
        task: JoinHandle<()>,
    },
    Shared {
        supervisor: Arc<dyn SharedSupervisor>,
        sandbox_id: String,
    },
}

impl DockerControlProcess {
    fn is_active(&self) -> bool {
        match self {
            Self::Dedicated { task, .. } => !task.is_finished(),
            Self::Shared { .. } => true,
        }
    }
}

#[derive(Clone)]
struct DockerRuntimeFailure {
    reason: &'static str,
    message: String,
}

#[derive(Clone)]
struct DockerRuntimeFailureContext {
    docker: Arc<Docker>,
    events: broadcast::Sender<WatchSandboxesEvent>,
    failures: Arc<Mutex<HashMap<String, DockerRuntimeFailure>>>,
    sandbox: DriverSandbox,
    sandbox_namespace: String,
    container_id: String,
    stop_timeout_secs: u32,
}

/// Per-sandbox container exit timestamps that fence snapshots from an earlier run.
///
/// Docker's polling loop can observe the stopped container before a restart and
/// publish that snapshot after the gateway has moved the sandbox to `Starting`.
/// Comparing the container's transition timestamp prevents that old observation
/// from regressing the new lifecycle operation to `Error`.
#[derive(Clone, Debug, Default)]
struct DockerLifecycleEventFences {
    state: Arc<std::sync::Mutex<DockerLifecycleFenceState>>,
}

#[derive(Debug, Default)]
struct DockerLifecycleFenceState {
    previous_finished_at: HashMap<String, String>,
    starts_in_progress: HashSet<String>,
    stops_requested: HashSet<String>,
}

impl DockerLifecycleEventFences {
    fn begin_start(&self, sandbox_id: &str) {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .starts_in_progress
            .insert(sandbox_id.to_string());
    }

    fn finish_start(&self, sandbox_id: &str) {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .starts_in_progress
            .remove(sandbox_id);
    }

    fn start_in_progress(&self, sandbox_id: &str) -> bool {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .starts_in_progress
            .contains(sandbox_id)
    }

    fn request_stop(&self, sandbox_id: &str, sandbox_name: &str) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !sandbox_id.is_empty() {
            state.stops_requested.insert(format!("id:{sandbox_id}"));
        }
        if !sandbox_name.is_empty() {
            state.stops_requested.insert(format!("name:{sandbox_name}"));
        }
    }

    fn clear_stop(&self, sandbox_id: &str, sandbox_name: &str) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !sandbox_id.is_empty() {
            state.stops_requested.remove(&format!("id:{sandbox_id}"));
        }
        if !sandbox_name.is_empty() {
            state
                .stops_requested
                .remove(&format!("name:{sandbox_name}"));
        }
    }

    fn stop_requested(&self, sandbox_id: &str, sandbox_name: &str) -> bool {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (!sandbox_id.is_empty() && state.stops_requested.contains(&format!("id:{sandbox_id}")))
            || (!sandbox_name.is_empty()
                && state
                    .stops_requested
                    .contains(&format!("name:{sandbox_name}")))
    }

    fn record_previous_exit(&self, sandbox_id: &str, finished_at: Option<&str>) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match finished_at.filter(|finished_at| !finished_at.is_empty()) {
            Some(finished_at) => {
                state
                    .previous_finished_at
                    .insert(sandbox_id.to_string(), finished_at.to_string());
            }
            None => {
                state.previous_finished_at.remove(sandbox_id);
            }
        }
    }

    fn previous_exit(&self, sandbox_id: &str) -> Option<String> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .previous_finished_at
            .get(sandbox_id)
            .cloned()
    }

    fn remove(&self, sandbox_id: &str, sandbox_name: &str) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.previous_finished_at.remove(sandbox_id);
        state.starts_in_progress.remove(sandbox_id);
        state.stops_requested.remove(&format!("id:{sandbox_id}"));
        state
            .stops_requested
            .remove(&format!("name:{sandbox_name}"));
    }
}

struct PendingSandboxRecord {
    sandbox: DriverSandbox,
    task: Option<JoinHandle<()>>,
}

/// What attaching one connected folder did to the running sandbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AttachOutcome {
    /// The folder is live in a running sandbox.
    live: bool,
    /// The attach stopped the workload (a busy folder) to release the mount.
    workload_stopped: bool,
}

/// Whether the start of an already running sandbox must start the workload
/// again after replaying its folders: replay reported stopping it, or the
/// container is no longer running whatever was reported.
fn workload_needs_restart(workload_stopped: bool, running: bool) -> bool {
    workload_stopped || !running
}

enum RetainedWorkload {
    SameSession,
    Missing,
    Stopped { finished_at: Option<String> },
}

#[derive(Debug, Clone)]
struct DockerProvisioningFailure {
    reason: &'static str,
    message: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DockerImageMetadata {
    id: String,
    user: String,
    working_dir: String,
    volumes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DockerPasswdEntry {
    name: String,
    uid: u32,
    gid: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DockerGroupEntry {
    name: String,
    gid: u32,
    members: Vec<String>,
}

fn parse_docker_passwd(bytes: &[u8]) -> Result<Vec<DockerPasswdEntry>, Status> {
    let contents = std::str::from_utf8(bytes).map_err(|error| {
        Status::failed_precondition(format!("image /etc/passwd is not UTF-8: {error}"))
    })?;
    let mut entries = Vec::new();
    for (index, line) in contents.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields = line.split(':').collect::<Vec<_>>();
        if fields.len() < 4 || fields[0].is_empty() {
            return Err(Status::failed_precondition(format!(
                "image /etc/passwd line {} is malformed",
                index + 1
            )));
        }
        let uid = fields[2].parse::<u32>().map_err(|_| {
            Status::failed_precondition(format!(
                "image /etc/passwd line {} has an invalid UID",
                index + 1
            ))
        })?;
        let gid = fields[3].parse::<u32>().map_err(|_| {
            Status::failed_precondition(format!(
                "image /etc/passwd line {} has an invalid GID",
                index + 1
            ))
        })?;
        entries.push(DockerPasswdEntry {
            name: fields[0].to_string(),
            uid,
            gid,
        });
    }
    Ok(entries)
}

fn parse_docker_group(bytes: &[u8]) -> Result<Vec<DockerGroupEntry>, Status> {
    let contents = std::str::from_utf8(bytes).map_err(|error| {
        Status::failed_precondition(format!("image /etc/group is not UTF-8: {error}"))
    })?;
    let mut entries = Vec::new();
    for (index, line) in contents.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields = line.split(':').collect::<Vec<_>>();
        if fields.len() < 4 || fields[0].is_empty() {
            return Err(Status::failed_precondition(format!(
                "image /etc/group line {} is malformed",
                index + 1
            )));
        }
        let gid = fields[2].parse::<u32>().map_err(|_| {
            Status::failed_precondition(format!(
                "image /etc/group line {} has an invalid GID",
                index + 1
            ))
        })?;
        entries.push(DockerGroupEntry {
            name: fields[0].to_string(),
            gid,
            members: fields[3]
                .split(',')
                .filter(|member| !member.is_empty())
                .map(str::to_string)
                .collect(),
        });
    }
    Ok(entries)
}

fn resolve_numeric_or_named_user<'a>(
    selector: &str,
    passwd: &'a [DockerPasswdEntry],
) -> Result<(u32, Option<&'a DockerPasswdEntry>), Status> {
    if let Ok(uid) = selector.parse::<u32>() {
        return Ok((uid, passwd.iter().find(|entry| entry.uid == uid)));
    }
    let entry = passwd
        .iter()
        .find(|entry| entry.name == selector)
        .ok_or_else(|| {
            Status::failed_precondition(format!(
                "workload user '{selector}' does not exist in the pinned image"
            ))
        })?;
    Ok((entry.uid, Some(entry)))
}

fn resolve_numeric_or_named_group(
    selector: &str,
    groups: &[DockerGroupEntry],
) -> Result<u32, Status> {
    if let Ok(gid) = selector.parse::<u32>() {
        return Ok(gid);
    }
    groups
        .iter()
        .find(|entry| entry.name == selector)
        .map(|entry| entry.gid)
        .ok_or_else(|| {
            Status::failed_precondition(format!(
                "workload group '{selector}' does not exist in the pinned image"
            ))
        })
}

fn resolve_docker_identity_from_accounts(
    sandbox: &DriverSandbox,
    image: &DockerImageMetadata,
    passwd_bytes: &[u8],
    group_bytes: &[u8],
) -> Result<ResolvedWorkloadIdentity, Status> {
    let passwd = parse_docker_passwd(passwd_bytes)?;
    let groups = parse_docker_group(group_bytes)?;
    let request = sandbox
        .spec
        .as_ref()
        .and_then(|spec| spec.workload_identity.as_ref());
    let requested_user = request.map_or("", |request| request.user.trim());
    let requested_group = request.map_or("", |request| request.group.trim());
    let (image_user, image_group) = image.user.split_once(':').unwrap_or((&image.user, ""));
    let user_selector = if requested_user.is_empty() {
        image_user.trim()
    } else {
        requested_user
    };
    if user_selector.is_empty() {
        // The image declares no USER (for example, a minimal base image) and the policy
        // requested none. Synthesize a numeric non-root identity instead of
        // rejecting, matching the Podman driver's USER-less default and the
        // numeric-identity behavior of the Kubernetes and VM drivers.
        return ResolvedWorkloadIdentity::new(
            openshell_core::sandbox_env::DEFAULT_SANDBOX_UID,
            openshell_core::sandbox_env::DEFAULT_SANDBOX_GID,
            Vec::new(),
            "default".to_string(),
            image.id.clone(),
        )
        .map_err(|error| Status::failed_precondition(error.to_string()));
    }
    let (uid, passwd_entry) = resolve_numeric_or_named_user(user_selector, &passwd)?;
    let username = passwd_entry.map(|entry| entry.name.as_str());
    let group_selector = if requested_group.is_empty() {
        image_group.trim()
    } else {
        requested_group
    };
    let gid = if group_selector.is_empty() {
        passwd_entry.map(|entry| entry.gid).ok_or_else(|| {
            Status::failed_precondition(format!(
                "numeric workload UID {uid} has no passwd entry; configure process.run_as_group"
            ))
        })?
    } else {
        resolve_numeric_or_named_group(group_selector, &groups)?
    };
    let supplementary_gids = username.map_or_else(Vec::new, |username| {
        groups
            .iter()
            .filter(|entry| {
                entry.gid != gid && entry.members.iter().any(|member| member == username)
            })
            .map(|entry| entry.gid)
            .collect()
    });
    let source = if !requested_user.is_empty() || !requested_group.is_empty() {
        "policy"
    } else {
        "image"
    };
    ResolvedWorkloadIdentity::new(
        uid,
        gid,
        supplementary_gids,
        source.to_string(),
        image.id.clone(),
    )
    .map_err(|error| Status::failed_precondition(error.to_string()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct DockerResourceLimits {
    nano_cpus: Option<i64>,
    memory_bytes: Option<i64>,
}

#[derive(Debug, Clone, Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
struct DockerSandboxDriverConfig {
    #[serde(
        default,
        deserialize_with = "deserialize_optional_non_empty_string_list"
    )]
    cdi_devices: Option<Vec<String>>,
    mounts: Vec<DockerDriverMountConfig>,
}

struct ValidatedDockerSandbox<'a> {
    template: &'a DriverSandboxTemplate,
    driver_config: DockerSandboxDriverConfig,
    gpu_requirements: Option<&'a GpuResourceRequirements>,
}

impl DockerSandboxDriverConfig {
    fn from_template(template: &DriverSandboxTemplate) -> Result<Self, String> {
        let Some(config) = template.driver_config.as_ref() else {
            return Ok(Self::default());
        };

        from_struct(config).map_err(|err| format!("invalid docker driver_config: {err}"))
    }
}

use openshell_core::driver_mounts::SelinuxLabel;

#[derive(Debug, Clone, serde::Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum DockerDriverMountConfig {
    Bind {
        source: String,
        target: String,
        #[serde(default = "default_true")]
        read_only: bool,
        #[serde(default)]
        selinux_label: Option<SelinuxLabel>,
    },
    Volume {
        source: String,
        target: String,
        #[serde(default = "default_true")]
        read_only: bool,
        /// Docker `VolumeOptions.NoCopy`: do not populate an empty volume
        /// from the image content at `target`.
        #[serde(default)]
        no_copy: bool,
        #[serde(default)]
        subpath: Option<String>,
    },
    Tmpfs {
        target: String,
        #[serde(default)]
        options: Vec<String>,
        #[serde(default)]
        size_bytes: Option<f64>,
        #[serde(default)]
        mode: Option<f64>,
    },
    Image {
        source: String,
        target: String,
        #[serde(default = "default_true")]
        read_only: bool,
        #[serde(default)]
        subpath: Option<String>,
    },
}

fn default_true() -> bool {
    true
}

type WatchStream =
    Pin<Box<dyn Stream<Item = Result<WatchSandboxesEvent, Status>> + Send + 'static>>;

/// Return the first responsive local Docker API socket.
#[must_use]
pub fn detect_socket() -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if let Ok(host) = std::env::var("DOCKER_HOST")
        && let Some(path) = host.trim().strip_prefix("unix://")
        && !path.is_empty()
    {
        candidates.push(PathBuf::from(path));
    }
    candidates.push(PathBuf::from("/var/run/docker.sock"));
    if let Some(home) = std::env::var_os("HOME") {
        candidates.push(PathBuf::from(home).join(".docker/run/docker.sock"));
    }
    if let Some(runtime_dir) = std::env::var_os("XDG_RUNTIME_DIR") {
        candidates.push(PathBuf::from(runtime_dir).join("docker.sock"));
    }
    openshell_core::local_api_socket::first_responsive_socket(&candidates, |response| {
        openshell_core::local_api_socket::http_response_is_success(response)
            && openshell_core::local_api_socket::contains_ascii(response, b"Api-Version:")
            && !openshell_core::local_api_socket::contains_ascii(response, b"Libpod-Api-Version:")
    })
}

#[must_use]
pub fn is_available() -> bool {
    detect_socket().is_some()
}

impl DockerComputeDriver {
    pub async fn new(
        gateway_bind_address: SocketAddr,
        gateway_log_level: &str,
        docker_config: &DockerComputeConfig,
        network_trust: Option<NetworkSupervisorTrustBundle>,
    ) -> CoreResult<Self> {
        docker_config.validate_configuration(gateway_bind_address)?;
        let path = docker_config
            .required_sandbox_runtime_path()
            .map_err(Error::config)?;
        let sandbox_binary = Arc::new(load_sandbox_binary(path).await?);
        let socket_path = docker_config
            .socket_path
            .clone()
            .or_else(detect_socket)
            .unwrap_or_else(|| PathBuf::from("/var/run/docker.sock"));
        let socket_path_str = socket_path.to_str().ok_or_else(|| {
            Error::config(format!(
                "Docker socket path is not valid UTF-8: {}",
                socket_path.display()
            ))
        })?;
        let docker =
            Docker::connect_with_socket(socket_path_str, 120, bollard::API_DEFAULT_VERSION)
                .map_err(|err| {
                    Error::execution(format!("failed to create Docker client: {err}"))
                })?;
        let version = docker.version().await.map_err(|err| {
            Error::execution(format!("failed to query Docker daemon version: {err}"))
        })?;
        if let Some(warning) = unsupported_docker_engine_warning(&version) {
            warn!("{warning}");
        }
        let info = docker.info().await.map_err(|err| {
            Error::execution(format!("failed to query Docker daemon info: {err}"))
        })?;
        let cdi_supported = info
            .cdi_spec_dirs
            .as_ref()
            .is_some_and(|dirs| !dirs.is_empty());
        let cdi_gpu_inventory = docker_cdi_gpu_inventory(&info);
        let wsl_all_gpu_fallback_enabled = docker_info_reports_wsl2(&info);
        let gpu = DockerGpuRuntimeCapabilities {
            cdi_supported,
            wsl_all_gpu_fallback_enabled,
        };
        validate_docker_app_armor_profile(docker_config.app_armor_profile.as_ref(), &info)?;
        let gateway_port = gateway_bind_address.port();
        let supervisor_endpoint_explicit = !docker_config.grpc_endpoint.trim().is_empty();
        let bridge_default_endpoint = default_docker_bridge_endpoint(
            gateway_bind_address,
            docker_guest_tls_configured(docker_config),
            info.operating_system
                .as_deref()
                .is_some_and(|os| os.to_ascii_lowercase().contains("docker desktop")),
        );
        let mut docker_config = docker_config.clone();
        if docker_config.grpc_endpoint.trim().is_empty() {
            docker_config.grpc_endpoint = default_docker_supervisor_grpc_endpoint(
                gateway_port,
                docker_guest_tls_configured(&docker_config),
            );
        }
        Url::parse(&docker_config.grpc_endpoint).map_err(|error| {
            Error::config(format!(
                "invalid docker grpc_endpoint '{}': {error}",
                docker_config.grpc_endpoint
            ))
        })?;
        let supervisor_grpc_endpoint = docker_config.grpc_endpoint.clone();
        let supervisor_image = docker_config
            .supervisor_image
            .clone()
            .unwrap_or_else(openshell_core::config::default_supervisor_image);
        let supervisor_image_id = ensure_supervisor_image(&docker, &supervisor_image).await?;
        let host_gateway_ip = if let Some(ip) = docker_config.host_gateway_ip {
            Some(validate_docker_host_gateway_ip(
                ip,
                docker_config.supervisor_network_mode,
            )?)
        } else if docker_config.supervisor_network_mode == DockerSupervisorNetworkMode::Bridge
            || Url::parse(&supervisor_grpc_endpoint).is_ok_and(|endpoint| {
                matches!(endpoint.host(), Some(url::Host::Domain(host)) if host.eq_ignore_ascii_case(HOST_DOCKER_INTERNAL))
            })
        {
            Some(resolve_docker_host_gateway(&docker, &supervisor_image_id, &docker_config.sandbox_label).await?)
        } else {
            docker_supervisor_host_address(&supervisor_grpc_endpoint)
        };
        let guest_tls = docker_guest_tls_paths(&docker_config)?;
        let shared_supervisor = if docker_config.supervisor_network_mode
            == DockerSupervisorNetworkMode::Bridge
        {
            if docker_config.shared_supervisor.is_some() {
                info!(
                    "Docker supervisor_network_mode=bridge requires a dedicated bridge supervisor container; disabling shared supervision"
                );
            }
            None
        } else if let Some(shared) = docker_config.shared_supervisor.clone() {
            if verify_docker_shared_control_dir_access(
                &docker,
                &supervisor_image_id,
                &docker_config.sandbox_label,
                shared.as_ref(),
            )
            .await
            {
                Some(shared)
            } else {
                warn!(
                    "Docker daemon cannot access the gateway's shared control directory; falling back to dedicated per-sandbox supervisor containers"
                );
                None
            }
        } else {
            None
        };
        let connected_folders = if docker_config.enable_connected_folders {
            init_connected_folders(&docker, &docker_config, &info)
                .await
                .map(Arc::new)
        } else {
            None
        };
        let driver = Self {
            docker: Arc::new(docker),
            config: DockerDriverRuntimeConfig {
                default_image: docker_config.default_image.clone(),
                image_pull_policy: docker_config.image_pull_policy,
                sandbox_namespace: docker_config.sandbox_label.clone(),
                stop_timeout_secs: DEFAULT_STOP_TIMEOUT_SECS,
                log_level: gateway_log_level.to_string(),
                sandbox_binary,
                supervisor_image_id,
                supervisor_grpc_endpoint,
                supervisor_otlp: docker_config.supervisor_otlp.clone(),
                supervisor_network_mode: docker_config.supervisor_network_mode,
                supervisor_endpoint_explicit,
                bridge_default_endpoint,
                host_gateway_ip,
                supervisor_gateway_name: docker_config.supervisor_gateway_name.clone(),
                ssh_socket_path: docker_config.ssh_socket_path.clone(),
                guest_tls,
                gpu,
                sandbox_pids_limit: docker_config.sandbox_pids_limit,
                enable_bind_mounts: docker_config.enable_bind_mounts,
                trusted_agent_data: docker_config.trusted_agent_data.clone(),
                workspace_storage: if docker_config.persist_workspace {
                    workspace::Storage::Persistent
                } else {
                    workspace::Storage::WritableLayer
                },
                allow_driver_config: docker_config.allow_driver_config,
                resource_admission: docker_config.resource_admission.clone(),
                upstream_proxy: docker_config.upstream_proxy.clone(),
                proxy_ca_bundle: docker_config.proxy_ca_bundle.clone(),
                ipv6_egress: docker_config.ipv6_egress.clone(),
                provider_spiffe_workload_api_socket: docker_config
                    .provider_spiffe_workload_api_socket
                    .clone(),
                app_armor_profile: docker_config.app_armor_profile.clone(),
                connected_folders,
                network_trust,
                shared_supervisor,
            },
            events: broadcast::channel(WATCH_BUFFER).0,
            pending: Arc::new(Mutex::new(HashMap::new())),
            gpu_selector: Arc::new(CdiGpuDefaultSelector::new(
                cdi_gpu_inventory,
                gpu.wsl_all_gpu_fallback_enabled,
            )),
            lifecycle_event_fences: DockerLifecycleEventFences::default(),
            control_processes: Arc::new(Mutex::new(HashMap::new())),
            runtime_failures: Arc::new(Mutex::new(HashMap::new())),
            image_update_gates: Arc::new(image_update::Gates::default()),
        };

        Box::pin(driver.reconcile_runtime_resources_at_startup())
            .await
            .map_err(|error| {
                Error::config(format!(
                    "failed to reconcile Docker isolation resources: {}",
                    error.message()
                ))
            })?;

        let poll_driver = driver.clone();
        tokio::spawn(async move {
            poll_driver.poll_loop().await;
        });

        Ok(driver)
    }

    fn capabilities(&self) -> GetCapabilitiesResponse {
        GetCapabilitiesResponse {
            resource_admission_policy: openshell_core::resource_admission::DriverAdmissionConfig {
                allow_driver_config: self.config.allow_driver_config,
                resource_admission: self.config.resource_admission.clone(),
            }
            .acknowledgement(),
            driver_name: "docker".to_string(),
            driver_version: openshell_core::VERSION.to_string(),
            default_image: self.config.default_image.clone(),
            gateway_manages_lifecycle: true,
            supports_sandbox_authentication: false,
            driver_reports_runtime_readiness: false,
            resource_capabilities: Some(ResourceCapabilities {
                cpu: Some(CpuResourceCapabilities {
                    limit_supported: true,
                }),
                memory: Some(MemoryResourceCapabilities {
                    limit_supported: true,
                }),
                gpu: Some(GpuResourceCapabilities {
                    default_selection_supported: self.config.gpu.cdi_supported,
                    count_selection_supported: self.config.gpu.cdi_supported,
                }),
            }),
            rootfs_tar_staging_dir: String::new(),
            rootfs_tar_max_bytes: 0,
            extension: Some(openshell_core::extension_protocol::extension_metadata(
                openshell_core::extension_protocol::ExtensionFamily::Compute,
                "openshell/docker",
                openshell_core::VERSION,
                if self.config.workspace_storage == workspace::Storage::Persistent {
                    vec![
                        openshell_core::extension_protocol::COMPUTE_UPDATE_SANDBOX_CONFIGURATION
                            .to_string(),
                    ]
                } else {
                    Vec::new()
                },
            )),
        }
    }

    #[cfg(test)]
    fn validate_sandbox(
        sandbox: &DriverSandbox,
        config: &DockerDriverRuntimeConfig,
    ) -> Result<(), Status> {
        let _ = Self::validated_sandbox(sandbox, config)?;
        Ok(())
    }

    fn validated_sandbox<'a>(
        sandbox: &'a DriverSandbox,
        config: &DockerDriverRuntimeConfig,
    ) -> Result<ValidatedDockerSandbox<'a>, Status> {
        openshell_core::resource_admission::check_sandbox_driver_config(
            config.allow_driver_config,
            sandbox,
        )?;
        let spec = sandbox
            .spec
            .as_ref()
            .ok_or_else(|| Status::invalid_argument("sandbox.spec is required"))?;
        let template = spec
            .template
            .as_ref()
            .ok_or_else(|| Status::invalid_argument("sandbox.spec.template is required"))?;

        Self::validate_sandbox_template_base(template)?;
        let _ = docker_resource_limits(template)?;
        let driver_config =
            DockerSandboxDriverConfig::from_template(template).map_err(Status::invalid_argument)?;
        validate_docker_driver_mounts(&driver_config.mounts, config.enable_bind_mounts)?;
        for mount in &driver_config.mounts {
            if matches!(
                mount,
                DockerDriverMountConfig::Bind { .. } | DockerDriverMountConfig::Image { .. }
            ) {
                config
                    .resource_admission
                    .reject_unlabelable("host bind or image mount")?;
            }
        }
        let gpu_requirements = driver_gpu_requirements(spec.resource_requirements.as_ref());
        Self::validate_gpu_request(gpu_requirements, config.gpu.cdi_supported, &driver_config)?;
        Ok(ValidatedDockerSandbox {
            template,
            driver_config,
            gpu_requirements,
        })
    }

    fn validate_sandbox_template_base(template: &DriverSandboxTemplate) -> Result<(), Status> {
        if template.image.trim().is_empty() {
            return Err(Status::failed_precondition(
                "docker sandboxes require a template image",
            ));
        }
        if !template.agent_socket_path.trim().is_empty() {
            return Err(Status::failed_precondition(
                "docker compute driver does not support template.agent_socket_path",
            ));
        }
        if template
            .platform_config
            .as_ref()
            .is_some_and(|config| !config.fields.is_empty())
        {
            return Err(Status::failed_precondition(
                "docker compute driver does not support template.platform_config",
            ));
        }

        Ok(())
    }

    fn validate_sandbox_auth(sandbox: &DriverSandbox) -> Result<(), Status> {
        let authentication = sandbox
            .spec
            .as_ref()
            .filter(|spec| !spec.launch_authentication.is_empty())
            .ok_or_else(|| {
                Status::failed_precondition(
                    "docker sandboxes require launch-scoped gateway authentication",
                )
            })?;
        decode_docker_launch_authentication(&authentication.launch_authentication).map(|_| ())
    }

    fn validate_gpu_request(
        gpu_requirements: Option<&GpuResourceRequirements>,
        supports_gpu: bool,
        driver_config: &DockerSandboxDriverConfig,
    ) -> Result<(), Status> {
        let requested_count =
            effective_driver_gpu_count(gpu_requirements).map_err(Status::invalid_argument)?;
        if requested_count.is_some() && !supports_gpu {
            return Err(Status::failed_precondition(
                "docker GPU sandboxes require Docker CDI support. Enable CDI on the Docker daemon, then restart the OpenShell gateway/server so GPU capability is detected.",
            ));
        }

        if let Some(cdi_devices) = driver_config.cdi_devices.as_deref() {
            validate_cdi_gpu_device_request(
                gpu_requirements,
                cdi_devices,
                "driver_config.cdi_devices",
            )
            .map_err(Status::invalid_argument)?;
        }

        Ok(())
    }

    async fn validate_user_volume_mounts_available(
        &self,
        driver_config: &DockerSandboxDriverConfig,
        workspace: &str,
    ) -> Result<std::collections::BTreeMap<String, serde_json::Value>, Status> {
        let mut identities = std::collections::BTreeMap::new();
        for mount in &driver_config.mounts {
            if let DockerDriverMountConfig::Volume {
                source,
                target,
                read_only,
                subpath,
                ..
            } = mount
            {
                match self.docker.inspect_volume(source).await {
                    Ok(volume) => {
                        identities.insert(source.clone(), docker_volume_identity(&volume));
                        self.config
                            .resource_admission
                            .admit(workspace, &volume.labels)
                            .map_err(|error| {
                                Status::new(
                                    error.code(),
                                    format!("docker volume '{source}': {}", error.message()),
                                )
                            })?;
                        let trusted = || {
                            trusted_agent_data::trusted_agent_data_volume(
                                &volume,
                                trusted_agent_data::AgentDataMount {
                                    target,
                                    read_only: *read_only,
                                    subpath: subpath.as_deref(),
                                    mounts_of_volume: driver_config
                                        .mounts
                                        .iter()
                                        .filter(|other| matches!(other, DockerDriverMountConfig::Volume { source: other, .. } if other == source))
                                        .count(),
                                },
                                self.config.trusted_agent_data.as_ref(),
                            )
                        };
                        if !self.config.enable_bind_mounts
                            && docker_volume_is_bind_backed(&volume)
                            && !trusted()
                        {
                            return Err(Status::failed_precondition(format!(
                                "docker volume '{source}' is backed by a host bind mount and requires enable_bind_mounts = true in [openshell.drivers.docker]"
                            )));
                        }
                    }
                    Err(err) if is_not_found_error(&err) => {
                        return Err(Status::failed_precondition(format!(
                            "docker volume '{source}' does not exist"
                        )));
                    }
                    Err(err) => {
                        return Err(internal_status("inspect docker volume", err));
                    }
                }
            }
        }
        Ok(identities)
    }

    async fn refresh_gpu_inventory(&self) -> Result<(), Status> {
        let info = self
            .docker
            .info()
            .await
            .map_err(|err| internal_status("query Docker daemon info", err))?;
        self.gpu_selector.refresh(
            docker_cdi_gpu_inventory(&info),
            self.config.gpu.wsl_all_gpu_fallback_enabled,
        );
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DockerControlTransport {
    DedicatedVolume,
    SharedBind,
}

impl DockerComputeDriver {
    /// Whether this driver instance is actively placing new sandboxes on a
    /// shared supervisor rather than spawning dedicated supervisor containers.
    pub fn uses_shared_supervisor(&self) -> bool {
        self.config.shared_supervisor.is_some()
    }

    fn is_shared_control_mount(
        &self,
        sandbox_id: &str,
        mount: &bollard::models::MountPoint,
    ) -> bool {
        let Some(shared) = self.config.shared_supervisor.as_deref() else {
            return false;
        };
        mount.destination.as_deref() == Some(BOUNDARY_CONTROL_MOUNT_PATH)
            && mount.rw == Some(false)
            && shared.socket_dir(sandbox_id).is_ok_and(|dir| {
                mount.source.as_deref() == Some(dir.display().to_string().as_str())
            })
    }

    fn control_transport_for_container(
        &self,
        sandbox_id: &str,
        container: &bollard::models::ContainerInspectResponse,
    ) -> Result<DockerControlTransport, Status> {
        let has_shared_label = container
            .config
            .as_ref()
            .and_then(|config| config.labels.as_ref())
            .and_then(|labels| labels.get(LABEL_SHARED_SUPERVISOR))
            .is_some_and(|value| value == "true");
        let control_mount = container
            .mounts
            .as_deref()
            .unwrap_or_default()
            .iter()
            .find(|mount| mount.destination.as_deref() == Some(BOUNDARY_CONTROL_MOUNT_PATH));

        match control_mount {
            Some(mount) if mount.typ == Some(bollard::models::MountPointTypeEnum::VOLUME) => {
                let expected = docker_control_volume_name_by_id(sandbox_id, &self.config);
                if mount.name.as_deref() == Some(expected.as_str()) {
                    Ok(DockerControlTransport::DedicatedVolume)
                } else {
                    Err(Status::failed_precondition(
                        "Docker sandbox control volume does not match this sandbox",
                    ))
                }
            }
            Some(mount)
                if mount.typ == Some(bollard::models::MountPointTypeEnum::BIND)
                    && mount.rw == Some(false) =>
            {
                if self.is_shared_control_mount(sandbox_id, mount) {
                    Ok(DockerControlTransport::SharedBind)
                } else if self.config.shared_supervisor.is_none()
                    && (has_shared_label
                        || {
                            #[cfg(unix)]
                            {
                                openshell_container_runtime::shared_supervisor::default_shared_socket_dir(
                                sandbox_id,
                            )
                            .is_ok_and(|dir| {
                                mount.source.as_deref()
                                    == Some(dir.display().to_string().as_str())
                            })
                            }
                            #[cfg(not(unix))]
                            {
                                false
                            }
                        })
                {
                    Err(Status::failed_precondition(
                        "Docker sandbox was provisioned for shared supervision and cannot start in dedicated supervisor mode; re-enable shared supervision or recreate the sandbox",
                    ))
                } else {
                    Err(Status::failed_precondition(
                        "Docker sandbox control bind mount does not match the active shared supervisor",
                    ))
                }
            }
            Some(_) => Err(Status::failed_precondition(
                "Docker sandbox has an unadmitted control mount",
            )),
            None if has_shared_label => {
                if self.config.shared_supervisor.is_some() {
                    Ok(DockerControlTransport::SharedBind)
                } else {
                    Err(Status::failed_precondition(
                        "Docker sandbox was provisioned for shared supervision and cannot start in dedicated supervisor mode; re-enable shared supervision or recreate the sandbox",
                    ))
                }
            }
            None => Ok(DockerControlTransport::DedicatedVolume),
        }
    }
}

impl DockerComputeDriver {
    async fn admit_container_resources(
        &self,
        container: &bollard::models::ContainerInspectResponse,
    ) -> Result<(), Status> {
        let connected_share = connected_folders::inspected_share_target(container)?;
        if connected_share.is_some() {
            self.connected_folders_runtime()?;
        }
        // Driver-owned state remains checked even when caller resource
        // admission is explicitly disabled by an operator.
        let persistent_workspace = workspace::admit(&self.docker, container, &self.config).await?;
        if self.config.allow_driver_config && !self.config.resource_admission.enabled {
            return Ok(());
        }
        let labels = container
            .config
            .as_ref()
            .and_then(|config| config.labels.as_ref())
            .ok_or_else(|| Status::failed_precondition("sandbox lacks admission metadata"))?;
        openshell_core::resource_admission::check_config_provenance(
            self.config.allow_driver_config,
            labels
                .get(openshell_core::resource_admission::CONFIG_USED_LABEL)
                .map(String::as_str),
        )?;
        if !self.config.resource_admission.enabled {
            return Ok(());
        }
        let workspace = labels
            .get(LABEL_SANDBOX_WORKSPACE)
            .ok_or_else(|| Status::failed_precondition("sandbox lacks workspace"))?;
        let sandbox_id = labels
            .get(LABEL_SANDBOX_ID)
            .ok_or_else(|| Status::failed_precondition("sandbox lacks identity"))?;
        let expected: std::collections::BTreeMap<String, serde_json::Value> = labels
            .get(openshell_core::resource_admission::IDENTITIES_LABEL)
            .and_then(|value| serde_json::from_str(value).ok())
            .ok_or_else(|| Status::failed_precondition("sandbox lacks resource identity record"))?;
        let mut actual = std::collections::BTreeMap::new();
        let anonymous_targets: Vec<String> = labels
            .get("openshell.ai/private-image-volume-targets")
            .and_then(|value| serde_json::from_str(value).ok())
            .unwrap_or_default();
        for mount in container.mounts.as_deref().unwrap_or_default() {
            match mount.typ {
                Some(bollard::models::MountPointTypeEnum::VOLUME) => {
                    let name = mount
                        .name
                        .as_deref()
                        .ok_or_else(|| Status::failed_precondition("volume lacks identity"))?;
                    let volume = self.docker.inspect_volume(name).await.map_err(|error| {
                        if is_not_found_error(&error) {
                            Status::failed_precondition("attached volume no longer exists")
                        } else {
                            Status::unavailable("volume admission lookup failed")
                        }
                    })?;
                    if name == docker_channel_volume_name_by_id(sandbox_id, &self.config)
                        || name == docker_control_volume_name_by_id(sandbox_id, &self.config)
                    {
                        if volume.driver != "local"
                            || !volume.options.is_empty()
                            || volume.labels.get(LABEL_SANDBOX_ID) != Some(sandbox_id)
                            || volume.labels.get(LABEL_MANAGED_BY).map(String::as_str)
                                != Some(LABEL_MANAGED_BY_VALUE)
                        {
                            return Err(Status::failed_precondition(
                                "sandbox-private volume ownership changed",
                            ));
                        }
                    } else if mount.destination.as_deref()
                        == Some(driver_mounts::DEFAULT_WORKSPACE_ROOT)
                        && persistent_workspace
                    {
                        // Independently checked above, including exact volume
                        // identity and the admitted workload UID/GID.
                    } else if !expected.contains_key(name)
                        && mount
                            .destination
                            .as_ref()
                            .is_some_and(|destination| anonymous_targets.contains(destination))
                    {
                        // The immutable create spec requested a fresh anonymous
                        // image volume at this target, never an existing name.
                        if volume.driver != "local" || !volume.options.is_empty() {
                            return Err(Status::failed_precondition(
                                "image-private volume backing changed",
                            ));
                        }
                    } else {
                        actual.insert(name.to_string(), docker_volume_identity(&volume));
                        self.config
                            .resource_admission
                            .admit(workspace, &volume.labels)
                            .map_err(|error| {
                                Status::new(
                                    error.code(),
                                    format!("docker volume '{name}': {}", error.message()),
                                )
                            })?;
                        let trusted = || {
                            // No retained spec of this attachment fails closed; a retained
                            // subpath is passed on, so the predicate refuses it.
                            let specs = inspected_volume_specs(
                                container,
                                name,
                                mount.destination.as_deref(),
                            );
                            if specs.is_empty() {
                                return false;
                            }
                            let subpath = specs
                                .iter()
                                .find_map(|spec| spec.volume_options.as_ref()?.subpath.as_deref());
                            trusted_agent_data::trusted_agent_data_volume(
                                &volume,
                                trusted_agent_data::AgentDataMount {
                                    target: mount.destination.as_deref().unwrap_or_default(),
                                    read_only: mount.rw != Some(true),
                                    subpath,
                                    mounts_of_volume: container
                                        .mounts
                                        .as_deref()
                                        .unwrap_or_default()
                                        .iter()
                                        .filter(|other| other.name.as_deref() == Some(name))
                                        .count(),
                                },
                                self.config.trusted_agent_data.as_ref(),
                            )
                        };
                        if !self.config.enable_bind_mounts
                            && docker_volume_is_bind_backed(&volume)
                            && !trusted()
                        {
                            return Err(Status::failed_precondition(
                                "bind-backed volume is disabled",
                            ));
                        }
                    }
                }
                Some(bollard::models::MountPointTypeEnum::TMPFS) => {}
                Some(bollard::models::MountPointTypeEnum::BIND)
                    if connected_share == mount.destination.as_deref()
                        && connected_share.is_some() => {}
                // The driver-owned socket directory of the shared supervisor.
                Some(bollard::models::MountPointTypeEnum::BIND)
                    if self.is_shared_control_mount(sandbox_id, mount) => {}
                _ => self
                    .config
                    .resource_admission
                    .reject_unlabelable("effective container mount")?,
            }
        }
        if actual != expected {
            return Err(Status::failed_precondition(
                "external volume identity or attachment inventory changed",
            ));
        }
        Ok(())
    }

    async fn resolve_gpu_cdi_devices(
        &self,
        gpu_requirements: Option<&GpuResourceRequirements>,
        driver_config: &DockerSandboxDriverConfig,
        select_default_devices: fn(
            &CdiGpuDefaultSelector,
            u32,
        ) -> Result<Vec<String>, CdiGpuSelectionError>,
    ) -> Result<Option<Vec<String>>, Status> {
        if let Some(cdi_devices) = driver_config.cdi_devices.as_deref() {
            validate_cdi_gpu_device_request(
                gpu_requirements,
                cdi_devices,
                "driver_config.cdi_devices",
            )
            .map_err(Status::invalid_argument)?;
            return Ok(Some(cdi_devices.to_vec()));
        }

        let Some(count) =
            effective_driver_gpu_count(gpu_requirements).map_err(Status::invalid_argument)?
        else {
            return Ok(None);
        };

        self.refresh_gpu_inventory().await?;
        select_default_devices(&self.gpu_selector, count)
            .map(Some)
            .map_err(docker_gpu_selection_status)
    }

    async fn resolve_docker_workload_identity(
        &self,
        sandbox: &DriverSandbox,
        image: &DockerImageMetadata,
    ) -> Result<ResolvedWorkloadIdentity, Status> {
        let container_name = format!("{}-identity", temp_extract_container_name());
        self.docker
            .create_container(
                Some(
                    CreateContainerOptionsBuilder::default()
                        .name(container_name.as_str())
                        .build(),
                ),
                ContainerCreateBody {
                    image: Some(image.id.clone()),
                    labels: Some(docker_auxiliary_container_labels(
                        sandbox,
                        &self.config,
                        LABEL_ISOLATION_ROLE_IDENTITY,
                    )),
                    ..Default::default()
                },
            )
            .await
            .map_err(|error| {
                Status::failed_precondition(format!(
                    "create Docker identity resolver container: {error}"
                ))
            })?;

        let result = async {
            let passwd = download_path_from_container(&self.docker, &container_name, "/etc/passwd")
                .await
                .map_err(|error| {
                    Status::failed_precondition(format!(
                        "read immutable image /etc/passwd for workload identity: {error}"
                    ))
                })?;
            let group = download_path_from_container(&self.docker, &container_name, "/etc/group")
                .await
                .map_err(|error| {
                    Status::failed_precondition(format!(
                        "read immutable image /etc/group for workload identity: {error}"
                    ))
                })?;
            resolve_docker_identity_from_accounts(sandbox, image, &passwd, &group)
        }
        .await;

        if let Err(error) = self
            .docker
            .remove_container(
                &container_name,
                Some(RemoveContainerOptionsBuilder::default().force(true).build()),
            )
            .await
        {
            warn!(
                container = container_name,
                %error,
                "Failed to remove Docker identity resolver container"
            );
        }
        result
    }

    async fn get_sandbox_snapshot(
        &self,
        sandbox_id: &str,
        sandbox_name: &str,
    ) -> Result<Option<DriverSandbox>, Status> {
        if let Some(pending) = self.pending_snapshot(sandbox_id, sandbox_name).await? {
            return Ok(Some(pending));
        }
        if let Some(pending) =
            image_update::pending_snapshot(&self.config, sandbox_id, sandbox_name)?
        {
            return Ok(Some(pending));
        }
        let container = self
            .find_managed_container_summary(sandbox_id, sandbox_name)
            .await?;
        if let Some(mut sandbox) =
            container.and_then(|summary| sandbox_from_container_summary(&summary))
        {
            self.apply_runtime_failure(&mut sandbox).await;
            return Ok(Some(sandbox));
        }

        Ok(None)
    }

    async fn resolve_lifecycle_id(&self, id: &str, name: &str) -> Result<Option<String>, Status> {
        if !id.is_empty() {
            return Ok(Some(id.to_string()));
        }
        Ok(self
            .get_sandbox_snapshot(id, name)
            .await?
            .map(|sandbox| sandbox.id))
    }

    async fn current_snapshots(&self) -> Result<Vec<DriverSandbox>, Status> {
        let containers = self.list_managed_container_summaries().await?;
        let mut container_sandboxes = Vec::with_capacity(containers.len());
        for summary in &containers {
            let Some(mut sandbox) = sandbox_from_container_summary(summary) else {
                continue;
            };
            if let Some(container_id) = summary.id.as_deref() {
                match self.docker.inspect_container(container_id, None).await {
                    Ok(inspected) if summary.state == Some(ContainerSummaryStateEnum::EXITED) => {
                        // Docker's list summary carries no exit code. Inspect
                        // exited containers so daemon-restart kills remain
                        // distinguishable from terminal application exits.
                        if let Some(state) = inspected.state.as_ref() {
                            apply_docker_exit_classification(&mut sandbox, state);
                        }
                    }
                    Ok(inspected) if summary.state == Some(ContainerSummaryStateEnum::RUNNING) => {
                        let admission = match validate_docker_outer_fence(&inspected) {
                            Ok(()) => self.admit_container_resources(&inspected).await,
                            Err(error) => Err(error),
                        };
                        if let Err(status) = admission
                            && status.code() == tonic::Code::FailedPrecondition
                        {
                            let context = self
                                .control_failure_context(sandbox.clone(), container_id.to_string());
                            handle_docker_runtime_failure(
                                context,
                                "OuterFenceViolation",
                                status.message().to_string(),
                            )
                            .await;
                        }
                    }
                    Ok(_) => {}
                    Err(err) => {
                        debug!(
                            container_id,
                            error = %err,
                            "Could not inspect Docker sandbox container during reconciliation"
                        );
                    }
                }
            }
            self.apply_runtime_failure(&mut sandbox).await;
            container_sandboxes.push(sandbox);
        }
        let mut by_id = container_sandboxes
            .into_iter()
            .map(|sandbox| (sandbox.id.clone(), sandbox))
            .collect::<HashMap<_, _>>();
        // Provisioning state is authoritative until the supervisor has
        // attached to both the sandbox and gateway. A running workload
        // container alone is not a usable sandbox.
        by_id.extend(self.pending_snapshot_map().await);
        for pending in image_update::pending_snapshots(&self.config)? {
            by_id.insert(pending.id.clone(), pending);
        }
        let mut sandboxes = by_id.into_values().collect::<Vec<_>>();
        sandboxes.sort_by(|left, right| left.id.cmp(&right.id));
        Ok(sandboxes)
    }

    async fn create_sandbox_inner(&self, sandbox: &DriverSandbox) -> Result<(), Status> {
        self.verify_network_trust()?;
        let validated = Self::validated_sandbox(sandbox, &self.config)?;
        Self::validate_sandbox_auth(sandbox)?;
        self.validate_user_volume_mounts_available(&validated.driver_config, &sandbox.workspace)
            .await?;
        let _ = self
            .resolve_gpu_cdi_devices(
                validated.gpu_requirements,
                &validated.driver_config,
                CdiGpuDefaultSelector::peek_device_ids,
            )
            .await?;

        if self
            .find_managed_container_summary(&sandbox.id, &sandbox.name)
            .await?
            .is_some()
        {
            return Err(Status::already_exists("sandbox already exists"));
        }

        self.reserve_pending_sandbox(sandbox).await?;
        let image = sandbox_image(sandbox).unwrap_or_default();
        self.publish_docker_progress(
            &sandbox.id,
            "Scheduled",
            format!("Docker sandbox accepted for image \"{image}\""),
            HashMap::from([("image_ref".to_string(), image.clone())]),
        );
        self.publish_sandbox_snapshot(pending_sandbox_snapshot(
            sandbox,
            &self.config.sandbox_namespace,
            provisioning_condition(),
            false,
        ));

        let driver = self.clone();
        let sandbox_for_task = sandbox.clone();
        let sandbox_id = sandbox.id.clone();
        let parent = tracing::Span::current().context();
        let provisioning_span = provisioning_span(&parent, sandbox, &image);
        let task = tokio::spawn(
            async move {
                Box::pin(driver.provision_sandbox(sandbox_for_task)).await;
            }
            .instrument(provisioning_span),
        );

        let mut pending = self.pending.lock().await;
        if let Some(record) = pending.get_mut(&sandbox_id) {
            record.task = Some(task);
        } else {
            task.abort();
        }

        Ok(())
    }

    async fn provision_sandbox(&self, sandbox: DriverSandbox) {
        match Box::pin(self.provision_sandbox_inner(&sandbox)).await {
            Ok(()) => {
                self.clear_pending_sandbox(&sandbox.id).await;
                if let Err(error) = self
                    .publish_container_snapshot(&sandbox.id, &sandbox.name)
                    .await
                {
                    warn!(
                        sandbox_id = %sandbox.id,
                        %error,
                        "Failed to publish Docker sandbox snapshot after provisioning"
                    );
                }
            }
            Err(failure) => {
                self.fail_pending_sandbox(&sandbox, &failure).await;
            }
        }
    }

    /// Provision from gateway-owned immutable input.
    async fn provision_sandbox_inner(
        &self,
        sandbox: &DriverSandbox,
    ) -> Result<(), DockerProvisioningFailure> {
        let span_status = openshell_otel::ErrorStatusGuard::current();
        let validated = Self::validated_sandbox(sandbox, &self.config).map_err(|status| {
            DockerProvisioningFailure::new("ContainerCreateFailed", status.message())
        })?;
        let template = validated.template;
        let cleanup_runtime_volumes = || async {
            let _ =
                remove_docker_channel_volume_by_id(&self.docker, &sandbox.id, &self.config).await;
        };
        let image = async {
            openshell_otel::record_error_result(
                self.ensure_image_available(&sandbox.id, &template.image)
                    .await
                    .map_err(|status| {
                        DockerProvisioningFailure::new("ImagePullFailed", status.message())
                    }),
            )
        }
        .instrument(tracing::info_span!(
            "docker.prepare_image",
            otel.name = "docker.prepare_image",
            otel.status_code = tracing::field::Empty,
            sandbox.id = %sandbox.id,
            image.ref = %template.image,
        ))
        .await?;
        let workload_identity = self
            .resolve_docker_workload_identity(sandbox, &image)
            .await
            .map_err(|status| {
                DockerProvisioningFailure::new("IdentityResolutionFailed", status.message())
            })?;
        prepare_docker_boundary_state_dir(sandbox, &self.config).map_err(|status| {
            DockerProvisioningFailure::new("BoundaryStateCreateFailed", status.message())
        })?;
        create_docker_channel_volume(&self.docker, sandbox, &self.config, true)
            .await
            .map_err(|status| {
                cleanup_failed_docker_boundary_state(sandbox, &self.config);
                DockerProvisioningFailure::new("BoundaryChannelCreateFailed", status.message())
            })?;
        let token_file_created = match write_sandbox_token_file(sandbox, &self.config).await {
            Ok(created) => created,
            Err(status) => {
                cleanup_runtime_volumes().await;
                cleanup_failed_docker_boundary_state(sandbox, &self.config);
                return Err(DockerProvisioningFailure::new(
                    "SandboxTokenWriteFailed",
                    status.message(),
                ));
            }
        };
        if !token_file_created {
            cleanup_runtime_volumes().await;
            cleanup_failed_docker_boundary_state(sandbox, &self.config);
            return Err(DockerProvisioningFailure::new(
                "SandboxTokenWriteFailed",
                "Docker control mode requires a gateway sandbox token",
            ));
        }

        let container_name = container_name_for_sandbox(sandbox);
        let gpu_devices = match self
            .resolve_gpu_cdi_devices(
                validated.gpu_requirements,
                &validated.driver_config,
                CdiGpuDefaultSelector::next_device_ids,
            )
            .await
        {
            Ok(devices) => devices,
            Err(status) => {
                cleanup_runtime_volumes().await;
                cleanup_failed_docker_boundary_state(sandbox, &self.config);
                return Err(DockerProvisioningFailure::new(
                    "ContainerCreateFailed",
                    status.message(),
                ));
            }
        };
        let mut create_body = match build_container_create_body_for_image(
            sandbox,
            &self.config,
            &validated.driver_config,
            gpu_devices.as_deref(),
            &image,
            &workload_identity,
        ) {
            Ok(body) => body,
            Err(status) => {
                cleanup_runtime_volumes().await;
                cleanup_failed_docker_boundary_state(sandbox, &self.config);
                return Err(DockerProvisioningFailure::new(
                    "ContainerCreateFailed",
                    status.message(),
                ));
            }
        };
        let identities = match self
            .validate_user_volume_mounts_available(&validated.driver_config, &sandbox.workspace)
            .await
        {
            Ok(identities) => identities,
            Err(status) => {
                let _ = remove_docker_channel_volume_by_id(&self.docker, &sandbox.id, &self.config)
                    .await;
                cleanup_failed_docker_boundary_state(sandbox, &self.config);
                return Err(DockerProvisioningFailure::from_admission_status(status));
            }
        };
        create_body
            .labels
            .get_or_insert_with(Default::default)
            .insert(
                openshell_core::resource_admission::IDENTITIES_LABEL.into(),
                serde_json::to_string(&identities).map_err(|error| {
                    DockerProvisioningFailure::new("ResourceAdmissionDenied", error.to_string())
                })?,
            );
        match workspace::prepare(
            &self.docker,
            sandbox,
            &self.config,
            &image,
            &workload_identity,
        )
        .await
        {
            Ok(_) => {}
            Err(status) => {
                cleanup_runtime_volumes().await;
                cleanup_failed_docker_boundary_state(sandbox, &self.config);
                return Err(DockerProvisioningFailure::from_status(
                    "WorkspaceStorageFailed",
                    status,
                ));
            }
        }
        let _connected_lifecycle = if self.config.connected_folders.is_some() {
            Some(
                self.image_update_gates
                    .gate_for(&sandbox.id)
                    .lock_owned()
                    .await,
            )
        } else {
            None
        };
        if self.config.connected_folders.is_some()
            && let Err(status) = self.ensure_connected_share(&sandbox.id).await
        {
            cleanup_runtime_volumes().await;
            cleanup_failed_docker_boundary_state(sandbox, &self.config);
            return Err(DockerProvisioningFailure::from_status(
                "ConnectedFoldersShareFailed",
                status,
            ));
        }
        let create_result = async {
            openshell_otel::record_error_result(
                self.docker
                    .create_container(
                        Some(
                            CreateContainerOptionsBuilder::default()
                                .name(container_name.as_str())
                                .build(),
                        ),
                        create_body,
                    )
                    .await,
            )
        }
        .instrument(tracing::info_span!(
            "docker.create_container",
            otel.name = "docker.create_container",
            otel.status_code = tracing::field::Empty,
            sandbox.id = %sandbox.id,
            container.name = %container_name,
        ))
        .await;
        let created = match create_result {
            Ok(created) => created,
            Err(error) => {
                cleanup_runtime_volumes().await;
                cleanup_failed_docker_boundary_state(sandbox, &self.config);
                return Err(DockerProvisioningFailure::from_status(
                    "ContainerCreateFailed",
                    create_status_from_docker_error("create docker sandbox container", error),
                ));
            }
        };
        let inspected = match self.docker.inspect_container(&created.id, None).await {
            Ok(inspected) => inspected,
            Err(error) => {
                let _ = self
                    .docker
                    .remove_container(
                        &created.id,
                        Some(RemoveContainerOptionsBuilder::default().force(true).build()),
                    )
                    .await;
                cleanup_runtime_volumes().await;
                cleanup_failed_docker_boundary_state(sandbox, &self.config);
                return Err(DockerProvisioningFailure::from_status(
                    "OuterFenceInspectFailed",
                    internal_status("inspect Docker sandbox outer fence", error),
                ));
            }
        };
        let outer_fence_error = match validate_docker_outer_fence(&inspected) {
            Ok(()) => self.admit_container_resources(&inspected).await.err(),
            Err(error) => Some(error),
        };
        drop(inspected);
        if let Some(status) = outer_fence_error {
            let _ = self
                .docker
                .remove_container(
                    &created.id,
                    Some(RemoveContainerOptionsBuilder::default().force(true).build()),
                )
                .await;
            cleanup_runtime_volumes().await;
            cleanup_failed_docker_boundary_state(sandbox, &self.config);
            return Err(DockerProvisioningFailure::from_status(
                "OuterFenceRejected",
                status,
            ));
        }
        self.publish_docker_progress(
            &sandbox.id,
            "Created",
            format!("Created Docker container \"{container_name}\""),
            HashMap::from([("container_name".to_string(), container_name.clone())]),
        );

        match prepare_docker_boundary_files(
            &self.docker,
            sandbox,
            &self.config,
            &created.id,
            &image,
            &workload_identity,
            gpu_devices.is_some(),
        )
        .await
        {
            Ok(()) => {}
            Err(status) => {
                let _ = self
                    .docker
                    .remove_container(
                        &container_name,
                        Some(RemoveContainerOptionsBuilder::default().force(true).build()),
                    )
                    .await;
                cleanup_runtime_volumes().await;
                cleanup_failed_docker_boundary_state(sandbox, &self.config);
                return Err(DockerProvisioningFailure::new(
                    "BoundaryConfigWriteFailed",
                    status.message(),
                ));
            }
        }

        if let Some(spec) = sandbox.spec.as_ref()
            && let Err(status) = self
                .replay_connected_folders(&sandbox.id, &sandbox.name, &spec.connected_folders)
                .await
        {
            let _ = self.docker.remove_container(&created.id, None).await;
            cleanup_runtime_volumes().await;
            cleanup_failed_docker_boundary_state(sandbox, &self.config);
            return span_status.finish(Err(DockerProvisioningFailure::from_status(
                "ConnectedFoldersReplayFailed",
                status,
            )));
        }
        let start_result = async {
            openshell_otel::record_error_result(
                self.docker.start_container(&container_name, None).await,
            )
        }
        .instrument(tracing::info_span!(
            "docker.start_container",
            otel.name = "docker.start_container",
            otel.status_code = tracing::field::Empty,
            sandbox.id = %sandbox.id,
            container.name = %container_name,
        ))
        .await;
        if let Err(err) = start_result {
            let cleanup = self
                .docker
                .remove_container(
                    &container_name,
                    Some(RemoveContainerOptionsBuilder::default().force(true).build()),
                )
                .await;
            if let Err(cleanup_err) = cleanup {
                warn!(
                    sandbox_id = %sandbox.id,
                    container_name,
                    error = %cleanup_err,
                    "Failed to clean up Docker container after start failure"
                );
            }
            cleanup_failed_docker_boundary_state(sandbox, &self.config);
            cleanup_runtime_volumes().await;
            return Err(DockerProvisioningFailure::from_status(
                "ContainerStartFailed",
                create_status_from_docker_error("start docker sandbox container", err),
            ));
        }
        self.clear_runtime_failure(&sandbox.id).await;
        let failure_context = self.control_failure_context(sandbox.clone(), created.id.clone());
        let control_transport = if self.config.shared_supervisor.is_some() {
            DockerControlTransport::SharedBind
        } else {
            DockerControlTransport::DedicatedVolume
        };
        let control = match spawn_docker_control_process(
            &self.docker,
            sandbox,
            &self.config,
            control_transport,
            failure_context,
        )
        .await
        {
            Ok(control) => control,
            Err(status) => {
                if self
                    .lifecycle_event_fences
                    .stop_requested(&sandbox.id, &sandbox.name)
                {
                    debug!(
                        sandbox_id = %sandbox.id,
                        "Ignoring Docker supervisor startup interruption after an explicit stop"
                    );
                    return span_status.finish(Ok(()));
                }
                let _ = self
                    .docker
                    .remove_container(
                        &container_name,
                        Some(RemoveContainerOptionsBuilder::default().force(true).build()),
                    )
                    .await;
                cleanup_runtime_volumes().await;
                cleanup_failed_docker_boundary_state(sandbox, &self.config);
                return Err(DockerProvisioningFailure::new(
                    supervisor_start_failure_reason(&status, "ControlSupervisorStartFailed"),
                    status.message(),
                ));
            }
        };
        if self
            .lifecycle_event_fences
            .stop_requested(&sandbox.id, &sandbox.name)
        {
            stop_docker_control_process(control).await;
            debug!(
                sandbox_id = %sandbox.id,
                "Discarded Docker supervisor that became ready after an explicit stop"
            );
            return span_status.finish(Ok(()));
        }
        self.replace_control_process(&sandbox.id, control).await;
        self.publish_docker_progress(
            &sandbox.id,
            "Started",
            format!("Started Docker container \"{container_name}\""),
            HashMap::from([("container_name".to_string(), container_name)]),
        );
        span_status.finish(Ok(()))
    }

    async fn replace_control_process(&self, sandbox_id: &str, process: DockerControlProcess) {
        let is_shared = matches!(process, DockerControlProcess::Shared { .. });
        let previous = self
            .control_processes
            .lock()
            .await
            .insert(sandbox_id.to_string(), process);
        if let Some(previous) = previous {
            // `SharedSupervisor::launch` already atomically superseded any
            // previous shared route for this sandbox; withdrawing `previous`
            // here would withdraw the newly placed generation.
            if !(is_shared && matches!(previous, DockerControlProcess::Shared { .. })) {
                stop_docker_control_process(previous).await;
            }
        }
    }

    async fn clear_runtime_failure(&self, sandbox_id: &str) {
        self.runtime_failures.lock().await.remove(sandbox_id);
    }

    /// Re-read the immutable artifact directly before any container launch or
    /// stopped-pair reconciliation. The bundle never appears in a sandbox
    /// request or workload environment, and errors redact its PEM contents.
    fn verify_network_trust(&self) -> Result<(), Status> {
        if let Some(bundle) = self.config.network_trust.as_ref() {
            bundle.verify_artifact().map_err(|error| {
                Status::failed_precondition(format!(
                    "verify gateway-owned network additional CA artifact: {error}"
                ))
            })?;
        }
        Ok(())
    }

    fn control_failure_context(
        &self,
        sandbox: DriverSandbox,
        container_id: String,
    ) -> DockerRuntimeFailureContext {
        DockerRuntimeFailureContext {
            docker: self.docker.clone(),
            events: self.events.clone(),
            failures: self.runtime_failures.clone(),
            sandbox,
            sandbox_namespace: self.config.sandbox_namespace.clone(),
            container_id,
            stop_timeout_secs: self.config.stop_timeout_secs,
        }
    }

    async fn apply_runtime_failure(&self, sandbox: &mut DriverSandbox) {
        let container_is_running = sandbox.status.as_ref().is_some_and(|status| {
            status.conditions.iter().any(|condition| {
                condition.r#type == "Ready"
                    && condition.status == "True"
                    && condition.reason == "BackendReady"
            })
        });
        if !container_is_running {
            return;
        }
        let failure = self.runtime_failures.lock().await.get(&sandbox.id).cloned();
        if let Some(failure) = failure {
            set_sandbox_ready_condition(sandbox, error_condition(failure.reason, &failure.message));
        }
    }

    async fn stop_control_process(&self, sandbox_id: &str) {
        let process = self.control_processes.lock().await.remove(sandbox_id);
        if let Some(process) = process {
            stop_docker_control_process(process).await;
        } else if let Some(shared) = self.config.shared_supervisor.as_deref() {
            shared.withdraw(sandbox_id);
        }
    }

    async fn remove_auxiliary_containers_for_sandbox(
        &self,
        sandbox_id: &str,
    ) -> Result<bool, Status> {
        let filters = managed_resource_label_filters(
            &self.config.sandbox_namespace,
            [format!("{LABEL_SANDBOX_ID}={sandbox_id}")],
        );
        let containers = self
            .docker
            .list_containers(Some(
                ListContainersOptionsBuilder::default()
                    .all(true)
                    .filters(&filters)
                    .build(),
            ))
            .await
            .map_err(|error| internal_status("list Docker auxiliary containers", error))?;
        let mut removed = false;
        for container in containers {
            let role = container
                .labels
                .as_ref()
                .and_then(|labels| labels.get(LABEL_ISOLATION_ROLE))
                .map(String::as_str);
            if !matches!(
                role,
                Some(
                    LABEL_ISOLATION_ROLE_SUPERVISOR
                        | LABEL_ISOLATION_ROLE_STAGING
                        | LABEL_ISOLATION_ROLE_IDENTITY
                        | connected_folders::LABEL_ISOLATION_ROLE_CONNECTED_FOLDERS
                )
            ) {
                continue;
            }
            let Some(target) = summary_container_target(&container) else {
                continue;
            };
            self.docker
                .remove_container(
                    &target,
                    Some(RemoveContainerOptionsBuilder::default().force(true).build()),
                )
                .await
                .or_else(|error| {
                    if is_not_found_error(&error) || is_removal_in_progress_error(&error) {
                        Ok(())
                    } else {
                        Err(error)
                    }
                })
                .map_err(|error| internal_status("remove Docker auxiliary container", error))?;
            removed = true;
        }
        Ok(removed)
    }

    async fn reconcile_runtime_resources_at_startup(&self) -> Result<(), Status> {
        // Startup reconciliation must not inspect a changed artifact and then
        // leave a trusted supervisor eligible for launch.
        self.verify_network_trust()?;
        let sandboxes = self.list_managed_container_summaries().await?;
        let mut sandbox_ids = sandboxes
            .iter()
            .filter_map(|container| {
                container
                    .labels
                    .as_ref()
                    .and_then(|labels| labels.get(LABEL_SANDBOX_ID))
                    .cloned()
            })
            .collect::<HashSet<_>>();
        // A valid accepted update can temporarily have no workload container.
        // Its runtime channel/key resources are not orphans during that gap.
        sandbox_ids.extend(image_update::pending_ids(&self.config)?);

        let running_sandbox_ids = sandboxes
            .iter()
            .filter(|container| container.state == Some(ContainerSummaryStateEnum::RUNNING))
            .filter_map(|container| container.labels.as_ref()?.get(LABEL_SANDBOX_ID))
            .cloned()
            .collect::<HashSet<_>>();

        let filters = managed_resource_label_filters(&self.config.sandbox_namespace, []);
        let auxiliary = self
            .docker
            .list_containers(Some(
                ListContainersOptionsBuilder::default()
                    .all(true)
                    .filters(&filters)
                    .build(),
            ))
            .await
            .map_err(|error| internal_status("list Docker startup resources", error))?;
        for container in auxiliary {
            if !startup_reconcile_should_remove_auxiliary(&container, &running_sandbox_ids) {
                continue;
            }
            let Some(target) = summary_container_target(&container) else {
                continue;
            };
            self.docker
                .remove_container(
                    &target,
                    Some(RemoveContainerOptionsBuilder::default().force(true).build()),
                )
                .await
                .or_else(|error| {
                    if is_not_found_error(&error) {
                        Ok(())
                    } else {
                        Err(error)
                    }
                })
                .map_err(|error| internal_status("remove stale Docker auxiliary", error))?;
        }

        let volume_filters = label_filters([
            format!("{LABEL_MANAGED_BY}={LABEL_MANAGED_BY_VALUE}"),
            format!(
                "{LABEL_SANDBOX_NAMESPACE}={}",
                self.config.sandbox_namespace
            ),
            format!("{LABEL_ISOLATION_BACKEND}={LABEL_ISOLATION_BACKEND_OPEN_SHELL}"),
        ]);
        let volumes = self
            .docker
            .list_volumes(Some(
                ListVolumesOptionsBuilder::default()
                    .filters(&volume_filters)
                    .build(),
            ))
            .await
            .map_err(|error| internal_status("list Docker startup volumes", error))?;
        for volume in volumes.volumes.unwrap_or_default() {
            // Workspace storage is retained independently of disposable runtime
            // resources, including a future interrupted replacement gap.
            if volume.labels.get(workspace::ROLE_LABEL).map(String::as_str) == Some(workspace::ROLE)
            {
                continue;
            }
            let sandbox_id = volume.labels.get(LABEL_SANDBOX_ID);
            if sandbox_id.is_some_and(|id| sandbox_ids.contains(id)) {
                continue;
            }
            self.docker
                .remove_volume(
                    &volume.name,
                    None::<bollard::query_parameters::RemoveVolumeOptions>,
                )
                .await
                .or_else(|error| {
                    if is_not_found_error(&error) {
                        Ok(())
                    } else {
                        Err(error)
                    }
                })
                .map_err(|error| internal_status("remove orphan Docker channel volume", error))?;
        }

        Ok(())
    }

    async fn adopt_live_dedicated_supervisor(
        &self,
        container: &ContainerSummary,
        generation: &openshell_core::sandbox_generation::SandboxGenerationId,
    ) -> Result<(), Status> {
        let sandbox = sandbox_from_container_summary(container)
            .ok_or_else(|| Status::failed_precondition("managed Docker sandbox has no identity"))?;
        let unavailable = || {
            Status::failed_precondition(
                "retained Docker sandbox requires a live dedicated supervisor",
            )
        };
        let name = format!("{}-supervisor", container_name_for_sandbox(&sandbox));
        let companion = match self.docker.inspect_container(&name, None).await {
            Ok(companion) => companion,
            Err(error) if is_not_found_error(&error) => return Err(unavailable()),
            Err(error) => return Err(internal_status("inspect retained Docker supervisor", error)),
        };
        if companion.state.as_ref().is_none_or(|state| {
            state.running != Some(true)
                || state.paused == Some(true)
                || state.restarting == Some(true)
        }) {
            return Err(unavailable());
        }
        if read_docker_runtime_descriptor(&sandbox.id, &self.config)
            .await?
            .is_none_or(|descriptor| descriptor.generation != generation.as_str())
        {
            return Err(Status::failed_precondition(
                "retained Docker supervisor runtime generation changed",
            ));
        }
        validate_retained_docker_supervisor(&companion, &sandbox, &self.config)?;
        let supervisor_id = companion.id.ok_or_else(|| {
            Status::failed_precondition("retained Docker supervisor has no container ID")
        })?;
        if let Some(process) = self.control_processes.lock().await.get(&sandbox.id)
            && process.is_active()
        {
            return match process {
                DockerControlProcess::Dedicated {
                    supervisor_id: tracked,
                    ..
                } if tracked == &supervisor_id => Ok(()),
                _ => Err(Status::failed_precondition(
                    "retained Docker supervisor differs from the active monitor",
                )),
            };
        }
        let workload_id = summary_container_target(container).ok_or_else(|| {
            Status::failed_precondition("managed Docker sandbox has no container ID")
        })?;
        self.clear_runtime_failure(&sandbox.id).await;
        let failure_context = self.control_failure_context(sandbox.clone(), workload_id);
        self.replace_control_process(
            &sandbox.id,
            monitor_docker_supervisor(supervisor_id, failure_context),
        )
        .await;
        Ok(())
    }

    async fn ensure_control_process_for_container(
        &self,
        container: &ContainerSummary,
        control_transport: DockerControlTransport,
    ) -> Result<(), Status> {
        let Some(sandbox) = sandbox_from_container_summary(container) else {
            return Err(Status::internal(
                "managed Docker container is missing sandbox identity labels",
            ));
        };
        let stale = {
            let mut processes = self.control_processes.lock().await;
            match processes.get(&sandbox.id) {
                Some(process) if process.is_active() => return Ok(()),
                Some(_) => processes.remove(&sandbox.id),
                None => None,
            }
        };
        if let Some(stale) = stale {
            stop_docker_control_process(stale).await;
        }
        if read_docker_runtime_descriptor(&sandbox.id, &self.config)
            .await?
            .is_none()
        {
            let container_id = summary_container_target(container)
                .ok_or_else(|| Status::internal("managed Docker container has no id or name"))?;
            let failure_context = self.control_failure_context(sandbox.clone(), container_id);
            let status = Status::failed_precondition(
                "Docker sandbox runtime descriptor is missing; refusing to leave the workload running without its supervisor",
            );
            handle_docker_runtime_failure(
                failure_context,
                "ControlSupervisorExited",
                status.message().to_string(),
            )
            .await;
            return Err(status);
        }
        let container_id = summary_container_target(container)
            .ok_or_else(|| Status::internal("managed Docker container has no id or name"))?;
        self.clear_runtime_failure(&sandbox.id).await;
        let failure_context = self.control_failure_context(sandbox.clone(), container_id);
        let process = match spawn_docker_control_process(
            &self.docker,
            &sandbox,
            &self.config,
            control_transport,
            failure_context.clone(),
        )
        .await
        {
            Ok(process) => process,
            Err(status) => {
                handle_docker_runtime_failure(
                    failure_context,
                    supervisor_start_failure_reason(&status, "ControlSupervisorExited"),
                    format!(
                        "failed to start Docker control supervisor: {}",
                        status.message()
                    ),
                )
                .await;
                return Err(status);
            }
        };
        self.replace_control_process(&sandbox.id, process).await;
        Ok(())
    }

    async fn delete_sandbox_inner(
        &self,
        sandbox_id: &str,
        sandbox_name: &str,
    ) -> Result<bool, Status> {
        let pending = self
            .remove_pending_sandbox(sandbox_id, sandbox_name)
            .await?;
        if let Some(record) = pending.as_ref()
            && let Some(task) = record.task.as_ref()
        {
            task.abort();
        }
        if let Some(record) = pending.as_ref() {
            self.stop_control_process(&record.sandbox.id).await;
            self.remove_auxiliary_containers_for_sandbox(&record.sandbox.id)
                .await?;
        }

        let Some(container) = self
            .find_managed_container_summary(sandbox_id, sandbox_name)
            .await?
        else {
            if let Some(record) = pending {
                let container_name = container_name_for_sandbox(&record.sandbox);
                match self
                    .docker
                    .remove_container(
                        &container_name,
                        Some(RemoveContainerOptionsBuilder::default().force(true).build()),
                    )
                    .await
                {
                    Ok(()) => {
                        self.clear_runtime_failure(&record.sandbox.id).await;
                        remove_docker_owned_storage_by_id(
                            &self.docker,
                            &record.sandbox.id,
                            &self.config,
                        )
                        .await?;
                        cleanup_docker_boundary_state(&record.sandbox, &self.config);
                        return Ok(true);
                    }
                    Err(err) if is_not_found_error(&err) => {
                        self.clear_runtime_failure(&record.sandbox.id).await;
                        remove_docker_owned_storage_by_id(
                            &self.docker,
                            &record.sandbox.id,
                            &self.config,
                        )
                        .await?;
                        cleanup_docker_boundary_state(&record.sandbox, &self.config);
                        return Ok(true);
                    }
                    Err(err) => {
                        return Err(internal_status("delete docker sandbox container", err));
                    }
                }
            }
            if !sandbox_id.is_empty() {
                let removed_update =
                    image_update::pending_snapshot(&self.config, sandbox_id, sandbox_name)?
                        .is_some();
                self.stop_control_process(sandbox_id).await;
                let removed = self
                    .remove_auxiliary_containers_for_sandbox(sandbox_id)
                    .await?;
                remove_docker_owned_storage_by_id(&self.docker, sandbox_id, &self.config).await?;
                cleanup_docker_boundary_state_by_id(sandbox_id, &self.config);
                self.clear_runtime_failure(sandbox_id).await;
                return Ok(removed || removed_update);
            }
            return Ok(false);
        };
        let Some(target) = summary_container_target(&container) else {
            return Ok(pending.is_some());
        };
        let resolved_sandbox_id = container
            .labels
            .as_ref()
            .and_then(|labels| labels.get(LABEL_SANDBOX_ID))
            .map_or(sandbox_id, String::as_str);
        self.stop_control_process(resolved_sandbox_id).await;
        self.remove_auxiliary_containers_for_sandbox(resolved_sandbox_id)
            .await?;

        match self
            .docker
            .remove_container(
                &target,
                Some(RemoveContainerOptionsBuilder::default().force(true).build()),
            )
            .await
        {
            Ok(()) => {
                self.clear_runtime_failure(resolved_sandbox_id).await;
                remove_docker_owned_storage_by_id(&self.docker, resolved_sandbox_id, &self.config)
                    .await?;
                cleanup_docker_boundary_state_by_id(resolved_sandbox_id, &self.config);
                Ok(true)
            }
            Err(err) if is_not_found_error(&err) => {
                self.clear_runtime_failure(resolved_sandbox_id).await;
                remove_docker_owned_storage_by_id(&self.docker, resolved_sandbox_id, &self.config)
                    .await?;
                cleanup_docker_boundary_state_by_id(resolved_sandbox_id, &self.config);
                Ok(pending.is_some())
            }
            Err(err) => Err(internal_status("delete docker sandbox container", err)),
        }
    }

    async fn stop_sandbox_inner(&self, sandbox_id: &str, sandbox_name: &str) -> Result<(), Status> {
        let container = self
            .find_managed_container_summary(sandbox_id, sandbox_name)
            .await?;
        // Startup can still be waiting for supervisor readiness after the
        // workload container exists. Cancel it before removing the supervisor
        // so its failure path cannot delete retained workload storage.
        let mut pending = self
            .remove_pending_sandbox(sandbox_id, sandbox_name)
            .await?;
        if let Some(task) = pending.as_mut().and_then(|record| record.task.take()) {
            task.abort();
            let _ = task.await;
        }
        let Some(container) = container else {
            if let Some(record) = pending {
                self.stop_control_process(&record.sandbox.id).await;
                self.remove_auxiliary_containers_for_sandbox(&record.sandbox.id)
                    .await?;
                self.clear_runtime_failure(&record.sandbox.id).await;
                remove_docker_channel_volume_by_id(&self.docker, &record.sandbox.id, &self.config)
                    .await?;
                cleanup_failed_docker_boundary_state(&record.sandbox, &self.config);
                self.publish_deleted(record.sandbox.id);
                return Ok(());
            }
            if !sandbox_id.is_empty() {
                self.stop_control_process(sandbox_id).await;
                self.remove_auxiliary_containers_for_sandbox(sandbox_id)
                    .await?;
            }
            if image_update::pending_snapshot(&self.config, sandbox_id, sandbox_name)?.is_some() {
                return Ok(());
            }
            return Err(Status::not_found("sandbox not found"));
        };
        let Some(target) = summary_container_target(&container) else {
            return Err(Status::not_found("sandbox container has no id or name"));
        };
        let resolved_sandbox_id = container
            .labels
            .as_ref()
            .and_then(|labels| labels.get(LABEL_SANDBOX_ID))
            .map_or(sandbox_id, String::as_str);
        self.stop_control_process(resolved_sandbox_id).await;
        self.remove_auxiliary_containers_for_sandbox(resolved_sandbox_id)
            .await?;

        let result = match self
            .docker
            .stop_container(
                &target,
                Some(
                    StopContainerOptionsBuilder::default()
                        .t(docker_stop_timeout_secs(self.config.stop_timeout_secs))
                        .build(),
                ),
            )
            .await
        {
            Ok(()) => Ok(()),
            Err(err) if is_not_modified_error(&err) => Ok(()),
            Err(err) if is_not_found_error(&err) => Err(Status::not_found("sandbox not found")),
            Err(err) => Err(internal_status("stop docker sandbox container", err)),
        };
        if result.is_ok() {
            self.clear_runtime_failure(resolved_sandbox_id).await;
        }
        result
    }

    /// Start a managed sandbox container that was previously stopped. Used
    /// by the gateway to start sandboxes after a restart so that running
    /// state in the gateway store is matched by an actually-running
    /// container.
    ///
    /// Returns `Ok(true)` when a container existed and was started (or was
    /// already running), `Ok(false)` when no managed container is found for
    /// the sandbox, and `Err(...)` for any Docker failure.
    pub async fn start_sandbox(
        &self,
        sandbox_id: &str,
        sandbox_name: &str,
        generation_id: &str,
        launch_authentication: &[u8],
        durable_sandbox: Option<&DriverSandbox>,
    ) -> Result<bool, Status> {
        let folders = durable_sandbox
            .and_then(|sandbox| sandbox.spec.as_ref())
            .map_or(&[][..], |spec| spec.connected_folders.as_slice());
        self.start_sandbox_with_folders(
            sandbox_id,
            sandbox_name,
            generation_id,
            launch_authentication,
            durable_sandbox,
            folders,
        )
        .await
    }

    #[tracing::instrument(
        name = "docker.start_sandbox",
        skip_all,
        fields(
            otel.name = "docker.start_sandbox",
            otel.status_code = tracing::field::Empty,
            sandbox.id = %sandbox_id,
            sandbox.name = %sandbox_name,
        )
    )]
    async fn start_sandbox_with_folders(
        &self,
        sandbox_id: &str,
        sandbox_name: &str,
        generation_id: &str,
        launch_authentication: &[u8],
        durable_sandbox: Option<&DriverSandbox>,
        connected_folders: &[DriverConnectedFolder],
    ) -> Result<bool, Status> {
        let span_status = openshell_otel::ErrorStatusGuard::current();
        require_sandbox_identifier(sandbox_id, sandbox_name)?;
        let generation = openshell_core::sandbox_generation::SandboxGenerationId::parse(
            generation_id.to_string(),
        )
        .map_err(|error| Status::invalid_argument(error.to_string()))?;
        let resolved_id = self
            .resolve_lifecycle_id(sandbox_id, sandbox_name)
            .await?
            .ok_or_else(|| Status::not_found("sandbox not found"))?;
        let _lifecycle = self
            .image_update_gates
            .gate_for(&resolved_id)
            .lock_owned()
            .await;
        image_update::require_settled(&self.config, &resolved_id)?;
        self.lifecycle_event_fences
            .clear_stop(&resolved_id, sandbox_name);
        self.lifecycle_event_fences.begin_start(&resolved_id);
        let result = Box::pin(self.start_sandbox_with_lifecycle_fence(
            &resolved_id,
            sandbox_name,
            &generation,
            launch_authentication,
            durable_sandbox,
            connected_folders,
        ))
        .await;
        self.lifecycle_event_fences.finish_start(&resolved_id);
        span_status.finish(result)
    }

    async fn start_sandbox_with_lifecycle_fence(
        &self,
        sandbox_id: &str,
        sandbox_name: &str,
        generation: &openshell_core::sandbox_generation::SandboxGenerationId,
        launch_authentication: &[u8],
        _durable_sandbox: Option<&DriverSandbox>,
        connected_folders: &[DriverConnectedFolder],
    ) -> Result<bool, Status> {
        self.verify_network_trust()?;
        let Some(container) = self
            .find_managed_container_summary(sandbox_id, sandbox_name)
            .await?
        else {
            return Ok(false);
        };
        let Some(target) = summary_container_target(&container) else {
            return Ok(false);
        };
        let inspected = self
            .docker
            .inspect_container(&target, None)
            .await
            .map_err(|error| internal_status("inspect Docker sandbox outer fence", error))?;
        validate_docker_outer_fence(&inspected)?;
        let resolved_sandbox_id = container
            .labels
            .as_ref()
            .and_then(|labels| labels.get(LABEL_SANDBOX_ID))
            .map_or(sandbox_id, String::as_str);
        let control_transport =
            self.control_transport_for_container(resolved_sandbox_id, &inspected)?;
        self.admit_container_resources(&inspected).await?;
        let mut state = container.state.unwrap_or(ContainerSummaryStateEnum::EMPTY);
        let validation = if container_state_needs_start(state) && !launch_authentication.is_empty()
        {
            image_update::LaunchValidation::BeforeStoppedRotation
        } else {
            image_update::LaunchValidation::Complete
        };
        image_update::validate_committed_resource(
            &self.config,
            sandbox_id,
            &inspected,
            validation,
        )?;
        let mut previous_finished_at = if state == ContainerSummaryStateEnum::EXITED {
            inspected
                .state
                .as_ref()
                .filter(|state| state.status == Some(ContainerStateStatusEnum::EXITED))
                .and_then(|state| state.finished_at.clone())
        } else {
            None
        };
        drop(inspected);
        if state == ContainerSummaryStateEnum::RUNNING && !launch_authentication.is_empty() {
            match Box::pin(self.stop_retained_workload_for_new_session(
                &container,
                control_transport,
                &target,
                resolved_sandbox_id,
                generation,
                launch_authentication,
            ))
            .await?
            {
                RetainedWorkload::SameSession => {}
                RetainedWorkload::Missing => return Ok(false),
                RetainedWorkload::Stopped { finished_at } => {
                    previous_finished_at = finished_at;
                    state = ContainerSummaryStateEnum::EXITED;
                }
            }
        }
        // No destination-trust gating here: the trusted supervisor container
        // is re-created from the gateway's current configuration on every
        // start (see `ensure_control_process_for_container`), so stop/start
        // picks up the current additional CA bundle without ever touching
        // the workload container or its data.
        if !container_state_needs_start(state) {
            adopt_or_verify_docker_start_generation(resolved_sandbox_id, &self.config, generation)
                .await?;
            let dedicated = control_transport == DockerControlTransport::DedicatedVolume;
            if dedicated {
                // Dedicated replacement requires a signed takeover. Until that
                // path exists, leave an unverifiable runtime to the boundary.
                self.adopt_live_dedicated_supervisor(&container, generation)
                    .await?;
            }
            let workload_stopped = match self
                .replay_connected_folders(resolved_sandbox_id, sandbox_name, connected_folders)
                .await
            {
                Ok(workload_stopped) => workload_stopped,
                Err(status) => {
                    self.stop_workload_and_confirm(&target).await?;
                    self.stop_control_process(resolved_sandbox_id).await;
                    self.remove_auxiliary_containers_for_sandbox(resolved_sandbox_id)
                        .await?;
                    return Err(status);
                }
            };
            // A busy folder stops the workload to release its mount. The
            // sandbox is then not running: start it again through the normal
            // stopped-start path once, or report it as not started. Never
            // report a start with no workload behind it.
            let running = if connected_folders.is_empty() && !workload_stopped {
                // Nothing was replayed, so nothing could have stopped it.
                true
            } else {
                self.docker
                    .inspect_container(&target, None)
                    .await
                    .map_err(|error| internal_status("inspect Docker sandbox after replay", error))?
                    .state
                    .is_some_and(|state| state.running == Some(true))
            };
            if workload_needs_restart(workload_stopped, running) {
                warn!(
                    sandbox_id = %resolved_sandbox_id,
                    workload_stopped,
                    running,
                    "Connected folder replay stopped the workload; starting it again"
                );
                self.stop_control_process(resolved_sandbox_id).await;
                return match Box::pin(self.start_sandbox_with_lifecycle_fence(
                    sandbox_id,
                    sandbox_name,
                    generation,
                    launch_authentication,
                    None,
                    connected_folders,
                ))
                .await
                {
                    Ok(true) => Ok(true),
                    Ok(false) => Err(Status::aborted(
                        "workload_stopped_for_connected_folder: the sandbox is not started",
                    )),
                    Err(error) => Err(Status::aborted(format!(
                        "workload_stopped_for_connected_folder: restart failed: {}",
                        error.message()
                    ))),
                };
            }
            if dedicated {
                return Ok(true);
            }
            if launch_authentication.is_empty() {
                self.ensure_control_process_for_container(&container, control_transport)
                    .await?;
                return Ok(true);
            }

            // A gateway restart refreshes the supervisor-facing credentials.
            // The running sandbox keeps its driver-owned channel identity,
            // TLS identity, and process tree.
            self.stop_control_process(resolved_sandbox_id).await;
            refresh_docker_supervisor_authentication(
                resolved_sandbox_id,
                &self.config,
                launch_authentication,
            )
            .await?;
            self.ensure_control_process_for_container(&container, control_transport)
                .await?;
            return Ok(true);
        }

        // Fence a poll that observed this stopped run but has not published it
        // yet. Use Docker's transition timestamp so a later, genuine exit from
        // the restarted container remains observable.
        self.lifecycle_event_fences
            .record_previous_exit(sandbox_id, previous_finished_at.as_deref());

        write_docker_boundary_file(
            &docker_boundary_state_dir_by_id(resolved_sandbox_id, &self.config)?
                .join(START_GENERATION_FILE),
            generation.as_str().as_bytes(),
        )
        .await?;
        // Rotate launch-scoped credentials before either process starts.
        if !launch_authentication.is_empty() {
            refresh_docker_boundary_authentication(
                resolved_sandbox_id,
                &self.config,
                launch_authentication,
            )
            .await?;
        }
        image_update::validate_committed_boundary(&self.config, resolved_sandbox_id)?;
        let Some(runtime_descriptor) =
            read_docker_runtime_descriptor(resolved_sandbox_id, &self.config).await?
        else {
            return Err(Status::failed_precondition(
                "Docker sandbox runtime descriptor is missing; refusing to start the workload without its supervisor",
            ));
        };
        let boundary_config = tokio::fs::read(
            docker_boundary_state_dir_by_id(resolved_sandbox_id, &self.config)?
                .join(BOUNDARY_CONFIG_FILE),
        )
        .await
        .map_err(|error| {
            Status::failed_precondition(format!(
                "read Docker sandbox bootstrap for restart: {error}"
            ))
        })?;
        let boundary_directory =
            docker_boundary_state_dir_by_id(resolved_sandbox_id, &self.config)?;
        let boundary_certificate =
            tokio::fs::read(boundary_directory.join(BOUNDARY_CERTIFICATE_FILE))
                .await
                .map_err(|error| {
                    Status::failed_precondition(format!(
                        "read Docker sandbox channel certificate for restart: {error}"
                    ))
                })?;
        let boundary_private_key =
            tokio::fs::read(boundary_directory.join(BOUNDARY_PRIVATE_KEY_FILE))
                .await
                .map_err(|error| {
                    Status::failed_precondition(format!(
                        "read Docker sandbox channel private key for restart: {error}"
                    ))
                })?;
        let workspace_root = tokio::fs::read_to_string(
            docker_boundary_state_dir_by_id(resolved_sandbox_id, &self.config)?
                .join(WORKSPACE_ROOT_FILE),
        )
        .await
        .map_err(|error| {
            Status::failed_precondition(format!(
                "read Docker sandbox workspace for restart: {error}"
            ))
        })?;
        stage_docker_sandbox_bundle(
            &self.docker,
            &target,
            &self.config,
            &runtime_descriptor.workload_identity,
            &boundary_config,
            DockerSandboxTls {
                certificate: &boundary_certificate,
                private_key: &boundary_private_key,
            },
            &workspace_root,
        )
        .await?;

        if self.config.connected_folders.is_some()
            && container.labels.as_ref().is_some_and(|labels| {
                labels.contains_key(connected_folders::LABEL_CONNECTED_FOLDERS)
            })
        {
            // Mounts in the daemon do not survive a Docker restart; recreate
            // the share before Docker resolves the bind source.
            self.ensure_connected_share(resolved_sandbox_id).await?;
        }
        self.replay_connected_folders(resolved_sandbox_id, sandbox_name, connected_folders)
            .await?;
        match self.docker.start_container(&target, None).await {
            Ok(()) => {}
            // Already running — race with another start path or the
            // restart policy. Treat as success.
            Err(err) if is_not_modified_error(&err) => {}
            Err(err) if is_not_found_error(&err) => return Ok(false),
            Err(err) => return Err(internal_status("start docker sandbox container", err)),
        }
        adopt_or_verify_docker_start_generation(resolved_sandbox_id, &self.config, generation)
            .await?;
        self.ensure_control_process_for_container(&container, control_transport)
            .await?;
        Ok(true)
    }

    /// A main-process exit can retain the running workload container. A start
    /// for a new runtime session stops it so the stopped-start path rotates
    /// both protocol peers; a same-session reconnect leaves it running.
    async fn stop_retained_workload_for_new_session(
        &self,
        container: &ContainerSummary,
        control_transport: DockerControlTransport,
        target: &str,
        sandbox_id: &str,
        generation: &openshell_core::sandbox_generation::SandboxGenerationId,
        launch_authentication: &[u8],
    ) -> Result<RetainedWorkload, Status> {
        let authentication = decode_docker_launch_authentication(launch_authentication)?;
        if authentication.supervisor.runtime_generation != *generation {
            return Err(Status::invalid_argument(
                "Docker launch authentication does not match requested generation",
            ));
        }
        let descriptor = read_docker_runtime_descriptor(sandbox_id, &self.config)
            .await?
            .ok_or_else(|| Status::failed_precondition("Docker runtime descriptor is missing"))?;
        if descriptor.session_id == authentication.supervisor.session_id
            && descriptor.generation == authentication.supervisor.runtime_generation.as_str()
        {
            return Ok(RetainedWorkload::SameSession);
        }
        let bootstrap: BoundaryConfig = serde_json::from_slice(
            &tokio::fs::read(
                docker_boundary_state_dir_by_id(sandbox_id, &self.config)?
                    .join(BOUNDARY_CONFIG_FILE),
            )
            .await
            .map_err(|error| {
                Status::failed_precondition(format!("read Docker bootstrap for restart: {error}"))
            })?,
        )
        .map_err(|error| {
            Status::failed_precondition(format!("decode Docker bootstrap for restart: {error}"))
        })?;
        if authentication.supervisor.auth_epoch <= bootstrap.auth_epoch {
            return Err(Status::failed_precondition(
                "new Docker runtime session requires a newer authentication epoch",
            ));
        }

        info!(%sandbox_id, "Stopping retained Docker workload for new runtime session");
        self.stop_control_process(sandbox_id).await;
        let stopped = match self.stop_workload_and_confirm(target).await {
            Ok(Some(stopped)) => stopped,
            Ok(None) => return Ok(RetainedWorkload::Missing),
            Err(error) => {
                // Shared supervision supports signed replacement even if
                // Docker could not confirm the workload stopped.
                if control_transport == DockerControlTransport::SharedBind
                    && let Err(restore) = self
                        .ensure_control_process_for_container(container, control_transport)
                        .await
                {
                    warn!(%sandbox_id, error = %restore, "Failed to restore Docker supervisor after retained workload stop failed");
                }
                return Err(error);
            }
        };
        image_update::validate_committed_resource(
            &self.config,
            sandbox_id,
            &stopped,
            image_update::LaunchValidation::BeforeStoppedRotation,
        )?;
        Ok(RetainedWorkload::Stopped {
            finished_at: stopped.state.and_then(|state| state.finished_at),
        })
    }

    /// Returns `None` when the container no longer exists.
    async fn stop_workload_and_confirm(
        &self,
        target: &str,
    ) -> Result<Option<bollard::models::ContainerInspectResponse>, Status> {
        match self
            .docker
            .stop_container(
                target,
                Some(
                    StopContainerOptionsBuilder::default()
                        .t(docker_stop_timeout_secs(self.config.stop_timeout_secs))
                        .build(),
                ),
            )
            .await
        {
            Ok(()) => {}
            Err(error) if is_not_modified_error(&error) => {}
            Err(error) if is_not_found_error(&error) => return Ok(None),
            Err(error) => {
                return Err(internal_status(
                    "stop Docker sandbox for new runtime session",
                    error,
                ));
            }
        }
        let stopped = self
            .docker
            .inspect_container(target, None)
            .await
            .map_err(|error| internal_status("inspect stopped Docker sandbox", error))?;
        let is_stopped = stopped.state.as_ref().is_some_and(|state| {
            state.status == Some(ContainerStateStatusEnum::EXITED) && state.running == Some(false)
        });
        if !is_stopped {
            return Err(Status::failed_precondition(
                "Docker sandbox must be stopped before rotating runtime authentication",
            ));
        }
        Ok(Some(stopped))
    }

    fn connected_folders_runtime(&self) -> Result<&ConnectedFoldersRuntime, Status> {
        self.config.connected_folders.as_deref().ok_or_else(|| {
            Status::failed_precondition(
                "connected folders are not enabled for the Docker compute driver",
            )
        })
    }

    async fn run_connected_helper(
        &self,
        sandbox_id: Option<&str>,
        op: &connected_folders::HelperOp,
    ) -> Result<(), Status> {
        let runtime = self.connected_folders_runtime()?;
        let docker = Arc::clone(&self.docker);
        let image = runtime.helper_image.clone();
        let labels = connected_folder_helper_labels(&self.config.sandbox_namespace, sandbox_id);
        let op = op.clone();
        // The helper must reach cleanup even if provisioning is cancelled.
        tokio::spawn(
            async move { connected_folders::run_helper(&docker, &image, labels, &op).await },
        )
        .await
        .map_err(|error| {
            Status::internal(format!("connected folder helper task failed: {error}"))
        })?
    }

    /// Run a helper operation that unmounts. The helper unmounts without
    /// `MNT_DETACH`, so a process in the sandbox that still has a writable fd or
    /// working directory under the folder makes it fail as busy. Then the
    /// workload is stopped, which ends every such reference, and the
    /// operation is retried once without the in-sandbox check (the sandbox is
    /// no longer running). A second failure is returned. Returns whether the
    /// workload had to be stopped.
    async fn run_unmounting_helper(
        &self,
        sandbox_id: &str,
        op: &connected_folders::HelperOp,
    ) -> Result<bool, Status> {
        match self.run_connected_helper(Some(sandbox_id), op).await {
            Err(status) if connected_folders::is_folder_busy(&status) => {
                warn!(
                    sandbox_id,
                    "Connected folder is in use; stopping the sandbox workload to release it"
                );
                let container = self
                    .find_managed_container_summary(sandbox_id, "")
                    .await?
                    .ok_or_else(|| Status::not_found("sandbox not found"))?;
                let target = summary_container_target(&container)
                    .ok_or_else(|| Status::not_found("sandbox not found"))?;
                self.stop_workload_and_confirm(&target).await?;
                self.stop_control_process(sandbox_id).await;
                self.run_connected_helper(Some(sandbox_id), &op.without_sandbox_check())
                    .await?;
                Ok(true)
            }
            other => other.map(|()| false),
        }
    }

    async fn ensure_connected_share(&self, sandbox_id: &str) -> Result<(), Status> {
        connected_folders::validate_sandbox_id(sandbox_id)?;
        self.run_connected_helper(
            Some(sandbox_id),
            &connected_folders::HelperOp::Ensure {
                sandbox_id: sandbox_id.to_string(),
            },
        )
        .await
    }

    /// Attach one folder. Reports whether it is live in a running sandbox and
    /// whether the workload had to be stopped to do it.
    async fn attach_connected_folder_inner(
        &self,
        sandbox_id: &str,
        sandbox_name: &str,
        folder: &DriverConnectedFolder,
        lock_lifecycle: bool,
    ) -> Result<AttachOutcome, Status> {
        let runtime = self.connected_folders_runtime()?;
        // Absent means read-only; only an explicit false mounts read-write.
        let read_only = folder.read_only.unwrap_or(true);
        connected_folders::validate_folder_name(&folder.name).map_err(Status::invalid_argument)?;
        let host_path = connected_folders::normalize_host_path(&folder.host_path)
            .map_err(Status::invalid_argument)?;
        let daemon_source = connected_folders::checked_daemon_source(
            &runtime.policy,
            runtime.host_kind,
            &host_path,
        )
        .map_err(|error| Status::permission_denied(format!("connected folder refused: {error}")))?;
        require_sandbox_identifier(sandbox_id, sandbox_name)?;
        let Some(container) = self
            .find_managed_container_summary(sandbox_id, sandbox_name)
            .await?
        else {
            return Err(Status::not_found("sandbox not found"));
        };
        let resolved_sandbox_id = container
            .labels
            .as_ref()
            .and_then(|labels| labels.get(LABEL_SANDBOX_ID))
            .filter(|id| sandbox_id.is_empty() || id.as_str() == sandbox_id)
            .ok_or_else(|| Status::not_found("sandbox not found"))?
            .clone();
        connected_folders::validate_sandbox_id(&resolved_sandbox_id)?;
        let _lifecycle = if lock_lifecycle {
            Some(
                self.image_update_gates
                    .gate_for(&resolved_sandbox_id)
                    .lock_owned()
                    .await,
            )
        } else {
            None
        };
        let container = self
            .find_managed_container_summary(&resolved_sandbox_id, "")
            .await?
            .ok_or_else(|| Status::not_found("sandbox not found"))?;
        let target = summary_container_target(&container)
            .ok_or_else(|| Status::not_found("sandbox not found"))?;
        let inspected = self
            .docker
            .inspect_container(&target, None)
            .await
            .map_err(|error| {
                internal_status("inspect Docker sandbox for connected folder", error)
            })?;
        let container_target = connected_folders::inspected_share_target(&inspected)?
            .ok_or_else(|| {
                Status::failed_precondition(
                    "recreate_required: sandbox was created without the connected folder share",
                )
            })?
            .to_string();
        if inspected
            .config
            .as_ref()
            .and_then(|config| config.labels.as_ref())
            .and_then(|labels| labels.get(LABEL_SANDBOX_ID))
            .is_none_or(|id| id != &resolved_sandbox_id)
        {
            return Err(Status::failed_precondition(
                "Docker sandbox identity changed",
            ));
        }
        let container_pid = inspected
            .state
            .as_ref()
            .filter(|state| state.running == Some(true))
            .and_then(|state| state.pid)
            .filter(|pid| *pid > 0)
            .unwrap_or(0);
        let result = self
            .run_unmounting_helper(
                &resolved_sandbox_id,
                &connected_folders::HelperOp::Attach {
                    sandbox_id: resolved_sandbox_id.clone(),
                    name: folder.name.clone(),
                    daemon_source,
                    container_pid,
                    container_target,
                    virtiofs: runtime.host_kind.uses_virtiofs(),
                    read_only,
                },
            )
            .await;
        let workload_stopped = matches!(result, Ok(true));
        if let Err(status) = result {
            // A failed helper may have moved the mount before reporting failure,
            // and a failed re-attach in the other mode must not leave the
            // previous mount behind (a downgrade that cannot be verified
            // detaches), so any failure detaches.
            if let Err(cleanup_error) = self
                .run_unmounting_helper(
                    &resolved_sandbox_id,
                    &connected_folders::HelperOp::Detach {
                        sandbox_id: resolved_sandbox_id.clone(),
                        name: folder.name.clone(),
                    },
                )
                .await
            {
                if container_pid != 0 {
                    self.stop_workload_and_confirm(&target).await?;
                    self.stop_control_process(&resolved_sandbox_id).await;
                }
                return Err(cleanup_error);
            }
            return Err(status);
        }
        info!(
            sandbox_id = %resolved_sandbox_id,
            folder = %folder.name,
            live = container_pid != 0 && !workload_stopped,
            workload_stopped,
            read_only,
            "Connected folder attached"
        );
        // A busy folder stops the workload, so it is then not live.
        Ok(AttachOutcome {
            live: container_pid != 0 && !workload_stopped,
            workload_stopped,
        })
    }

    async fn detach_connected_folder_inner(
        &self,
        sandbox_id: &str,
        sandbox_name: &str,
        folder_name: &str,
        lock_lifecycle: bool,
    ) -> Result<bool, Status> {
        self.connected_folders_runtime()?;
        connected_folders::validate_folder_name(folder_name).map_err(Status::invalid_argument)?;
        require_sandbox_identifier(sandbox_id, sandbox_name)?;
        let resolved_sandbox_id = self
            .find_managed_container_summary(sandbox_id, sandbox_name)
            .await?
            .and_then(|container| container.labels?.get(LABEL_SANDBOX_ID).cloned())
            .ok_or_else(|| Status::not_found("sandbox not found"))?;
        if !sandbox_id.is_empty() && sandbox_id != resolved_sandbox_id {
            return Err(Status::not_found("sandbox not found"));
        }
        connected_folders::validate_sandbox_id(&resolved_sandbox_id)?;
        let _lifecycle = if lock_lifecycle {
            Some(
                self.image_update_gates
                    .gate_for(&resolved_sandbox_id)
                    .lock_owned()
                    .await,
            )
        } else {
            None
        };
        if self
            .find_managed_container_summary(&resolved_sandbox_id, "")
            .await?
            .is_none()
        {
            return Err(Status::not_found("sandbox not found"));
        }
        let workload_stopped = self
            .run_unmounting_helper(
                &resolved_sandbox_id,
                &connected_folders::HelperOp::Detach {
                    sandbox_id: resolved_sandbox_id.clone(),
                    name: folder_name.to_string(),
                },
            )
            .await?;
        info!(sandbox_id = %resolved_sandbox_id, folder = %folder_name, workload_stopped, "Connected folder detached");
        Ok(workload_stopped)
    }

    /// Re-attach persisted folders after a start. Each folder is re-checked
    /// against policy and the no-symlink rule; failures leave that folder
    /// detached and are logged, without failing the start. Returns whether
    /// any folder had to stop the running workload (a busy mount); the caller
    /// must then restart it or report the sandbox as not started.
    async fn replay_connected_folders(
        &self,
        sandbox_id: &str,
        sandbox_name: &str,
        folders: &[DriverConnectedFolder],
    ) -> Result<bool, Status> {
        if self.config.connected_folders.is_none() {
            return if folders.is_empty() {
                Ok(false)
            } else {
                Err(Status::failed_precondition(
                    "connected folders are disabled",
                ))
            };
        }
        connected_folders::validate_sandbox_id(sandbox_id)?;
        let keep = folders
            .iter()
            .map(|folder| {
                connected_folders::validate_folder_name(&folder.name)
                    .map_err(Status::invalid_argument)?;
                Ok(folder.name.clone())
            })
            .collect::<Result<Vec<_>, Status>>()?;
        self.run_connected_helper(
            Some(sandbox_id),
            &connected_folders::HelperOp::Prune {
                sandbox_id: sandbox_id.to_string(),
                keep,
            },
        )
        .await?;
        let mut workload_stopped = false;
        for folder in folders {
            // Replay never restores read-write, whatever the caller sent: a
            // session's consent does not outlive the session.
            let folder = &connected_folders::for_replay(folder);
            match self
                .attach_connected_folder_inner(sandbox_id, sandbox_name, folder, false)
                .await
            {
                Ok(outcome) => workload_stopped |= outcome.workload_stopped,
                Err(error) => {
                    warn!(
                        sandbox_id,
                        folder = %folder.name,
                        error = %error.message(),
                        "Connected folder not re-attached; detaching any existing mount"
                    );
                    // Mounts in the daemon survive a sandbox stop/start and a
                    // gateway restart. A folder that no longer passes policy or
                    // the no-symlink check must not stay visible.
                    workload_stopped |= self
                        .detach_connected_folder_inner(
                            sandbox_id,
                            sandbox_name,
                            &folder.name,
                            false,
                        )
                        .await?;
                }
            }
        }
        Ok(workload_stopped)
    }

    /// Remove the share after deletion while holding that sandbox's gate.
    async fn remove_connected_share(&self, sandbox_id: &str) {
        if self.config.connected_folders.is_none()
            || connected_folders::validate_sandbox_id(sandbox_id).is_err()
        {
            return;
        }
        if let Err(error) = self
            .run_connected_helper(
                Some(sandbox_id),
                &connected_folders::HelperOp::Remove {
                    sandbox_id: sandbox_id.to_string(),
                },
            )
            .await
        {
            warn!(sandbox_id, error = %error.message(), "Failed to remove connected folder share");
        }
    }

    async fn reserve_pending_sandbox(&self, sandbox: &DriverSandbox) -> Result<(), Status> {
        let mut pending = self.pending.lock().await;
        if pending
            .values()
            .any(|record| record.sandbox.id == sandbox.id)
        {
            return Err(Status::already_exists("sandbox already exists"));
        }

        pending.insert(
            sandbox.id.clone(),
            PendingSandboxRecord {
                sandbox: pending_sandbox_snapshot(
                    sandbox,
                    &self.config.sandbox_namespace,
                    provisioning_condition(),
                    false,
                ),
                task: None,
            },
        );
        Ok(())
    }

    async fn pending_snapshot(
        &self,
        sandbox_id: &str,
        sandbox_name: &str,
    ) -> Result<Option<DriverSandbox>, Status> {
        let pending = self.pending.lock().await;
        let id = pending_sandbox_record_id(&pending, sandbox_id, sandbox_name)?;
        Ok(id.and_then(|id| pending.get(&id).map(|record| record.sandbox.clone())))
    }

    async fn pending_snapshot_map(&self) -> HashMap<String, DriverSandbox> {
        let pending = self.pending.lock().await;
        pending
            .iter()
            .map(|(sandbox_id, record)| (sandbox_id.clone(), record.sandbox.clone()))
            .collect()
    }

    async fn clear_pending_sandbox(&self, sandbox_id: &str) {
        let mut pending = self.pending.lock().await;
        pending.remove(sandbox_id);
    }

    async fn remove_pending_sandbox(
        &self,
        sandbox_id: &str,
        sandbox_name: &str,
    ) -> Result<Option<PendingSandboxRecord>, Status> {
        let mut pending = self.pending.lock().await;
        let Some(id) = pending_sandbox_record_id(&pending, sandbox_id, sandbox_name)? else {
            return Ok(None);
        };
        Ok(pending.remove(&id))
    }

    async fn fail_pending_sandbox(
        &self,
        sandbox: &DriverSandbox,
        failure: &DockerProvisioningFailure,
    ) {
        cleanup_failed_docker_boundary_state(sandbox, &self.config);
        let snapshot = pending_sandbox_snapshot(
            sandbox,
            &self.config.sandbox_namespace,
            error_condition(failure.reason, &failure.message),
            false,
        );
        {
            let mut pending = self.pending.lock().await;
            if let Some(record) = pending.get_mut(&sandbox.id) {
                record.sandbox = snapshot.clone();
                record.task = None;
            } else {
                return;
            }
        }

        self.publish_platform_event(
            sandbox.id.clone(),
            platform_event(
                "docker",
                "Warning",
                failure.reason,
                format!("Docker sandbox provisioning failed: {}", failure.message),
            ),
        );
        self.publish_sandbox_snapshot(snapshot);
    }

    async fn publish_container_snapshot(
        &self,
        sandbox_id: &str,
        sandbox_name: &str,
    ) -> Result<(), Status> {
        if let Some(sandbox) = self.get_sandbox_snapshot(sandbox_id, sandbox_name).await? {
            self.publish_sandbox_snapshot(sandbox);
        }
        Ok(())
    }

    fn publish_sandbox_snapshot(&self, sandbox: DriverSandbox) {
        let _ = self.events.send(WatchSandboxesEvent {
            payload: Some(watch_sandboxes_event::Payload::Sandbox(
                WatchSandboxesSandboxEvent {
                    sandbox: Some(sandbox),
                },
            )),
        });
    }

    fn publish_deleted(&self, sandbox_id: String) {
        let _ = self.events.send(WatchSandboxesEvent {
            payload: Some(watch_sandboxes_event::Payload::Deleted(
                WatchSandboxesDeletedEvent { sandbox_id },
            )),
        });
    }

    fn publish_platform_event(&self, sandbox_id: String, event: DriverPlatformEvent) {
        let _ = self.events.send(WatchSandboxesEvent {
            payload: Some(watch_sandboxes_event::Payload::PlatformEvent(
                WatchSandboxesPlatformEvent {
                    sandbox_id,
                    event: Some(event),
                },
            )),
        });
    }

    fn publish_docker_progress(
        &self,
        sandbox_id: &str,
        reason: &str,
        message: String,
        mut metadata: HashMap<String, String>,
    ) {
        attach_docker_progress_metadata(&mut metadata, reason, &message);
        self.publish_platform_event(
            sandbox_id.to_string(),
            DriverPlatformEvent {
                event_time: openshell_core::time::timestamp_from_millis(
                    openshell_core::time::now_ms(),
                )
                .ok(),
                source: "docker".to_string(),
                r#type: "Normal".to_string(),
                reason: reason.to_string(),
                message,
                metadata,
            },
        );
    }

    async fn poll_loop(self) {
        let mut previous = match self.current_snapshot_map().await {
            Ok(snapshots) => snapshots,
            Err(err) => {
                warn!(error = %err, "Failed to seed Docker sandbox watch state");
                HashMap::new()
            }
        };

        // Exponential backoff on consecutive Docker failures to avoid a 2s
        // warn-log flood when the daemon is unreachable for an extended
        // period (e.g. restart, socket removed).
        let mut backoff = WATCH_POLL_INTERVAL;
        loop {
            tokio::time::sleep(backoff).await;
            match self.current_snapshot_map().await {
                Ok(current) => {
                    self.publish_snapshot_diff(&previous, &current).await;
                    previous = current;
                    backoff = WATCH_POLL_INTERVAL;
                }
                Err(err) => {
                    warn!(
                        error = %err,
                        backoff_secs = backoff.as_secs(),
                        "Failed to poll Docker sandboxes"
                    );
                    backoff = (backoff * 2).min(WATCH_POLL_MAX_BACKOFF);
                }
            }
        }
    }

    async fn current_snapshot_map(&self) -> Result<HashMap<String, DriverSandbox>, Status> {
        self.current_snapshots().await.map(|snapshots| {
            snapshots
                .into_iter()
                .map(|sandbox| (sandbox.id.clone(), sandbox))
                .collect()
        })
    }

    async fn publish_snapshot_diff(
        &self,
        previous: &HashMap<String, DriverSandbox>,
        current: &HashMap<String, DriverSandbox>,
    ) {
        for (sandbox_id, sandbox) in current {
            if previous.get(sandbox_id) == Some(sandbox) {
                continue;
            }
            if self.stale_polled_exit(sandbox).await {
                continue;
            }
            self.publish_sandbox_snapshot(sandbox.clone());
        }

        for sandbox_id in previous.keys() {
            if current.contains_key(sandbox_id) {
                continue;
            }
            self.publish_deleted(sandbox_id.clone());
        }
    }

    async fn stale_polled_exit(&self, sandbox: &DriverSandbox) -> bool {
        if !driver_sandbox_reports_container_exit(sandbox) {
            return false;
        }
        if self.lifecycle_event_fences.start_in_progress(&sandbox.id) {
            debug!(
                sandbox_id = %sandbox.id,
                "Ignoring Docker container exit snapshot while sandbox start is in progress"
            );
            return true;
        }
        let Some(previous_finished_at) = self.lifecycle_event_fences.previous_exit(&sandbox.id)
        else {
            return false;
        };
        let Some(container_id) = sandbox
            .status
            .as_ref()
            .map(|status| status.instance_id.as_str())
            .filter(|container_id| !container_id.is_empty())
        else {
            return false;
        };

        let inspected = match self.docker.inspect_container(container_id, None).await {
            Ok(inspected) => inspected,
            Err(err) => {
                debug!(
                    sandbox_id = %sandbox.id,
                    container_id,
                    error = %err,
                    "Could not verify whether polled Docker exit predates sandbox start"
                );
                return false;
            }
        };
        if !docker_polled_exit_is_stale(&previous_finished_at, inspected.state.as_ref()) {
            return false;
        }

        debug!(
            sandbox_id = %sandbox.id,
            container_id,
            previous_finished_at,
            "Ignoring Docker container exit snapshot from before the latest sandbox start"
        );
        true
    }

    async fn list_managed_container_summaries(&self) -> Result<Vec<ContainerSummary>, Status> {
        let filters = managed_container_label_filters(&self.config.sandbox_namespace, []);
        self.docker
            .list_containers(Some(
                ListContainersOptionsBuilder::default()
                    .all(true)
                    .filters(&filters)
                    .build(),
            ))
            .await
            .map_err(|err| internal_status("list Docker sandbox containers", err))
    }

    async fn find_managed_container_summary(
        &self,
        sandbox_id: &str,
        sandbox_name: &str,
    ) -> Result<Option<ContainerSummary>, Status> {
        let mut label_filter_values = Vec::new();
        if !sandbox_id.is_empty() {
            label_filter_values.push(format!("{LABEL_SANDBOX_ID}={sandbox_id}"));
        } else if !sandbox_name.is_empty() {
            label_filter_values.push(format!("{LABEL_SANDBOX_NAME}={sandbox_name}"));
        }

        let filters =
            managed_container_label_filters(&self.config.sandbox_namespace, label_filter_values);
        let containers = self
            .docker
            .list_containers(Some(
                ListContainersOptionsBuilder::default()
                    .all(true)
                    .filters(&filters)
                    .build(),
            ))
            .await
            .map_err(|err| internal_status("find Docker sandbox container", err))?;

        let mut matches = containers.into_iter().filter(|summary| {
            let Some(labels) = summary.labels.as_ref() else {
                return false;
            };
            let namespace_matches = labels
                .get(LABEL_SANDBOX_NAMESPACE)
                .is_some_and(|value| value == &self.config.sandbox_namespace);
            let id_matches = sandbox_id.is_empty()
                || labels
                    .get(LABEL_SANDBOX_ID)
                    .is_some_and(|value| value == sandbox_id);
            let name_matches = sandbox_name.is_empty()
                || labels
                    .get(LABEL_SANDBOX_NAME)
                    .is_some_and(|value| value == sandbox_name);
            namespace_matches && id_matches && name_matches
        });
        let selected = matches.next();
        if matches.next().is_some() {
            return Err(Status::failed_precondition(
                "multiple managed Docker workloads match the native identity",
            ));
        }
        Ok(selected)
    }

    async fn ensure_image_available(
        &self,
        sandbox_id: &str,
        image: &str,
    ) -> Result<DockerImageMetadata, Status> {
        let inspect = match self.config.image_pull_policy {
            ImagePullPolicy::IfNotPresent => {
                if let Ok(inspect) = self.docker.inspect_image(image).await {
                    self.publish_docker_progress(
                        sandbox_id,
                        "ImagePresent",
                        format!("Docker image \"{image}\" is already present"),
                        HashMap::from([("image_ref".to_string(), image.to_string())]),
                    );
                    inspect
                } else {
                    self.pull_image(sandbox_id, image).await?;
                    self.docker
                        .inspect_image(image)
                        .await
                        .map_err(|err| internal_status("inspect Docker image after pull", err))?
                }
            }
            ImagePullPolicy::Always => {
                self.pull_image(sandbox_id, image).await?;
                self.docker
                    .inspect_image(image)
                    .await
                    .map_err(|err| internal_status("inspect Docker image after pull", err))?
            }
            ImagePullPolicy::Never => match self.docker.inspect_image(image).await {
                Ok(inspect) => {
                    self.publish_docker_progress(
                        sandbox_id,
                        "ImagePresent",
                        format!("Docker image \"{image}\" is already present"),
                        HashMap::from([("image_ref".to_string(), image.to_string())]),
                    );
                    inspect
                }
                Err(err) if is_not_found_error(&err) => {
                    return Err(Status::failed_precondition(format!(
                        "docker image '{image}' is not present locally and image_pull_policy=Never"
                    )));
                }
                Err(err) => return Err(internal_status("inspect Docker image", err)),
            },
            ImagePullPolicy::Newer => {
                return Err(Status::failed_precondition(
                    "docker image_pull_policy = \"newer\" is supported only by the Podman compute driver",
                ));
            }
        };

        let id = inspect.id.ok_or_else(|| {
            Status::failed_precondition(format!(
                "docker image '{image}' inspection did not return an immutable image ID"
            ))
        })?;
        let (user, working_dir, volumes) = inspect.config.map_or_else(
            || (String::new(), String::new(), Vec::new()),
            |config| {
                (
                    config.user.unwrap_or_default(),
                    config.working_dir.unwrap_or_default(),
                    config.volumes.unwrap_or_default(),
                )
            },
        );
        Ok(DockerImageMetadata {
            id,
            user,
            working_dir,
            volumes,
        })
    }

    async fn pull_image(&self, sandbox_id: &str, image: &str) -> Result<(), Status> {
        self.publish_docker_progress(
            sandbox_id,
            "Pulling",
            format!("Pulling Docker image \"{image}\""),
            HashMap::from([("image_ref".to_string(), image.to_string())]),
        );
        let mut stream = self.docker.create_image(
            Some(CreateImageOptions {
                from_image: Some(normalize_pull_reference(image).into_owned()),
                ..Default::default()
            }),
            None,
            None,
        );
        while let Some(result) = stream.next().await {
            let info = result.map_err(|err| internal_status("pull Docker image", err))?;
            if let Some(message) = info
                .error_detail
                .as_ref()
                .and_then(|detail| detail.message.as_ref())
            {
                return Err(Status::failed_precondition(format!(
                    "pull Docker image '{image}' failed: {message}"
                )));
            }
            if let Some(event) = docker_pull_progress_event(image, &info) {
                self.publish_platform_event(sandbox_id.to_string(), event);
            }
        }
        self.publish_docker_progress(
            sandbox_id,
            "Pulled",
            format!("Pulled Docker image \"{image}\""),
            HashMap::from([("image_ref".to_string(), image.to_string())]),
        );
        Ok(())
    }
}

// Standalone and in-process servers both use this wrapper. Delegating to the
// driver's canonical tonic implementation keeps request validation and Docker
// operation spans identical across both deployment modes.
fn validate_docker_outer_fence(
    inspected: &bollard::models::ContainerInspectResponse,
) -> Result<(), Status> {
    let network_mode = inspected
        .host_config
        .as_ref()
        .and_then(|config| config.network_mode.as_deref());
    if network_mode != Some("none") {
        return Err(Status::failed_precondition(format!(
            "Docker sandbox outer fence requires network_mode=none, got {}",
            network_mode.unwrap_or("<unset>")
        )));
    }
    let unexpected_networks = inspected
        .network_settings
        .as_ref()
        .and_then(|settings| settings.networks.as_ref())
        .into_iter()
        .flat_map(HashMap::keys)
        .filter(|network| network.as_str() != "none")
        .cloned()
        .collect::<Vec<_>>();
    if !unexpected_networks.is_empty() {
        return Err(Status::failed_precondition(format!(
            "Docker sandbox outer fence found attached networks: {}",
            unexpected_networks.join(", ")
        )));
    }
    Ok(())
}
#[tonic::async_trait]
impl openshell_core::compute::ComputeDriver for DockerComputeDriver {
    async fn update_sandbox_configuration(
        &self,
        request: Request<openshell_core::proto::compute::v1::UpdateSandboxConfigurationRequest>,
    ) -> Result<
        Response<openshell_core::proto::compute::v1::UpdateSandboxConfigurationResponse>,
        Status,
    > {
        let span_status = openshell_otel::ErrorStatusGuard::current();
        let result = Box::pin(self.update_workload_image(&request.into_inner())).await;
        span_status.finish(result.map(|()| {
            Response::new(openshell_core::proto::compute::v1::UpdateSandboxConfigurationResponse {})
        }))
    }
}

#[tonic::async_trait]
impl openshell_core::proto::compute::v1::compute_driver_configuration_updates_server::ComputeDriverConfigurationUpdates for DockerComputeDriver {
    async fn update_sandbox_configuration(
        &self,
        request: Request<openshell_core::proto::compute::v1::UpdateSandboxConfigurationRequest>,
    ) -> Result<
        Response<openshell_core::proto::compute::v1::UpdateSandboxConfigurationResponse>,
        Status,
    > {
        openshell_core::compute::ComputeDriver::update_sandbox_configuration(self, request).await
    }
}

#[tonic::async_trait]
impl ComputeDriver for DockerComputeDriver {
    async fn authenticate_sandbox(
        &self,
        _request: Request<openshell_core::proto::compute::v1::AuthenticateSandboxRequest>,
    ) -> Result<Response<openshell_core::proto::compute::v1::AuthenticateSandboxResponse>, Status>
    {
        Err(Status::unimplemented(
            "docker does not authenticate sandbox credentials",
        ))
    }

    type WatchSandboxesStream = WatchStream;

    async fn get_capabilities(
        &self,
        request: Request<GetCapabilitiesRequest>,
    ) -> Result<Response<GetCapabilitiesResponse>, Status> {
        let capabilities = self.capabilities();
        openshell_core::extension_protocol::validate_gateway_metadata(
            openshell_core::extension_protocol::ExtensionFamily::Compute,
            "docker",
            capabilities.extension.as_ref(),
            request.into_inner().gateway,
        )
        .map_err(|error| Status::failed_precondition(error.to_string()))?;
        Ok(Response::new(capabilities))
    }

    async fn validate_sandbox_create(
        &self,
        request: Request<ValidateSandboxCreateRequest>,
    ) -> Result<Response<ValidateSandboxCreateResponse>, Status> {
        let sandbox = request
            .into_inner()
            .sandbox
            .ok_or_else(|| Status::invalid_argument("sandbox is required"))?;
        let validated = Self::validated_sandbox(&sandbox, &self.config)?;
        self.validate_user_volume_mounts_available(&validated.driver_config, &sandbox.workspace)
            .await?;
        let _ = self
            .resolve_gpu_cdi_devices(
                validated.gpu_requirements,
                &validated.driver_config,
                CdiGpuDefaultSelector::peek_device_ids,
            )
            .await?;
        Ok(Response::new(ValidateSandboxCreateResponse {}))
    }

    async fn get_sandbox(
        &self,
        request: Request<GetSandboxRequest>,
    ) -> Result<Response<GetSandboxResponse>, Status> {
        let request = request.into_inner();
        require_sandbox_identifier(&request.sandbox_id, &request.name)?;

        let sandbox = self
            .get_sandbox_snapshot(&request.sandbox_id, &request.name)
            .await?
            .ok_or_else(|| Status::not_found("sandbox not found"))?;

        if !request.sandbox_id.is_empty() && request.sandbox_id != sandbox.id {
            return Err(Status::failed_precondition(
                "sandbox_id did not match the fetched sandbox",
            ));
        }

        Ok(Response::new(GetSandboxResponse {
            sandbox: Some(sandbox),
        }))
    }

    async fn list_sandboxes(
        &self,
        _request: Request<ListSandboxesRequest>,
    ) -> Result<Response<ListSandboxesResponse>, Status> {
        Ok(Response::new(ListSandboxesResponse {
            sandboxes: self.current_snapshots().await?,
        }))
    }

    #[tracing::instrument(
        name = "docker.schedule_sandbox",
        skip(self, request),
        fields(
            otel.name = "docker.schedule_sandbox",
            otel.status_code = tracing::field::Empty,
            sandbox.id = %request.get_ref().sandbox.as_ref().map_or("", |sandbox| sandbox.id.as_str()),
            sandbox.name = %request.get_ref().sandbox.as_ref().map_or("", |sandbox| sandbox.name.as_str()),
        )
    )]
    async fn create_sandbox(
        &self,
        request: Request<CreateSandboxRequest>,
    ) -> Result<Response<CreateSandboxResponse>, Status> {
        let span_status = openshell_otel::ErrorStatusGuard::current();
        let sandbox = request
            .into_inner()
            .sandbox
            .ok_or_else(|| Status::invalid_argument("sandbox is required"))?;
        self.create_sandbox_inner(&sandbox).await?;
        span_status.finish(Ok(Response::new(CreateSandboxResponse::default())))
    }

    async fn suspend_sandbox(
        &self,
        _request: Request<SuspendSandboxRequest>,
    ) -> Result<Response<SuspendSandboxResponse>, Status> {
        Err(Status::unimplemented(
            "the Docker compute driver does not support sandbox suspend",
        ))
    }

    #[tracing::instrument(
        name = "docker.stop_sandbox",
        skip(self, request),
        fields(
            otel.name = "docker.stop_sandbox",
            otel.status_code = tracing::field::Empty,
            sandbox.id = %request.get_ref().sandbox_id,
            sandbox.name = %request.get_ref().name,
        )
    )]
    async fn stop_sandbox(
        &self,
        request: Request<StopSandboxRequest>,
    ) -> Result<Response<StopSandboxResponse>, Status> {
        let span_status = openshell_otel::ErrorStatusGuard::current();
        let mut request = request.into_inner();
        require_sandbox_identifier(&request.sandbox_id, &request.name)?;

        let Some(id) = self
            .resolve_lifecycle_id(&request.sandbox_id, &request.name)
            .await?
        else {
            return Err(Status::not_found("sandbox not found"));
        };
        request.sandbox_id = id;
        let _lifecycle = self
            .image_update_gates
            .gate_for(&request.sandbox_id)
            .lock_owned()
            .await;
        self.lifecycle_event_fences
            .request_stop(&request.sandbox_id, &request.name);
        if let Err(error) = self
            .stop_sandbox_inner(&request.sandbox_id, &request.name)
            .await
        {
            self.lifecycle_event_fences
                .clear_stop(&request.sandbox_id, &request.name);
            return Err(error);
        }
        if let Err(error) = self
            .publish_container_snapshot(&request.sandbox_id, &request.name)
            .await
        {
            self.lifecycle_event_fences
                .clear_stop(&request.sandbox_id, &request.name);
            return Err(error);
        }
        span_status.finish(Ok(Response::new(StopSandboxResponse {})))
    }

    async fn start_sandbox(
        &self,
        request: Request<StartSandboxRequest>,
    ) -> Result<Response<StartSandboxResponse>, Status> {
        let request = request.into_inner();
        let driver = self.clone();
        let sandbox_id = request.sandbox_id.clone();
        let sandbox_name = request.name.clone();
        let start = async move {
            Box::pin(driver.start_sandbox_with_folders(
                &request.sandbox_id,
                &request.name,
                &request.generation_id,
                &request.launch_authentication,
                request.sandbox.as_ref(),
                &request.connected_folders,
            ))
            .await
        };
        let started = if self.config.connected_folders.is_some() {
            tokio::spawn(start)
                .await
                .map_err(|error| Status::internal(format!("Docker start task failed: {error}")))??
        } else {
            start.await?
        };
        if !started {
            return Err(Status::not_found("sandbox not found"));
        }
        self.publish_container_snapshot(&sandbox_id, &sandbox_name)
            .await?;
        Ok(Response::new(StartSandboxResponse::default()))
    }

    #[tracing::instrument(
        name = "docker.delete_sandbox",
        skip(self, request),
        fields(
            otel.name = "docker.delete_sandbox",
            otel.status_code = tracing::field::Empty,
            sandbox.id = %request.get_ref().sandbox_id,
            sandbox.name = %request.get_ref().name,
        )
    )]
    async fn delete_sandbox(
        &self,
        request: Request<DeleteSandboxRequest>,
    ) -> Result<Response<DeleteSandboxResponse>, Status> {
        let span_status = openshell_otel::ErrorStatusGuard::current();
        let mut request = request.into_inner();
        require_sandbox_identifier(&request.sandbox_id, &request.name)?;

        let Some(id) = self
            .resolve_lifecycle_id(&request.sandbox_id, &request.name)
            .await?
        else {
            return Ok(Response::new(DeleteSandboxResponse { deleted: false }));
        };
        request.sandbox_id = id;
        let _lifecycle = self
            .image_update_gates
            .gate_for(&request.sandbox_id)
            .lock_owned()
            .await;
        let event_sandbox_id = request.sandbox_id.clone();
        let deleted = self
            .delete_sandbox_inner(&request.sandbox_id, &request.name)
            .await?;
        self.remove_connected_share(&request.sandbox_id).await;
        self.lifecycle_event_fences
            .remove(&event_sandbox_id, &request.name);
        if deleted && !event_sandbox_id.is_empty() {
            let _ = self.events.send(WatchSandboxesEvent {
                payload: Some(watch_sandboxes_event::Payload::Deleted(
                    WatchSandboxesDeletedEvent {
                        sandbox_id: event_sandbox_id,
                    },
                )),
            });
        }

        span_status.finish(Ok(Response::new(DeleteSandboxResponse { deleted })))
    }

    async fn watch_sandboxes(
        &self,
        _request: Request<WatchSandboxesRequest>,
    ) -> Result<Response<Self::WatchSandboxesStream>, Status> {
        // Subscribe before taking the initial snapshot so any event emitted
        // between the snapshot and this subscriber becoming active is still
        // delivered. Downstream consumers treat sandbox events as
        // idempotent (keyed by sandbox id), so a duplicate event is benign
        // while a missed one leaks state.
        let mut rx = self.events.subscribe();
        let initial = self.current_snapshots().await?;
        let (tx, out_rx) = mpsc::channel(WATCH_BUFFER);
        tokio::spawn(async move {
            for sandbox in initial {
                if tx
                    .send(Ok(WatchSandboxesEvent {
                        payload: Some(watch_sandboxes_event::Payload::Sandbox(
                            WatchSandboxesSandboxEvent {
                                sandbox: Some(sandbox),
                            },
                        )),
                    }))
                    .await
                    .is_err()
                {
                    return;
                }
            }

            loop {
                match rx.recv().await {
                    Ok(event) => {
                        if tx.send(Ok(event)).await.is_err() {
                            return;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => {}
                    Err(broadcast::error::RecvError::Closed) => return,
                }
            }
        });

        Ok(Response::new(Box::pin(ReceiverStream::new(out_rx))))
    }

    async fn ensure_workspace(
        &self,
        _request: Request<EnsureWorkspaceRequest>,
    ) -> Result<Response<EnsureWorkspaceResponse>, Status> {
        Ok(Response::new(EnsureWorkspaceResponse {}))
    }

    async fn delete_workspace(
        &self,
        _request: Request<DeleteWorkspaceRequest>,
    ) -> Result<Response<DeleteWorkspaceResponse>, Status> {
        Ok(Response::new(DeleteWorkspaceResponse {}))
    }

    async fn attach_connected_folder(
        &self,
        request: Request<AttachConnectedFolderRequest>,
    ) -> Result<Response<AttachConnectedFolderResponse>, Status> {
        let request = request.into_inner();
        let folder = request
            .folder
            .ok_or_else(|| Status::invalid_argument("folder is required"))?;
        let driver = self.clone();
        let outcome = tokio::spawn(async move {
            driver
                .attach_connected_folder_inner(&request.sandbox_id, &request.name, &folder, true)
                .await
        })
        .await
        .map_err(|error| {
            Status::internal(format!("connected folder attach task failed: {error}"))
        })??;
        // `live` is false when the attach had to stop the workload.
        Ok(Response::new(AttachConnectedFolderResponse {
            live: outcome.live,
        }))
    }

    async fn detach_connected_folder(
        &self,
        request: Request<DetachConnectedFolderRequest>,
    ) -> Result<Response<DetachConnectedFolderResponse>, Status> {
        let request = request.into_inner();
        let driver = self.clone();
        tokio::spawn(async move {
            driver
                .detach_connected_folder_inner(
                    &request.sandbox_id,
                    &request.name,
                    &request.folder_name,
                    true,
                )
                .await
        })
        .await
        .map_err(|error| {
            Status::internal(format!("connected folder detach task failed: {error}"))
        })??;
        Ok(Response::new(DetachConnectedFolderResponse {}))
    }
}

impl DockerProvisioningFailure {
    fn new(reason: &'static str, message: impl Into<String>) -> Self {
        Self {
            reason,
            message: message.into(),
        }
    }

    fn from_status(reason: &'static str, status: Status) -> Self {
        Self::new(reason, status.message())
    }

    fn from_admission_status(status: Status) -> Self {
        let reason = if status.code() == tonic::Code::FailedPrecondition {
            "ResourceAdmissionDenied"
        } else {
            "ResourceAdmissionLookupFailed"
        };
        Self::from_status(reason, status)
    }
}

fn sandbox_image(sandbox: &DriverSandbox) -> Option<String> {
    sandbox
        .spec
        .as_ref()
        .and_then(|spec| spec.template.as_ref())
        .map(|template| template.image.clone())
        .filter(|image| !image.trim().is_empty())
}

fn pending_sandbox_snapshot(
    sandbox: &DriverSandbox,
    namespace: &str,
    condition: DriverCondition,
    deleting: bool,
) -> DriverSandbox {
    DriverSandbox {
        id: sandbox.id.clone(),
        name: sandbox.name.clone(),
        namespace: namespace.to_string(),
        spec: None,
        status: Some(DriverSandboxStatus {
            name: sandbox.name.clone(),
            instance_id: String::new(),
            agent_fd: String::new(),
            sandbox_fd: String::new(),
            conditions: vec![condition],
            deleting,
            ..Default::default()
        }),
        workspace: sandbox.workspace.clone(),
    }
}

fn pending_sandbox_record_id(
    pending: &HashMap<String, PendingSandboxRecord>,
    sandbox_id: &str,
    sandbox_name: &str,
) -> Result<Option<String>, Status> {
    if !sandbox_id.is_empty() {
        return Ok(pending
            .get(sandbox_id)
            .map(|record| record.sandbox.id.clone()));
    }

    let mut matches = pending
        .values()
        .filter(|record| !sandbox_name.is_empty() && record.sandbox.name == sandbox_name)
        .map(|record| record.sandbox.id.clone());
    let first = matches.next();
    if first.is_some() && matches.next().is_some() {
        return Err(Status::failed_precondition(format!(
            "multiple pending Docker sandboxes are named '{sandbox_name}'; use sandbox_id"
        )));
    }
    Ok(first)
}

fn provisioning_condition() -> DriverCondition {
    DriverCondition {
        r#type: "Ready".to_string(),
        status: "False".to_string(),
        reason: "Starting".to_string(),
        message: "Docker container is starting".to_string(),
        transition_time: None,
    }
}

fn error_condition(reason: &str, message: &str) -> DriverCondition {
    DriverCondition {
        r#type: "Ready".to_string(),
        status: "False".to_string(),
        reason: reason.to_string(),
        message: message.to_string(),
        transition_time: None,
    }
}

fn set_sandbox_ready_condition(sandbox: &mut DriverSandbox, condition: DriverCondition) {
    let Some(status) = sandbox.status.as_mut() else {
        return;
    };
    if let Some(existing) = status
        .conditions
        .iter_mut()
        .find(|existing| existing.r#type == "Ready")
    {
        *existing = condition;
    } else {
        status.conditions.push(condition);
    }
}

fn platform_event(
    source: &str,
    event_type: &str,
    reason: &str,
    message: String,
) -> DriverPlatformEvent {
    DriverPlatformEvent {
        event_time: openshell_core::time::timestamp_from_millis(openshell_core::time::now_ms())
            .ok(),
        source: source.to_string(),
        r#type: event_type.to_string(),
        reason: reason.to_string(),
        message,
        metadata: HashMap::new(),
    }
}

fn docker_pull_progress_event(image: &str, info: &CreateImageInfo) -> Option<DriverPlatformEvent> {
    let status = info.status.as_deref().map(str::trim)?;
    if status.is_empty() {
        return None;
    }

    let mut metadata = HashMap::from([
        ("image_ref".to_string(), image.to_string()),
        ("docker_status".to_string(), status.to_string()),
    ]);
    if let Some(layer_id) = info.id.as_deref().filter(|id| !id.is_empty()) {
        metadata.insert("layer_id".to_string(), layer_id.to_string());
    }
    if let Some(detail) = docker_pull_progress_detail(info) {
        metadata.insert("detail".to_string(), detail);
    }
    attach_docker_progress_metadata(&mut metadata, "PullingLayer", status);

    Some(DriverPlatformEvent {
        event_time: openshell_core::time::timestamp_from_millis(openshell_core::time::now_ms())
            .ok(),
        source: "docker".to_string(),
        r#type: "Normal".to_string(),
        reason: "PullingLayer".to_string(),
        message: docker_pull_message(info, status),
        metadata,
    })
}

fn docker_pull_message(info: &CreateImageInfo, status: &str) -> String {
    info.id.as_deref().filter(|id| !id.is_empty()).map_or_else(
        || format!("Docker image pull: {status}"),
        |layer_id| format!("Docker image pull {layer_id}: {status}"),
    )
}

fn docker_pull_progress_detail(info: &CreateImageInfo) -> Option<String> {
    let status = info.status.as_deref().unwrap_or("Pulling");
    let layer_id = info.id.as_deref().filter(|id| !id.is_empty());
    let progress = info
        .progress_detail
        .as_ref()
        .and_then(format_progress_detail);

    match (layer_id, progress) {
        (Some(layer_id), Some(progress)) => Some(format!("{status} {layer_id} ({progress})")),
        (Some(layer_id), None) => Some(format!("{status} {layer_id}")),
        (None, Some(progress)) => Some(format!("{status} ({progress})")),
        (None, None) => (!status.is_empty()).then(|| status.to_string()),
    }
}

fn format_progress_detail(progress: &ProgressDetail) -> Option<String> {
    let current = progress.current.and_then(|value| u64::try_from(value).ok());
    let total = progress
        .total
        .and_then(|value| u64::try_from(value).ok())
        .filter(|value| *value > 0);

    match (current, total) {
        (Some(current), Some(total)) => {
            Some(format!("{}/{}", format_bytes(current), format_bytes(total)))
        }
        (Some(current), _) if current > 0 => Some(format_bytes(current)),
        _ => None,
    }
}

fn attach_docker_progress_metadata(
    metadata: &mut HashMap<String, String>,
    reason: &str,
    message: &str,
) {
    match reason {
        "Scheduled" => {
            mark_progress_complete(
                metadata,
                PROGRESS_STEP_REQUESTING_SANDBOX,
                "Sandbox allocated",
            );
            mark_progress_active(metadata, PROGRESS_STEP_PULLING_IMAGE);
            if let Some(image) = metadata.get("image_ref").cloned() {
                mark_progress_detail(metadata, image);
            }
        }
        "Pulling" => {
            mark_progress_active(metadata, PROGRESS_STEP_PULLING_IMAGE);
            if let Some(image) = metadata.get("image_ref").cloned() {
                mark_progress_detail(metadata, image);
            }
        }
        "PullingLayer" => {
            mark_progress_active(metadata, PROGRESS_STEP_PULLING_IMAGE);
            if let Some(detail) = metadata
                .get("detail")
                .cloned()
                .filter(|detail| !detail.is_empty())
            {
                mark_progress_detail(metadata, detail);
            } else if !message.is_empty() {
                mark_progress_detail(metadata, message);
            }
        }
        "ImagePresent" => {
            mark_progress_complete(
                metadata,
                PROGRESS_STEP_PULLING_IMAGE,
                "Image already present",
            );
            mark_progress_active(metadata, PROGRESS_STEP_STARTING_SANDBOX);
        }
        "Pulled" => {
            mark_progress_complete(metadata, PROGRESS_STEP_PULLING_IMAGE, "Image pulled");
            mark_progress_active(metadata, PROGRESS_STEP_STARTING_SANDBOX);
        }
        "Created" => {
            mark_progress_active(metadata, PROGRESS_STEP_STARTING_SANDBOX);
            mark_progress_detail(metadata, "Container created");
        }
        "Started" => {
            mark_progress_active(metadata, PROGRESS_STEP_STARTING_SANDBOX);
            mark_progress_detail(metadata, "Waiting for supervisor relay");
        }
        _ => {}
    }
}

#[cfg(test)]
fn docker_driver_config(
    template: &DriverSandboxTemplate,
    enable_bind_mounts: bool,
) -> Result<DockerSandboxDriverConfig, Status> {
    let config =
        DockerSandboxDriverConfig::from_template(template).map_err(Status::invalid_argument)?;
    validate_docker_driver_mounts(&config.mounts, enable_bind_mounts)?;
    Ok(config)
}

/// Collect user-supplied bind mounts as string-format binds.
///
/// Bind mounts use the legacy `Binds` field (`-v` syntax) rather than the
/// structured `Mount` API because the Docker Engine Mount object does not
/// support `SELinux` relabelling (`:z` / `:Z`).  The string format does.
fn docker_driver_bind_strings(config: &DockerSandboxDriverConfig) -> Result<Vec<String>, Status> {
    config
        .mounts
        .iter()
        .filter_map(|m| match m {
            DockerDriverMountConfig::Bind {
                source,
                target,
                read_only,
                selinux_label,
            } => Some(docker_bind_string(
                source,
                target,
                *read_only,
                *selinux_label,
            )),
            _ => None,
        })
        .collect()
}

fn docker_bind_string(
    source: &str,
    target: &str,
    read_only: bool,
    selinux_label: Option<SelinuxLabel>,
) -> Result<String, Status> {
    driver_mounts::validate_absolute_mount_source(source, "bind source")
        .map_err(Status::failed_precondition)?;
    // Legacy `-v` binds silently create missing source directories as empty,
    // root-owned paths.  The structured `--mount` API that was used before this
    // change rejected missing sources at container-create time.  Preserve that
    // fail-fast behaviour with an explicit existence check.
    if !Path::new(source).exists() {
        return Err(Status::failed_precondition(format!(
            "bind source path does not exist: {source}"
        )));
    }
    driver_mounts::validate_container_mount_target(target).map_err(Status::failed_precondition)?;
    let normalized_target = driver_mounts::normalize_mount_target(target);

    let mut opts = Vec::new();
    if read_only {
        opts.push("ro");
    }
    match selinux_label {
        Some(SelinuxLabel::Shared) => opts.push("z"),
        Some(SelinuxLabel::Private) => opts.push("Z"),
        None => {}
    }

    if opts.is_empty() {
        Ok(format!("{source}:{normalized_target}"))
    } else {
        Ok(format!("{source}:{normalized_target}:{}", opts.join(",")))
    }
}

/// Collect user-supplied non-bind mounts as structured `Mount` objects.
fn docker_driver_mounts(config: &DockerSandboxDriverConfig) -> Result<Vec<Mount>, Status> {
    config
        .mounts
        .iter()
        .filter_map(|m| docker_mount_from_config(m).transpose())
        .collect()
}

fn docker_mount_from_config(config: &DockerDriverMountConfig) -> Result<Option<Mount>, Status> {
    match config {
        DockerDriverMountConfig::Bind { .. } => {
            // Bind mounts are handled via docker_driver_bind_strings.
            Ok(None)
        }
        DockerDriverMountConfig::Volume {
            source,
            target,
            read_only,
            no_copy,
            subpath,
        } => Ok(Some(Mount {
            typ: Some(MountTypeEnum::VOLUME),
            source: Some(source.clone()),
            target: Some(target.clone()),
            read_only: Some(*read_only),
            volume_options: (*no_copy || subpath.is_some()).then(|| MountVolumeOptions {
                no_copy: (*no_copy).then_some(true),
                subpath: subpath.clone(),
                ..Default::default()
            }),
            ..Default::default()
        })),
        DockerDriverMountConfig::Tmpfs {
            target,
            options,
            size_bytes,
            mode,
        } => Ok(Some(Mount {
            typ: Some(MountTypeEnum::TMPFS),
            target: Some(target.clone()),
            tmpfs_options: Some(MountTmpfsOptions {
                size_bytes: validate_optional_positive_integral_i64(
                    *size_bytes,
                    "tmpfs size_bytes",
                )?,
                mode: validate_optional_nonnegative_integral_i64(*mode, "tmpfs mode")?,
                options: (!options.is_empty())
                    .then(|| {
                        options
                            .iter()
                            .map(|option| docker_tmpfs_option(option))
                            .collect::<Result<Vec<_>, _>>()
                    })
                    .transpose()?,
            }),
            ..Default::default()
        })),
        DockerDriverMountConfig::Image { .. } => Err(Status::failed_precondition(
            "invalid docker driver_config: docker image mounts are not supported",
        )),
    }
}

fn validate_docker_driver_mounts(
    mounts: &[DockerDriverMountConfig],
    enable_bind_mounts: bool,
) -> Result<(), Status> {
    let mut targets = HashSet::new();
    for mount in mounts {
        let target = match mount {
            DockerDriverMountConfig::Bind { source, target, .. } => {
                if !enable_bind_mounts {
                    return Err(Status::failed_precondition(
                        "docker bind mounts require enable_bind_mounts = true in [openshell.drivers.docker]",
                    ));
                }
                driver_mounts::validate_absolute_mount_source(source, "bind source")
                    .map_err(Status::failed_precondition)?;
                target
            }
            DockerDriverMountConfig::Volume {
                source,
                target,
                subpath,
                ..
            } => {
                driver_mounts::validate_mount_source(source, "volume source")
                    .map_err(Status::failed_precondition)?;
                if let Some(subpath) = subpath {
                    driver_mounts::validate_mount_subpath(subpath)
                        .map_err(Status::failed_precondition)?;
                }
                target
            }
            DockerDriverMountConfig::Tmpfs {
                target,
                options,
                size_bytes,
                mode,
            } => {
                validate_optional_positive_integral_i64(*size_bytes, "tmpfs size_bytes")?;
                validate_optional_nonnegative_integral_i64(*mode, "tmpfs mode")?;
                for option in options {
                    docker_tmpfs_option(option)?;
                }
                target
            }
            DockerDriverMountConfig::Image {
                source,
                target,
                read_only,
                subpath,
            } => {
                let _ = (source, target, read_only, subpath);
                return Err(Status::failed_precondition(
                    "invalid docker driver_config: docker image mounts are not supported",
                ));
            }
        };
        driver_mounts::validate_container_mount_target(target)
            .map_err(Status::failed_precondition)?;
        let normalized_target = driver_mounts::normalize_mount_target(target);
        if !targets.insert(normalized_target.clone()) {
            return Err(Status::failed_precondition(format!(
                "duplicate docker driver_config mount target '{normalized_target}'"
            )));
        }
    }
    Ok(())
}

fn validate_optional_positive_integral_i64(
    value: Option<f64>,
    field: &str,
) -> Result<Option<i64>, Status> {
    let Some(value) = validate_optional_integral_i64(value, field)? else {
        return Ok(None);
    };
    if value <= 0 {
        return Err(Status::failed_precondition(format!(
            "{field} must be positive"
        )));
    }
    Ok(Some(value))
}

fn validate_optional_nonnegative_integral_i64(
    value: Option<f64>,
    field: &str,
) -> Result<Option<i64>, Status> {
    let Some(value) = validate_optional_integral_i64(value, field)? else {
        return Ok(None);
    };
    if value < 0 {
        return Err(Status::failed_precondition(format!(
            "{field} must be zero or greater"
        )));
    }
    Ok(Some(value))
}

fn validate_optional_integral_i64(value: Option<f64>, field: &str) -> Result<Option<i64>, Status> {
    let Some(value) = value else {
        return Ok(None);
    };
    if !value.is_finite() || value.fract() != 0.0 {
        return Err(Status::failed_precondition(format!(
            "{field} must be an integer"
        )));
    }
    value.to_string().parse::<i64>().map(Some).map_err(|_| {
        Status::failed_precondition(format!("{field} must be representable as an i64"))
    })
}

fn docker_tmpfs_option(option: &str) -> Result<Vec<String>, Status> {
    let option = option.trim();
    if option.is_empty() {
        return Err(Status::failed_precondition(
            "tmpfs options must not contain empty values",
        ));
    }
    if let Some((key, value)) = option.split_once('=') {
        let key = key.trim();
        let value = value.trim();
        if key.is_empty() || value.is_empty() {
            return Err(Status::failed_precondition(
                "tmpfs key=value options must include both key and value",
            ));
        }
        Ok(vec![key.to_string(), value.to_string()])
    } else {
        Ok(vec![option.to_string()])
    }
}

fn docker_volume_identity(volume: &bollard::models::Volume) -> serde_json::Value {
    serde_json::json!({"name": volume.name, "driver": volume.driver, "options": volume.options,
        "created_at": volume.created_at, "mountpoint": volume.mountpoint})
}

/// The create spec's mounts that describe this attachment: volume mounts of
/// `name` at `destination`, from the inspected `HostConfig.Mounts` (the
/// inspected `Mounts` carry no subpath). Empty when no retained entry matches
/// the effective mount, a shape the driver never creates.
fn inspected_volume_specs<'a>(
    container: &'a bollard::models::ContainerInspectResponse,
    name: &str,
    destination: Option<&str>,
) -> Vec<&'a Mount> {
    container
        .host_config
        .as_ref()
        .and_then(|host_config| host_config.mounts.as_deref())
        .unwrap_or_default()
        .iter()
        .filter(|mount| {
            mount.source.as_deref() == Some(name)
                && destination.is_some()
                && mount.target.as_deref() == destination
                && mount.typ == Some(MountTypeEnum::VOLUME)
        })
        .collect()
}

fn docker_volume_is_bind_backed(volume: &bollard::models::Volume) -> bool {
    volume.driver == "local"
        && volume.options.get("o").is_some_and(|options| {
            options.split(',').any(|option| {
                let option = option.trim();
                option.eq_ignore_ascii_case("bind") || option.eq_ignore_ascii_case("rbind")
            })
        })
}

fn build_binds(_sandbox: &DriverSandbox, _config: &DockerDriverRuntimeConfig) -> Vec<String> {
    Vec::new()
}

fn docker_boundary_state_dir(
    sandbox: &DriverSandbox,
    config: &DockerDriverRuntimeConfig,
) -> Result<PathBuf, Status> {
    docker_boundary_state_dir_by_id(&sandbox.id, config)
}

fn docker_boundary_state_dir_by_id(
    sandbox_id: &str,
    config: &DockerDriverRuntimeConfig,
) -> Result<PathBuf, Status> {
    sandbox_token_host_path_by_id(sandbox_id, config).and_then(|path| {
        path.parent()
            .map(Path::to_path_buf)
            .ok_or_else(|| Status::internal("docker boundary state path has no parent"))
    })
}

fn docker_channel_volume_name(
    sandbox: &DriverSandbox,
    config: &DockerDriverRuntimeConfig,
) -> String {
    docker_channel_volume_name_by_id(&sandbox.id, config)
}

fn docker_channel_volume_name_by_id(
    sandbox_id: &str,
    config: &DockerDriverRuntimeConfig,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(config.sandbox_namespace.as_bytes());
    hasher.update([0]);
    hasher.update(sandbox_id.as_bytes());
    let digest = format!("{:x}", hasher.finalize());
    format!("openshell-channel-{}", &digest[..32])
}

fn docker_supervisor_volume_name(
    sandbox: &DriverSandbox,
    config: &DockerDriverRuntimeConfig,
) -> String {
    docker_supervisor_volume_name_by_id(&sandbox.id, config)
}

fn docker_supervisor_volume_name_by_id(
    sandbox_id: &str,
    config: &DockerDriverRuntimeConfig,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(config.sandbox_namespace.as_bytes());
    hasher.update([0]);
    hasher.update(sandbox_id.as_bytes());
    let digest = format!("{:x}", hasher.finalize());
    format!("openshell-supervisor-{}", &digest[..32])
}

fn docker_control_volume_name_by_id(
    sandbox_id: &str,
    config: &DockerDriverRuntimeConfig,
) -> String {
    docker_channel_volume_name_by_id(sandbox_id, config).replacen(
        "openshell-channel-",
        "openshell-control-",
        1,
    )
}

async fn create_docker_channel_volume(
    docker: &Docker,
    sandbox: &DriverSandbox,
    config: &DockerDriverRuntimeConfig,
    create: bool,
) -> Result<(), Status> {
    let mut names = vec![docker_channel_volume_name(sandbox, config)];
    if config.shared_supervisor.is_none() {
        names.push(docker_supervisor_volume_name(sandbox, config));
        names.push(docker_control_volume_name_by_id(&sandbox.id, config));
    }
    for (index, name) in names.iter().enumerate() {
        if let Err(error) =
            create_docker_runtime_volume(docker, sandbox, config, name.clone(), create).await
        {
            for created in &names[..index] {
                let _ = remove_docker_volume(docker, created).await;
            }
            return Err(error);
        }
    }
    Ok(())
}

async fn create_docker_runtime_volume(
    docker: &Docker,
    sandbox: &DriverSandbox,
    config: &DockerDriverRuntimeConfig,
    name: String,
    create: bool,
) -> Result<(), Status> {
    let expected_labels = HashMap::from([
        (
            LABEL_MANAGED_BY.to_string(),
            LABEL_MANAGED_BY_VALUE.to_string(),
        ),
        (LABEL_SANDBOX_ID.to_string(), sandbox.id.clone()),
        (
            LABEL_SANDBOX_NAMESPACE.to_string(),
            config.sandbox_namespace.clone(),
        ),
        (
            LABEL_ISOLATION_BACKEND.to_string(),
            LABEL_ISOLATION_BACKEND_OPEN_SHELL.to_string(),
        ),
    ]);
    if create {
        docker
            .create_volume(VolumeCreateRequest {
                name: Some(name.clone()),
                labels: Some(expected_labels.clone()),
                ..Default::default()
            })
            .await
            .map_err(|error| {
                Status::internal(format!("create Docker sandbox runtime volume: {error}"))
            })?;
    }
    let volume = docker.inspect_volume(&name).await.map_err(|error| {
        Status::internal(format!("inspect Docker sandbox channel volume: {error}"))
    })?;
    if volume.driver != "local"
        || !volume.options.is_empty()
        || expected_labels
            .iter()
            .any(|(key, value)| volume.labels.get(key) != Some(value))
    {
        return Err(Status::failed_precondition(format!(
            "Docker sandbox runtime volume '{name}' already exists without the expected local-driver ownership labels"
        )));
    }
    Ok(())
}

async fn remove_docker_owned_storage_by_id(
    docker: &Docker,
    sandbox_id: &str,
    config: &DockerDriverRuntimeConfig,
) -> Result<(), Status> {
    workspace::remove(docker, sandbox_id, config).await?;
    remove_docker_channel_volume_by_id(docker, sandbox_id, config).await
}

async fn remove_docker_channel_volume_by_id(
    docker: &Docker,
    sandbox_id: &str,
    config: &DockerDriverRuntimeConfig,
) -> Result<(), Status> {
    remove_docker_volume(
        docker,
        &docker_channel_volume_name_by_id(sandbox_id, config),
    )
    .await?;
    remove_docker_volume(
        docker,
        &docker_supervisor_volume_name_by_id(sandbox_id, config),
    )
    .await?;
    remove_docker_volume(
        docker,
        &docker_control_volume_name_by_id(sandbox_id, config),
    )
    .await
}

async fn remove_docker_volume(docker: &Docker, name: &str) -> Result<(), Status> {
    docker
        .remove_volume(name, None::<bollard::query_parameters::RemoveVolumeOptions>)
        .await
        .or_else(|error| {
            if is_not_found_error(&error) {
                Ok(())
            } else {
                Err(error)
            }
        })
        .map_err(|error| Status::internal(format!("remove Docker sandbox runtime volume: {error}")))
}

fn sandbox_token_host_path(
    sandbox: &DriverSandbox,
    config: &DockerDriverRuntimeConfig,
) -> Result<PathBuf, Status> {
    sandbox_token_host_path_by_id(&sandbox.id, config)
}

fn sandbox_token_host_path_by_id(
    sandbox_id: &str,
    config: &DockerDriverRuntimeConfig,
) -> Result<PathBuf, Status> {
    openshell_core::driver_utils::sandbox_token_path(
        "docker-sandbox-tokens",
        Some(&config.sandbox_namespace),
        sandbox_id,
    )
    .map_err(|err| {
        Status::internal(format!(
            "resolve sandbox token state directory failed: {err}"
        ))
    })
}

async fn write_sandbox_token_file(
    sandbox: &DriverSandbox,
    config: &DockerDriverRuntimeConfig,
) -> Result<bool, Status> {
    let Some(spec) = sandbox.spec.as_ref() else {
        return Ok(false);
    };
    let path = sandbox_token_host_path(sandbox, config)?;
    if spec.sandbox_token.is_empty() {
        // Restart reconciliation receives a durable public Sandbox, which
        // intentionally excludes the bearer token. Its existing private token
        // file remains the source of truth while the stopped workload is held
        // as rollback state.
        return Ok(path.is_file());
    }
    if let Some(parent) = path.parent() {
        openshell_core::paths::create_dir_restricted(parent).map_err(|err| {
            Status::internal(format!(
                "create sandbox token directory {} failed: {err}",
                parent.display()
            ))
        })?;
    }
    tokio::fs::write(&path, format!("{}\n", spec.sandbox_token))
        .await
        .map_err(|err| {
            Status::internal(format!(
                "write sandbox token file {} failed: {err}",
                path.display()
            ))
        })?;
    openshell_core::paths::set_file_owner_only(&path).map_err(|err| {
        Status::internal(format!(
            "restrict sandbox token file {} failed: {err}",
            path.display()
        ))
    })?;
    Ok(true)
}

fn prepare_docker_boundary_state_dir(
    sandbox: &DriverSandbox,
    config: &DockerDriverRuntimeConfig,
) -> Result<PathBuf, Status> {
    let directory = docker_boundary_state_dir(sandbox, config)?;
    openshell_core::paths::create_dir_restricted(&directory).map_err(|error| {
        Status::internal(format!(
            "create Docker boundary state directory {}: {error}",
            directory.display()
        ))
    })?;
    Ok(directory)
}

async fn write_docker_boundary_file(path: &Path, contents: &[u8]) -> Result<(), Status> {
    tokio::fs::write(path, contents).await.map_err(|error| {
        Status::internal(format!(
            "write Docker boundary file {}: {error}",
            path.display()
        ))
    })?;
    openshell_core::paths::set_file_owner_only(path).map_err(|error| {
        Status::internal(format!(
            "restrict Docker boundary file {}: {error}",
            path.display()
        ))
    })
}

async fn adopt_or_verify_docker_start_generation(
    sandbox_id: &str,
    config: &DockerDriverRuntimeConfig,
    requested: &openshell_core::sandbox_generation::SandboxGenerationId,
) -> Result<(), Status> {
    let path = docker_boundary_state_dir_by_id(sandbox_id, config)?.join(START_GENERATION_FILE);
    adopt_or_verify_docker_start_generation_path(&path, requested).await
}

async fn adopt_or_verify_docker_start_generation_path(
    path: &Path,
    requested: &openshell_core::sandbox_generation::SandboxGenerationId,
) -> Result<(), Status> {
    let active = match tokio::fs::read_to_string(&path).await {
        Ok(active) => active,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let mut marker = match tokio::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
                .await
            {
                Ok(marker) => marker,
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    let active = tokio::fs::read_to_string(&path).await.map_err(|error| {
                        Status::failed_precondition(format!(
                            "read concurrently adopted Docker sandbox generation {}: {error}",
                            path.display()
                        ))
                    })?;
                    return verify_docker_start_generation_value(&active, requested);
                }
                Err(error) => {
                    return Err(Status::failed_precondition(format!(
                        "adopt active Docker sandbox generation {}: {error}",
                        path.display()
                    )));
                }
            };
            marker
                .write_all(requested.as_str().as_bytes())
                .await
                .map_err(|error| {
                    Status::internal(format!(
                        "write adopted Docker sandbox generation {}: {error}",
                        path.display()
                    ))
                })?;
            marker.flush().await.map_err(|error| {
                Status::internal(format!(
                    "flush adopted Docker sandbox generation {}: {error}",
                    path.display()
                ))
            })?;
            openshell_core::paths::set_file_owner_only(path).map_err(|error| {
                Status::internal(format!(
                    "restrict adopted Docker sandbox generation {}: {error}",
                    path.display()
                ))
            })?;
            return Ok(());
        }
        Err(error) => {
            return Err(Status::failed_precondition(format!(
                "read active Docker sandbox generation {}: {error}",
                path.display()
            )));
        }
    };
    verify_docker_start_generation_value(&active, requested)
}

fn verify_docker_start_generation_value(
    active: &str,
    requested: &openshell_core::sandbox_generation::SandboxGenerationId,
) -> Result<(), Status> {
    if active.trim() == requested.as_str() {
        return Ok(());
    }
    Err(Status::failed_precondition(format!(
        "Docker sandbox is already running generation {}",
        active.trim()
    )))
}

fn append_docker_archive_directory(
    archive: &mut tar::Builder<Vec<u8>>,
    path: &str,
    mode: u32,
    uid: u32,
    gid: u32,
) -> Result<(), Status> {
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(tar::EntryType::Directory);
    header.set_mode(mode);
    header.set_uid(u64::from(uid));
    header.set_gid(u64::from(gid));
    header.set_mtime(0);
    header.set_size(0);
    header.set_cksum();
    archive
        .append_data(&mut header, path, std::io::empty())
        .map_err(|error| Status::internal(format!("build Docker sandbox archive: {error}")))
}

fn append_docker_archive_file(
    archive: &mut tar::Builder<Vec<u8>>,
    path: &str,
    mode: u32,
    uid: u32,
    gid: u32,
    contents: &[u8],
) -> Result<(), Status> {
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(tar::EntryType::Regular);
    header.set_mode(mode);
    header.set_uid(u64::from(uid));
    header.set_gid(u64::from(gid));
    header.set_mtime(0);
    header.set_size(contents.len() as u64);
    header.set_cksum();
    archive
        .append_data(&mut header, path, contents)
        .map_err(|error| Status::internal(format!("build Docker sandbox archive: {error}")))
}

#[derive(Clone, Copy)]
struct DockerSandboxTls<'a> {
    certificate: &'a [u8],
    private_key: &'a [u8],
}

fn docker_sandbox_bundle_archive(
    sandbox_binary: &[u8],
    boundary_config: &[u8],
    boundary_tls: DockerSandboxTls<'_>,
    identity: &ResolvedWorkloadIdentity,
    workspace_root: &str,
) -> Result<Vec<u8>, Status> {
    let mut archive = tar::Builder::new(Vec::new());
    append_docker_archive_directory(&mut archive, ".openshell", 0o755, 0, 0)?;
    append_docker_archive_directory(&mut archive, ".openshell/runtime", 0o555, 0, 0)?;
    append_docker_archive_directory(&mut archive, ".openshell/channel", 0o755, 0, 0)?;
    append_docker_archive_directory(
        &mut archive,
        ".openshell/channel/sandbox",
        // The sandbox owns this directory so it can consume bootstrap files
        // and create the control socket. The separate non-root supervisor
        // needs execute-only traversal to that known socket path; mutual TLS
        // authenticates the endpoint and the files beneath remain 0600.
        0o711,
        identity.uid,
        identity.gid,
    )?;
    // The control volume is read-only in the runtime container; the
    // supervisor stager initializes it.
    append_docker_archive_file(
        &mut archive,
        ".openshell/runtime/openshell-sandbox",
        0o555,
        0,
        0,
        sandbox_binary,
    )?;
    append_docker_archive_file(
        &mut archive,
        ".openshell/channel/sandbox/bootstrap.json",
        0o600,
        identity.uid,
        identity.gid,
        boundary_config,
    )?;
    for (path, contents) in [
        (
            ".openshell/channel/sandbox/server.crt",
            boundary_tls.certificate,
        ),
        (
            ".openshell/channel/sandbox/server.key",
            boundary_tls.private_key,
        ),
    ] {
        append_docker_archive_file(
            &mut archive,
            path,
            0o600,
            identity.uid,
            identity.gid,
            contents,
        )?;
    }
    if workspace_root == driver_mounts::DEFAULT_WORKSPACE_ROOT {
        // The default workspace is driver-managed. Create it before the
        // capability-free sandbox starts because that process deliberately
        // has no authority to create or chown a directory beneath `/`.
        append_docker_archive_directory(
            &mut archive,
            workspace_root.trim_start_matches('/'),
            0o700,
            identity.uid,
            identity.gid,
        )?;
    }
    archive
        .into_inner()
        .map_err(|error| Status::internal(format!("finish Docker sandbox archive: {error}")))
}

async fn stage_docker_sandbox_bundle(
    docker: &Docker,
    container_id: &str,
    config: &DockerDriverRuntimeConfig,
    identity: &ResolvedWorkloadIdentity,
    boundary_config: &[u8],
    boundary_tls: DockerSandboxTls<'_>,
    workspace_root: &str,
) -> Result<(), Status> {
    let archive = docker_sandbox_bundle_archive(
        config.sandbox_binary.as_slice(),
        boundary_config,
        boundary_tls,
        identity,
        workspace_root,
    )?;
    let options = UploadToContainerOptionsBuilder::default()
        .path("/")
        .copy_uidgid("true")
        .build();
    docker
        .upload_to_container(
            container_id,
            Some(options),
            bollard::body_full(Bytes::from(archive)),
        )
        .await
        .map_err(|error| Status::internal(format!("stage Docker sandbox bundle: {error}")))?;
    Ok(())
}

/// Restore the old stopped workload's authenticated channel from the private
/// rollback state. This is used only after a replacement failure; its input is
/// driver-owned files saved before the mutation, never inspected container
/// configuration.
/// Stream a stopped workload's workspace through one bounded anonymous file.
/// Docker's archive endpoint returns an untrusted tar stream, so reject every
/// entry outside the original workspace and all non-file/non-directory entry
/// types before uploading the same filtered archive to the replacement.
fn decode_docker_launch_authentication(
    encoded: &[u8],
) -> Result<openshell_core::jwt::SandboxLaunchAuthentication, Status> {
    let authentication =
        serde_json::from_slice::<openshell_core::jwt::SandboxLaunchAuthentication>(encoded)
            .map_err(|error| {
                Status::failed_precondition(format!(
                    "decode Docker sandbox launch authentication: {error}"
                ))
            })?;
    authentication.validate().map_err(|error| {
        Status::failed_precondition(format!(
            "validate Docker sandbox launch authentication: {error}"
        ))
    })?;
    Ok(authentication)
}

fn gateway_verification_keys(
    keys: &[openshell_core::jwt::SessionVerificationKey],
) -> Result<Vec<GatewayVerificationKey>, Status> {
    keys.iter()
        .map(|key| {
            String::from_utf8(key.public_key_pem.clone())
                .map(|public_key_pem| GatewayVerificationKey {
                    key_id: key.key_id.clone(),
                    public_key_pem,
                })
                .map_err(|error| {
                    Status::failed_precondition(format!(
                        "Docker sandbox verification key is not UTF-8 PEM: {error}"
                    ))
                })
        })
        .collect()
}

async fn prepare_docker_boundary_files(
    docker: &Docker,
    sandbox: &DriverSandbox,
    config: &DockerDriverRuntimeConfig,
    container_id: &str,
    image: &DockerImageMetadata,
    workload_identity: &ResolvedWorkloadIdentity,
    gpu_requested: bool,
) -> Result<(), Status> {
    let directory = docker_boundary_state_dir(sandbox, config)?;
    let workspace_root = driver_mounts::resolve_oci_workspace_root(&image.working_dir)
        .map_err(Status::failed_precondition)?;
    let launch_authentication = sandbox
        .spec
        .as_ref()
        .filter(|spec| !spec.launch_authentication.is_empty())
        .ok_or_else(|| {
            Status::failed_precondition("Docker sandbox launch authentication is required")
        })
        .and_then(|spec| decode_docker_launch_authentication(&spec.launch_authentication))?;
    let session_id = launch_authentication.supervisor.session_id;
    let tls = generate_sandbox_tls_material(session_id)
        .map_err(|error| Status::internal(format!("generate Docker boundary TLS: {error}")))?;
    let verification_keys = gateway_verification_keys(&launch_authentication.verification_keys)?;
    let mut provisioning = isolation::DockerBoundarySpec {
        boundary_id: sandbox.id.clone(),
        generation: launch_authentication
            .supervisor
            .runtime_generation
            .to_string(),
        session_id,
        session_rotation: launch_authentication.supervisor.session_rotation,
        auth_epoch: launch_authentication.supervisor.auth_epoch,
        gateway_id: launch_authentication.gateway_id,
        verification_keys,
        container_id: container_id.to_string(),
        image_identity: image.id.clone(),
        gpu_requested,
        listener_socket: PathBuf::from(BOUNDARY_SOCKET_MOUNT_PATH),
        control_socket: PathBuf::from(BOUNDARY_SOCKET_MOUNT_PATH),
        sandbox_tls: SandboxTlsServerConfig {
            certificate_chain_path: PathBuf::from(BOUNDARY_CERTIFICATE_MOUNT_PATH),
            private_key_path: PathBuf::from(BOUNDARY_PRIVATE_KEY_MOUNT_PATH),
        },
        supervisor_tls: SandboxTlsClientConfig {
            server_name: tls.server_name.clone(),
            trust_anchor_pem: tls.trust_anchor_pem.clone(),
        },
        host_gateway_ip: config.host_gateway_ip,
        workload_identity: workload_identity.clone(),
        child_env: docker_child_environment(sandbox),
    }
    .provision()
    .map_err(|error| Status::failed_precondition(error.to_string()))?;
    if config.workspace_storage == workspace::Storage::Persistent {
        let record = workspace::record_claim(&sandbox.id, config)?.ok_or_else(|| {
            Status::failed_precondition(
                "private Docker workspace record is missing during provisioning",
            )
        })?;
        for claims in [
            &mut provisioning.boundary_config.resource_claims,
            &mut provisioning.runtime_descriptor.resource_claims,
        ] {
            claims.insert(workspace::RECORD_CLAIM.into(), record.clone());
        }
    }
    let boundary_config = provisioning
        .boundary_config
        .encode()
        .map_err(|error| Status::internal(error.to_string()))?;
    write_docker_boundary_file(&directory.join(BOUNDARY_CONFIG_FILE), &boundary_config).await?;
    write_docker_boundary_file(
        &directory.join(BOUNDARY_CERTIFICATE_FILE),
        tls.certificate_chain_pem.as_bytes(),
    )
    .await?;
    write_docker_boundary_file(
        &directory.join(BOUNDARY_PRIVATE_KEY_FILE),
        tls.private_key_pem.as_bytes(),
    )
    .await?;
    stage_docker_sandbox_bundle(
        docker,
        container_id,
        config,
        workload_identity,
        &boundary_config,
        DockerSandboxTls {
            certificate: tls.certificate_chain_pem.as_bytes(),
            private_key: tls.private_key_pem.as_bytes(),
        },
        &workspace_root,
    )
    .await?;
    let descriptor = provisioning
        .runtime_descriptor
        .backend_descriptor()
        .map_err(|error| Status::internal(error.to_string()))?;
    write_docker_boundary_file(
        &directory.join(RUNTIME_DESCRIPTOR_FILE),
        &descriptor.payload,
    )
    .await?;
    let supervisor_auth = serde_json::to_vec(&launch_authentication.supervisor)
        .map_err(|error| Status::internal(format!("encode Docker supervisor auth: {error}")))?;
    write_docker_boundary_file(
        &directory.join(SUPERVISOR_AUTH_BUNDLE_FILE),
        &supervisor_auth,
    )
    .await?;
    let main_process_spec = openshell_core::sandbox_env::MainProcessConfig::encode_driver_spec(
        sandbox.spec.as_ref(),
    )
    .map_err(|error| Status::internal(format!("encode Docker main process spec: {error}")))?;
    write_docker_boundary_file(
        &directory.join(MAIN_PROCESS_SPEC_FILE),
        main_process_spec.as_bytes(),
    )
    .await?;
    write_docker_boundary_file(
        &directory.join(WORKSPACE_ROOT_FILE),
        workspace_root.as_bytes(),
    )
    .await?;
    Ok(())
}

async fn docker_supervisor_bundle_archive(
    sandbox: &DriverSandbox,
    config: &DockerDriverRuntimeConfig,
) -> Result<Vec<u8>, Status> {
    let directory = docker_boundary_state_dir(sandbox, config)?;
    let runtime_descriptor = tokio::fs::read(directory.join(RUNTIME_DESCRIPTOR_FILE))
        .await
        .map_err(|error| Status::internal(format!("read Docker runtime descriptor: {error}")))?;
    let auth_bundle = tokio::fs::read(directory.join(SUPERVISOR_AUTH_BUNDLE_FILE))
        .await
        .map_err(|error| {
            Status::failed_precondition(format!("read Docker supervisor auth bundle: {error}"))
        })?;
    if auth_bundle.is_empty() {
        return Err(Status::failed_precondition(
            "Docker supervisor requires launch authentication",
        ));
    }
    let mut archive = tar::Builder::new(Vec::new());
    append_docker_archive_file(
        &mut archive,
        "runtime-descriptor.json",
        0o600,
        SUPERVISOR_UID,
        SUPERVISOR_GID,
        &runtime_descriptor,
    )?;
    append_docker_archive_file(
        &mut archive,
        "auth.json",
        0o600,
        SUPERVISOR_UID,
        SUPERVISOR_GID,
        &auth_bundle,
    )?;
    if let Some(tls) = &config.guest_tls {
        append_docker_archive_directory(
            &mut archive,
            "tls",
            0o700,
            SUPERVISOR_UID,
            SUPERVISOR_GID,
        )?;
        for (name, path) in [("ca.pem", &tls.ca)] {
            let contents = tokio::fs::read(path).await.map_err(|error| {
                Status::internal(format!(
                    "read Docker supervisor TLS file {}: {error}",
                    path.display()
                ))
            })?;
            append_docker_archive_file(
                &mut archive,
                &format!("tls/{name}"),
                0o600,
                SUPERVISOR_UID,
                SUPERVISOR_GID,
                &contents,
            )?;
        }
    }
    if let Some(path) = config.upstream_proxy.proxy_auth_file.as_ref() {
        let contents = tokio::fs::read(path).await.map_err(|error| {
            Status::internal(format!(
                "read Docker upstream proxy credential {}: {error}",
                path.display()
            ))
        })?;
        append_docker_archive_file(
            &mut archive,
            "upstream-proxy-auth",
            0o600,
            SUPERVISOR_UID,
            SUPERVISOR_GID,
            &contents,
        )?;
    }
    let destination_ca = config
        .network_trust
        .as_ref()
        .filter(|_| config.upstream_proxy.https_proxy.is_none());
    append_docker_proxy_ca_bundle(
        &mut archive,
        config.proxy_ca_bundle.as_deref(),
        destination_ca,
    )?;
    archive
        .into_inner()
        .map_err(|error| Status::internal(format!("finish Docker supervisor archive: {error}")))
}

fn append_docker_proxy_ca_bundle(
    archive: &mut tar::Builder<Vec<u8>>,
    path: Option<&Path>,
    destination_ca: Option<&NetworkSupervisorTrustBundle>,
) -> Result<(), Status> {
    let Some(path) = path else {
        return Ok(());
    };
    let path = path
        .to_str()
        .ok_or_else(|| Status::failed_precondition("proxy_ca_bundle must be valid UTF-8"))?;
    let mut contents =
        openshell_core::driver_utils::read_upstream_proxy_ca_bundle_file(path, "proxy_ca_bundle")
            .map_err(Status::failed_precondition)?
            .into_bytes();
    if let Some(bundle) = destination_ca {
        bundle.verify_artifact().map_err(|error| {
            Status::failed_precondition(format!(
                "verify gateway-owned network additional CA artifact: {error}"
            ))
        })?;
        if !contents.ends_with(b"\n") {
            contents.push(b'\n');
        }
        contents.extend_from_slice(bundle.normalized_pem());
    }
    append_docker_archive_file(
        archive,
        "upstream-proxy-ca-bundle.pem",
        0o644,
        SUPERVISOR_UID,
        SUPERVISOR_GID,
        &contents,
    )
}

async fn refresh_docker_boundary_authentication(
    sandbox_id: &str,
    config: &DockerDriverRuntimeConfig,
    encoded_authentication: &[u8],
) -> Result<(), Status> {
    let authentication = decode_docker_launch_authentication(encoded_authentication)?;
    let directory = docker_boundary_state_dir_by_id(sandbox_id, config)?;
    let mut boundary_config = serde_json::from_slice::<BoundaryConfig>(
        &tokio::fs::read(directory.join(BOUNDARY_CONFIG_FILE))
            .await
            .map_err(|error| {
                Status::failed_precondition(format!(
                    "read Docker sandbox bootstrap for authentication rotation: {error}"
                ))
            })?,
    )
    .map_err(|error| {
        Status::failed_precondition(format!(
            "decode Docker sandbox bootstrap for authentication rotation: {error}"
        ))
    })?;
    let Some(mut runtime_descriptor) = read_docker_runtime_descriptor(sandbox_id, config).await?
    else {
        return Err(Status::failed_precondition(
            "Docker sandbox runtime descriptor is missing during authentication rotation",
        ));
    };
    let session_id = authentication.supervisor.session_id;
    let tls = generate_sandbox_tls_material(session_id)
        .map_err(|error| Status::internal(format!("rotate Docker boundary TLS: {error}")))?;
    boundary_config.session_id = session_id;
    boundary_config.generation = authentication.supervisor.runtime_generation.to_string();
    // The stopped container retains its resource identity, but each new launch
    // binds both protocol peers and their provisioning evidence to a fresh generation.
    let container_id = boundary_config
        .resource_claims
        .get("docker.container_id")
        .ok_or_else(|| Status::failed_precondition("Docker sandbox container claim is missing"))?;
    boundary_config.provisioning_evidence =
        isolation::provisioning_evidence(container_id, &boundary_config.generation)
            .map_err(|error| Status::failed_precondition(error.to_string()))?;
    runtime_descriptor.generation = boundary_config.generation.clone();
    runtime_descriptor.provisioning_evidence = boundary_config.provisioning_evidence.clone();
    boundary_config.session_rotation = authentication.supervisor.session_rotation;
    boundary_config.auth_epoch = authentication.supervisor.auth_epoch;
    boundary_config.gateway_id = authentication.gateway_id;
    boundary_config.verification_keys =
        gateway_verification_keys(&authentication.verification_keys)?;
    runtime_descriptor.session_id = session_id;
    runtime_descriptor.tls = SandboxTlsClientConfig {
        server_name: tls.server_name,
        trust_anchor_pem: tls.trust_anchor_pem,
    };
    let encoded_boundary_config = boundary_config
        .encode()
        .map_err(|error| Status::internal(error.to_string()))?;
    let descriptor = runtime_descriptor
        .backend_descriptor()
        .map_err(|error| Status::internal(error.to_string()))?;
    let supervisor_auth = serde_json::to_vec(&authentication.supervisor)
        .map_err(|error| Status::internal(format!("encode Docker supervisor auth: {error}")))?;
    write_docker_boundary_file(
        &directory.join(BOUNDARY_CONFIG_FILE),
        &encoded_boundary_config,
    )
    .await?;
    write_docker_boundary_file(
        &directory.join(BOUNDARY_CERTIFICATE_FILE),
        tls.certificate_chain_pem.as_bytes(),
    )
    .await?;
    write_docker_boundary_file(
        &directory.join(BOUNDARY_PRIVATE_KEY_FILE),
        tls.private_key_pem.as_bytes(),
    )
    .await?;
    write_docker_boundary_file(
        &directory.join(RUNTIME_DESCRIPTOR_FILE),
        &descriptor.payload,
    )
    .await?;
    write_docker_boundary_file(
        &directory.join(SUPERVISOR_AUTH_BUNDLE_FILE),
        &supervisor_auth,
    )
    .await
}

async fn refresh_docker_supervisor_authentication(
    sandbox_id: &str,
    config: &DockerDriverRuntimeConfig,
    encoded_authentication: &[u8],
) -> Result<(), Status> {
    let authentication = decode_docker_launch_authentication(encoded_authentication)?;
    let directory = docker_boundary_state_dir_by_id(sandbox_id, config)?;
    let Some(runtime_descriptor) = read_docker_runtime_descriptor(sandbox_id, config).await? else {
        return Err(Status::failed_precondition(
            "Docker sandbox runtime descriptor is missing during supervisor authentication rotation",
        ));
    };
    let descriptor = runtime_descriptor
        .backend_descriptor()
        .map_err(|error| Status::internal(error.to_string()))?;
    let supervisor_auth = serde_json::to_vec(&authentication.supervisor)
        .map_err(|error| Status::internal(format!("encode Docker supervisor auth: {error}")))?;
    write_docker_boundary_file(
        &directory.join(RUNTIME_DESCRIPTOR_FILE),
        &descriptor.payload,
    )
    .await?;
    write_docker_boundary_file(
        &directory.join(SUPERVISOR_AUTH_BUNDLE_FILE),
        &supervisor_auth,
    )
    .await
}

async fn read_docker_runtime_descriptor(
    sandbox_id: &str,
    config: &DockerDriverRuntimeConfig,
) -> Result<Option<SandboxRuntimeDescriptor>, Status> {
    let path = docker_boundary_state_dir_by_id(sandbox_id, config)?.join(RUNTIME_DESCRIPTOR_FILE);
    let bytes = match tokio::fs::read(&path).await {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(Status::internal(format!(
                "read Docker runtime descriptor {}: {error}",
                path.display()
            )));
        }
    };
    serde_json::from_slice(&bytes).map(Some).map_err(|error| {
        Status::internal(format!(
            "decode Docker runtime descriptor {}: {error}",
            path.display()
        ))
    })
}

async fn stage_docker_supervisor_bundle(
    docker: &Docker,
    sandbox: &DriverSandbox,
    config: &DockerDriverRuntimeConfig,
    archive: Vec<u8>,
) -> Result<(), Status> {
    let stager_name = format!("{}-supervisor-stage", container_name_for_sandbox(sandbox));
    let _ = docker
        .remove_container(
            &stager_name,
            Some(RemoveContainerOptionsBuilder::default().force(true).build()),
        )
        .await;
    let runtime_initiated = read_docker_runtime_descriptor(&sandbox.id, config).await?
        .is_some_and(|descriptor| matches!(descriptor.transport, openshell_sandbox_backend::boundary_protocol::SandboxTransport::RuntimeInitiatedUnix { .. }));
    let mut mounts = vec![Mount {
        target: Some(SUPERVISOR_STATE_MOUNT_PATH.to_string()),
        source: Some(docker_supervisor_volume_name(sandbox, config)),
        typ: Some(MountTypeEnum::VOLUME),
        read_only: Some(false),
        volume_options: Some(MountVolumeOptions {
            no_copy: Some(true),
            ..Default::default()
        }),
        ..Default::default()
    }];
    if runtime_initiated {
        mounts.push(Mount {
            target: Some(BOUNDARY_CONTROL_MOUNT_PATH.to_string()),
            source: Some(docker_control_volume_name_by_id(&sandbox.id, config)),
            typ: Some(MountTypeEnum::VOLUME),
            read_only: Some(false),
            volume_options: Some(MountVolumeOptions {
                no_copy: Some(true),
                ..Default::default()
            }),
            ..Default::default()
        });
    }
    let created = docker
        .create_container(
            Some(
                CreateContainerOptionsBuilder::default()
                    .name(stager_name.as_str())
                    .build(),
            ),
            ContainerCreateBody {
                image: Some(config.supervisor_image_id.clone()),
                // Docker's copyUIDGID upload uses Config.User when it is set,
                // overriding the archive's numeric ownership. Match the reader
                // explicitly instead of inheriting the staging image's user.
                user: Some(format!("{SUPERVISOR_UID}:{SUPERVISOR_GID}")),
                entrypoint: Some(vec![SUPERVISOR_IMAGE_CONTROL_BINARY_PATH.to_string()]),
                labels: Some(docker_auxiliary_container_labels(
                    sandbox,
                    config,
                    LABEL_ISOLATION_ROLE_STAGING,
                )),
                host_config: Some(HostConfig {
                    network_mode: Some("none".to_string()),
                    mounts: Some(mounts),
                    cap_drop: Some(vec!["ALL".to_string()]),
                    security_opt: Some(vec!["no-new-privileges:true".to_string()]),
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .await
        .map_err(|error| {
            Status::internal(format!(
                "create Docker supervisor staging container: {error}"
            ))
        })?;
    let options = UploadToContainerOptionsBuilder::default()
        .path(SUPERVISOR_STATE_MOUNT_PATH)
        .copy_uidgid("true")
        .build();
    let result: Result<(), Status> = async {
        docker
            .upload_to_container(
                &created.id,
                Some(options),
                bollard::body_full(Bytes::from(archive)),
            )
            .await
            .map_err(|error| {
                Status::internal(format!("stage Docker supervisor bundle: {error}"))
            })?;
        if runtime_initiated {
            // Initialize the socket volume using the supervisor's staging user.
            // Docker preserves the existing volume root's ownership, so use
            // a child directory created by the supervisor's staging user.
            let mut archive = tar::Builder::new(Vec::new());
            append_docker_archive_directory(
                &mut archive,
                "supervisor",
                0o711,
                SUPERVISOR_UID,
                SUPERVISOR_GID,
            )?;
            let bytes = archive.into_inner().map_err(|error| {
                Status::internal(format!("finish control socket archive: {error}"))
            })?;
            let options = UploadToContainerOptionsBuilder::default()
                .path(BOUNDARY_CONTROL_MOUNT_PATH)
                .copy_uidgid("true")
                .build();
            docker
                .upload_to_container(
                    &created.id,
                    Some(options),
                    bollard::body_full(Bytes::from(bytes)),
                )
                .await
                .map_err(|error| {
                    Status::internal(format!("stage Docker control socket volume: {error}"))
                })?;
        }
        Ok(())
    }
    .await;
    let cleanup = docker
        .remove_container(
            &created.id,
            Some(RemoveContainerOptionsBuilder::default().force(true).build()),
        )
        .await
        .map_err(|error| {
            Status::internal(format!(
                "remove Docker supervisor staging container: {error}"
            ))
        });
    result?;
    cleanup
}

fn docker_auxiliary_container_labels(
    sandbox: &DriverSandbox,
    config: &DockerDriverRuntimeConfig,
    role: &str,
) -> HashMap<String, String> {
    HashMap::from([
        (
            LABEL_MANAGED_BY.to_string(),
            LABEL_MANAGED_BY_VALUE.to_string(),
        ),
        (LABEL_SANDBOX_ID.to_string(), sandbox.id.clone()),
        (LABEL_SANDBOX_NAME.to_string(), sandbox.name.clone()),
        (
            LABEL_SANDBOX_NAMESPACE.to_string(),
            config.sandbox_namespace.clone(),
        ),
        (LABEL_ISOLATION_ROLE.to_string(), role.to_string()),
    ])
}

fn docker_supervisor_healthcheck() -> HealthConfig {
    HealthConfig {
        test: Some(vec![
            "CMD".to_string(),
            SUPERVISOR_IMAGE_CONTROL_BINARY_PATH.to_string(),
            "health".to_string(),
            "--socket".to_string(),
            SUPERVISOR_HEALTH_SOCKET_PATH.to_string(),
        ]),
        interval: Some(SUPERVISOR_HEALTH_INTERVAL_NS),
        timeout: Some(SUPERVISOR_HEALTH_TIMEOUT_NS),
        retries: Some(3),
        start_period: Some(SUPERVISOR_HEALTH_START_PERIOD_NS),
        start_interval: Some(SUPERVISOR_HEALTH_START_INTERVAL_NS),
    }
}

fn docker_supervisor_host_config(
    mounts: Vec<Mount>,
    grpc_endpoint: &str,
    network_mode: DockerSupervisorNetworkMode,
    host_gateway_ip: Option<IpAddr>,
) -> HostConfig {
    HostConfig {
        // The supervisor is trusted infrastructure and originates every
        // approved upstream connection. Host networking lets it reach the
        // configured gateway and host-side services directly; the workload
        // remains fenced by network=none.
        network_mode: Some(
            if network_mode == DockerSupervisorNetworkMode::Bridge {
                "bridge"
            } else {
                "host"
            }
            .to_string(),
        ),
        extra_hosts: host_gateway_ip
            .map(|ip| {
                let address = match ip {
                    IpAddr::V4(ip) => ip.to_string(),
                    IpAddr::V6(ip) => format!("[{ip}]"),
                };
                vec![
                    format!("{HOST_OPEN_SHELL_INTERNAL}:{address}"),
                    format!("{HOST_DOCKER_INTERNAL}:{address}"),
                ]
            })
            .or_else(|| docker_supervisor_host_aliases(grpc_endpoint)),
        mounts: Some(mounts),
        cap_drop: Some(vec!["ALL".to_string()]),
        cap_add: None,
        security_opt: Some(vec!["no-new-privileges:true".to_string()]),
        readonly_rootfs: Some(true),
        tmpfs: Some(HashMap::from([
            (
                "/run".to_string(),
                format!(
                    "rw,noexec,nosuid,size=64m,uid={SUPERVISOR_UID},gid={SUPERVISOR_GID},mode=0700"
                ),
            ),
            (
                "/tmp".to_string(),
                "rw,noexec,nosuid,size=64m,mode=1777".to_string(),
            ),
            (
                "/var/log".to_string(),
                format!(
                    "rw,noexec,nosuid,size=64m,uid={SUPERVISOR_UID},gid={SUPERVISOR_GID},mode=0700"
                ),
            ),
        ])),
        restart_policy: None,
        ..Default::default()
    }
}

fn docker_supervisor_host_aliases(grpc_endpoint: &str) -> Option<Vec<String>> {
    let address = docker_supervisor_host_address(grpc_endpoint)?;
    Some(vec![
        format!("{HOST_OPEN_SHELL_INTERNAL}:{address}"),
        format!("{HOST_DOCKER_INTERNAL}:{address}"),
    ])
}

fn docker_supervisor_host_address(grpc_endpoint: &str) -> Option<IpAddr> {
    let endpoint = Url::parse(grpc_endpoint).ok()?;
    match endpoint.host()? {
        url::Host::Ipv4(address) => Some(IpAddr::V4(address)),
        url::Host::Domain(domain) if domain.eq_ignore_ascii_case("localhost") => {
            Some(IpAddr::V4(Ipv4Addr::LOCALHOST))
        }
        // Docker's extra-host syntax for IPv6 differs across daemon versions.
        // Leave IPv6 and named remote endpoints to normal name resolution.
        url::Host::Ipv6(_) | url::Host::Domain(_) => None,
    }
}

fn docker_network_trust_supervisor_args(
    bundle: Option<&NetworkSupervisorTrustBundle>,
) -> Vec<String> {
    bundle.map_or_else(Vec::new, |_bundle| {
        vec![
            "--additional-ca-bundle".to_string(),
            ADDITIONAL_CA_MOUNT_PATH.to_string(),
        ]
    })
}

fn docker_network_trust_supervisor_mount(
    bundle: &NetworkSupervisorTrustBundle,
) -> Result<Mount, Status> {
    bundle.verify_artifact().map_err(|error| {
        Status::failed_precondition(format!(
            "verify gateway-owned network additional CA artifact: {error}"
        ))
    })?;
    let source = bundle.artifact_path().to_str().ok_or_else(|| {
        Status::failed_precondition(format!(
            "network additional CA artifact path is not valid UTF-8: {}",
            bundle.artifact_path().display()
        ))
    })?;
    driver_mounts::validate_absolute_mount_source(source, "network additional CA artifact")
        .map_err(Status::failed_precondition)?;
    Ok(Mount {
        target: Some(ADDITIONAL_CA_MOUNT_PATH.to_string()),
        source: Some(source.to_string()),
        typ: Some(MountTypeEnum::BIND),
        read_only: Some(true),
        ..Default::default()
    })
}

/// Read the image identity pinned at provisioning, including after a restart.
/// Re-resolving the template's tag here could identify a different image.
async fn docker_workload_image_environment(
    sandbox: &DriverSandbox,
    directory: &Path,
) -> Result<Vec<String>, Status> {
    let bytes = tokio::fs::read(directory.join(BOUNDARY_CONFIG_FILE))
        .await
        .map_err(|error| Status::internal(format!("read Docker image launch identity: {error}")))?;
    let bootstrap: BoundaryConfig = serde_json::from_slice(&bytes)
        .map_err(|_| Status::internal("decode Docker image launch identity"))?;
    let mut environment = Vec::new();
    if let Some(image) = sandbox_image(sandbox) {
        environment.push(format!(
            "{}={image}",
            openshell_core::sandbox_env::CONTAINER_IMAGE
        ));
    }
    if let Some(uid) = bootstrap
        .resource_claims
        .get("docker.image_identity")
        .filter(|uid| !uid.trim().is_empty())
    {
        environment.push(format!(
            "{}={uid}",
            openshell_core::sandbox_env::CONTAINER_IMAGE_UID
        ));
    }
    Ok(environment)
}

// Keep a live dedicated supervisor so the per-sandbox reconnect can adopt it.
fn startup_reconcile_should_remove_auxiliary(
    container: &ContainerSummary,
    running_sandbox_ids: &HashSet<String>,
) -> bool {
    let Some(labels) = container.labels.as_ref() else {
        return false;
    };
    match labels.get(LABEL_ISOLATION_ROLE).map(String::as_str) {
        Some(
            LABEL_ISOLATION_ROLE_STAGING
            | LABEL_ISOLATION_ROLE_IDENTITY
            | connected_folders::LABEL_ISOLATION_ROLE_CONNECTED_FOLDERS,
        ) => true,
        Some(LABEL_ISOLATION_ROLE_SUPERVISOR) => {
            container.state != Some(ContainerSummaryStateEnum::RUNNING)
                || !labels
                    .get(LABEL_SANDBOX_ID)
                    .is_some_and(|id| running_sandbox_ids.contains(id))
        }
        _ => false,
    }
}

async fn spawn_docker_control_process(
    docker: &Docker,
    sandbox: &DriverSandbox,
    config: &DockerDriverRuntimeConfig,
    control_transport: DockerControlTransport,
    failure_context: DockerRuntimeFailureContext,
) -> Result<DockerControlProcess, Status> {
    if control_transport == DockerControlTransport::SharedBind {
        let shared = config.shared_supervisor.clone().ok_or_else(|| {
            Status::failed_precondition(
                "Docker sandbox was provisioned for shared supervision and cannot start in dedicated supervisor mode; re-enable shared supervision or recreate the sandbox",
            )
        })?;
        return shared::launch(shared, sandbox, config).await;
    }
    // This is the last gateway-side check before the trusted container gets a
    // bind mount. It catches replacement/tamper after workload preparation
    // without ever exposing the artifact to that workload.
    if let Some(bundle) = config.network_trust.as_ref() {
        bundle.verify_artifact().map_err(|error| {
            Status::failed_precondition(format!(
                "verify gateway-owned network additional CA artifact: {error}"
            ))
        })?;
    }
    let (network_mode, supervisor_endpoint) = docker_supervisor_networking(config)?;
    info!(sandbox_id = %sandbox.id, ?network_mode, endpoint = %supervisor_endpoint,
        "Selected Docker supervisor networking");
    let directory = docker_boundary_state_dir(sandbox, config)?;
    let main_process_spec = tokio::fs::read_to_string(directory.join(MAIN_PROCESS_SPEC_FILE))
        .await
        .map_err(|error| Status::internal(format!("read Docker main process spec: {error}")))?;
    let workspace_root = tokio::fs::read_to_string(directory.join(WORKSPACE_ROOT_FILE))
        .await
        .map_err(|error| Status::internal(format!("read Docker workspace root: {error}")))?;
    let image_environment = docker_workload_image_environment(sandbox, &directory).await?;
    let supervisor_name = format!("{}-supervisor", container_name_for_sandbox(sandbox));
    let _ = docker
        .remove_container(
            &supervisor_name,
            Some(RemoveContainerOptionsBuilder::default().force(true).build()),
        )
        .await;
    let runtime_descriptor_path = format!("{SUPERVISOR_STATE_MOUNT_PATH}/runtime-descriptor.json");
    let auth_bundle_path = format!("{SUPERVISOR_STATE_MOUNT_PATH}/auth.json");
    let mut environment = vec![
        format!(
            "{}={DRIVER_ADMITTED_BACKEND}",
            openshell_core::sandbox_env::ADMITTED_ISOLATION_BACKEND
        ),
        format!(
            "{}={main_process_spec}",
            openshell_core::sandbox_env::MAIN_PROCESS_SPEC
        ),
        format!(
            "{}={}",
            openshell_core::sandbox_env::ENDPOINT,
            supervisor_endpoint
        ),
        format!("{}={}", openshell_core::sandbox_env::SANDBOX_ID, sandbox.id),
        format!("{}={}", openshell_core::sandbox_env::SANDBOX, sandbox.name),
        format!(
            "{}={}",
            openshell_core::sandbox_env::SSH_SOCKET_PATH,
            config.ssh_socket_path
        ),
        format!(
            "{}=/run/openshell/proxy-tls",
            openshell_core::sandbox_env::PROXY_TLS_DIR
        ),
        format!(
            "{}={}",
            openshell_core::sandbox_env::NETWORK_RUNTIME_CAPABILITIES,
            openshell_core::sandbox_env::POLICY_DNS_TRANSPARENT_TCP_CAPABILITY
        ),
        format!(
            "{}={}",
            openshell_core::sandbox_env::LOG_LEVEL,
            openshell_core::driver_utils::sandbox_log_level(sandbox, &config.log_level)
        ),
        format!(
            "{}={}",
            openshell_core::sandbox_env::TELEMETRY_ENABLED,
            openshell_core::telemetry::enabled_env_value()
        ),
    ];
    environment.extend(image_environment);
    environment.extend(supervisor_otlp_environment(config));
    if config.guest_tls.is_some() {
        environment.push(format!(
            "{}={SUPERVISOR_STATE_MOUNT_PATH}/tls/ca.pem",
            openshell_core::sandbox_env::TLS_CA
        ));
    }
    if let Some(socket) = config.provider_spiffe_workload_api_socket.as_ref() {
        let projected = openshell_core::driver_utils::projected_provider_spiffe_socket_path(socket)
            .map_err(Status::failed_precondition)?;
        environment.push(format!(
            "{}={projected}",
            openshell_core::sandbox_env::PROVIDER_SPIFFE_WORKLOAD_API_SOCKET
        ));
    }
    let supervisor_archive = docker_supervisor_bundle_archive(sandbox, config).await?;
    stage_docker_supervisor_bundle(docker, sandbox, config, supervisor_archive).await?;
    let labels = HashMap::from([
        (LABEL_MANAGED_BY.to_string(), "openshell".to_string()),
        (LABEL_SANDBOX_ID.to_string(), sandbox.id.clone()),
        (LABEL_SANDBOX_NAME.to_string(), sandbox.name.clone()),
        (
            LABEL_SANDBOX_NAMESPACE.to_string(),
            config.sandbox_namespace.clone(),
        ),
        (
            LABEL_ISOLATION_ROLE.to_string(),
            LABEL_ISOLATION_ROLE_SUPERVISOR.to_string(),
        ),
    ]);
    let mut command = vec![
        "--backend-descriptor-file".to_string(),
        runtime_descriptor_path,
        "--auth-bundle-file".to_string(),
        auth_bundle_path,
        "--workdir".to_string(),
        workspace_root,
        format!("--health-socket-path={SUPERVISOR_HEALTH_SOCKET_PATH}"),
    ];
    command.extend(docker_upstream_proxy_cli_args(
        &config.upstream_proxy,
        config.proxy_ca_bundle.is_some(),
    ));
    command.extend(config.ipv6_egress.supervisor_args());
    let runtime_initiated = read_docker_runtime_descriptor(&sandbox.id, config).await?
        .is_some_and(|descriptor| matches!(descriptor.transport, openshell_sandbox_backend::boundary_protocol::SandboxTransport::RuntimeInitiatedUnix { .. }));
    // The pinned supervisor accepts one additional CA bundle. CA-only driver
    // configuration already includes any gateway-owned anchors in its archive.
    let separate_network_trust = config.network_trust.as_ref().filter(|_| {
        config.proxy_ca_bundle.is_none() || config.upstream_proxy.https_proxy.is_some()
    });
    command.extend(docker_network_trust_supervisor_args(separate_network_trust));
    let mut supervisor_mounts = vec![
        Mount {
            target: Some(BOUNDARY_MOUNT_PATH.to_string()),
            source: Some(docker_channel_volume_name(sandbox, config)),
            typ: Some(MountTypeEnum::VOLUME),
            read_only: Some(true),
            volume_options: Some(MountVolumeOptions {
                no_copy: Some(true),
                ..Default::default()
            }),
            ..Default::default()
        },
        Mount {
            target: Some(SUPERVISOR_STATE_MOUNT_PATH.to_string()),
            source: Some(docker_supervisor_volume_name(sandbox, config)),
            typ: Some(MountTypeEnum::VOLUME),
            read_only: Some(true),
            volume_options: Some(MountVolumeOptions {
                no_copy: Some(true),
                ..Default::default()
            }),
            ..Default::default()
        },
    ];
    if runtime_initiated {
        supervisor_mounts.push(Mount {
            target: Some(BOUNDARY_CONTROL_MOUNT_PATH.to_string()),
            source: Some(docker_control_volume_name_by_id(&sandbox.id, config)),
            typ: Some(MountTypeEnum::VOLUME),
            read_only: Some(false),
            volume_options: Some(MountVolumeOptions {
                no_copy: Some(true),
                ..Default::default()
            }),
            ..Default::default()
        });
    }

    if let Some(bundle) = separate_network_trust {
        supervisor_mounts.push(docker_network_trust_supervisor_mount(bundle)?);
    }
    if let Some(socket) = config.provider_spiffe_workload_api_socket.as_ref() {
        let parent = socket.parent().ok_or_else(|| {
            Status::failed_precondition("provider SPIFFE socket has no parent directory")
        })?;
        supervisor_mounts.push(Mount {
            target: Some(PROVIDER_SPIFFE_WORKLOAD_API_SOCKET_MOUNT_DIR.to_string()),
            source: Some(parent.display().to_string()),
            typ: Some(MountTypeEnum::BIND),
            read_only: Some(true),
            ..Default::default()
        });
    }
    let create = ContainerCreateBody {
        image: Some(config.supervisor_image_id.clone()),
        user: Some(format!("{SUPERVISOR_UID}:{SUPERVISOR_GID}")),
        entrypoint: Some(vec![SUPERVISOR_IMAGE_CONTROL_BINARY_PATH.to_string()]),
        cmd: Some(command),
        env: Some(environment),
        labels: Some(labels),
        healthcheck: Some(docker_supervisor_healthcheck()),
        host_config: Some(docker_supervisor_host_config(
            supervisor_mounts,
            &supervisor_endpoint,
            network_mode,
            config.host_gateway_ip,
        )),
        ..Default::default()
    };
    let created = docker
        .create_container(
            Some(
                CreateContainerOptionsBuilder::default()
                    .name(supervisor_name.as_str())
                    .build(),
            ),
            create,
        )
        .await
        .map_err(|error| {
            Status::internal(format!("create Docker supervisor container: {error}"))
        })?;
    if let Err(error) = docker.start_container(&created.id, None).await {
        let _ = docker
            .remove_container(
                &created.id,
                Some(RemoveContainerOptionsBuilder::default().force(true).build()),
            )
            .await;
        return Err(Status::internal(format!(
            "start Docker supervisor container: {error}"
        )));
    }
    let supervisor_id = created.id;
    let readiness_container_id = failure_context.container_id.clone();
    let readiness_failures = failure_context.failures.clone();
    let process = monitor_docker_supervisor(supervisor_id.clone(), failure_context);
    if let Err(error) = Box::pin(wait_for_docker_supervisor_ready(
        docker,
        &supervisor_id,
        &readiness_container_id,
        &sandbox.id,
        &readiness_failures,
    ))
    .await
    {
        stop_docker_control_process(process).await;
        return Err(error);
    }
    Ok(process)
}

fn validate_retained_docker_supervisor(
    companion: &bollard::models::ContainerInspectResponse,
    sandbox: &DriverSandbox,
    config: &DockerDriverRuntimeConfig,
) -> Result<(), Status> {
    let mismatch = || Status::failed_precondition("retained Docker supervisor provenance changed");
    let expected =
        docker_auxiliary_container_labels(sandbox, config, LABEL_ISOLATION_ROLE_SUPERVISOR);
    let runtime = companion.config.as_ref().ok_or_else(mismatch)?;
    let labels = runtime.labels.as_ref().ok_or_else(mismatch)?;
    let mounts = companion.mounts.as_deref().unwrap_or_default();
    let expected_mounts = [
        (
            BOUNDARY_MOUNT_PATH,
            docker_channel_volume_name(sandbox, config),
        ),
        (
            SUPERVISOR_STATE_MOUNT_PATH,
            docker_supervisor_volume_name(sandbox, config),
        ),
    ];
    let (_, endpoint) = docker_supervisor_networking(config)?;
    let expected_endpoint = format!("{}={endpoint}", openshell_core::sandbox_env::ENDPOINT);
    if companion.image.as_deref() != Some(config.supervisor_image_id.as_str())
        || !expected
            .iter()
            .all(|(key, value)| labels.get(key) == Some(value))
        || !runtime
            .env
            .as_ref()
            .is_some_and(|env| env.contains(&expected_endpoint))
        || !expected_mounts.into_iter().all(|(target, name)| {
            let mut matches = mounts
                .iter()
                .filter(|mount| mount.destination.as_deref() == Some(target));
            matches.next().is_some_and(|mount| {
                mount.typ == Some(bollard::models::MountPointTypeEnum::VOLUME)
                    && mount.name.as_deref() == Some(name.as_str())
                    && mount.rw == Some(false)
            }) && matches.next().is_none()
        })
    {
        return Err(mismatch());
    }
    Ok(())
}

fn monitor_docker_supervisor(
    supervisor_id: String,
    failure_context: DockerRuntimeFailureContext,
) -> DockerControlProcess {
    let sandbox_id = failure_context.sandbox.id.clone();
    let (shutdown, mut shutdown_requested) = oneshot::channel();
    let intentional_shutdown = Arc::new(AtomicBool::new(false));
    let monitored_shutdown = intentional_shutdown.clone();
    let tracked_supervisor_id = supervisor_id.clone();
    let monitored_docker = failure_context.docker.clone();
    let task = tokio::spawn(async move {
        let remove_supervisor = || {
            monitored_docker.remove_container(
                &supervisor_id,
                Some(RemoveContainerOptionsBuilder::default().force(true).build()),
            )
        };
        let wait = async {
            let mut stream = monitored_docker.wait_container(
                &supervisor_id,
                None::<bollard::query_parameters::WaitContainerOptions>,
            );
            stream.next().await
        };
        tokio::select! {
            biased;
            signal = &mut shutdown_requested => {
                // Dropping the driver transfers monitoring to the next gateway.
                // Only an explicit shutdown signal owns the stop operation.
                if signal.is_err() {
                    return;
                }
                let _ = monitored_docker.stop_container(
                    &supervisor_id,
                    Some(StopContainerOptionsBuilder::default().t(SUPERVISOR_STOP_TIMEOUT_SECS).build()),
                ).await;
                let _ = remove_supervisor().await;
            }
            result = wait => {
                if monitored_shutdown.load(Ordering::Acquire) {
                    let _ = remove_supervisor().await;
                    return;
                }
                if matches!(
                    tokio::time::timeout(
                        SUPERVISOR_INTENTIONAL_SHUTDOWN_GRACE,
                        &mut shutdown_requested,
                    )
                    .await,
                    Ok(Ok(())),
                ) || monitored_shutdown.load(Ordering::Acquire)
                {
                    let _ = remove_supervisor().await;
                    return;
                }
                let (reason, mut message) = docker_supervisor_wait_failure(result);
                warn!(%sandbox_id, %reason, %message, "Docker supervisor container exited unexpectedly");
                let log_tail =
                    docker_container_log_tail(&monitored_docker, &supervisor_id).await;
                if reason == CONDITION_WORKSPACE_VALIDATION_FAILED {
                    warn!(%sandbox_id, supervisor_logs = %log_tail, "Docker sandbox rejected the image working directory");
                    message = WORKSPACE_VALIDATION_FAILED_MESSAGE.to_string();
                } else if !log_tail.is_empty() {
                    write!(message, "; log tail: {log_tail}").ok();
                }
                // The gateway can close the supervisor session as soon as it
                // commits Stopping. Re-check after collecting diagnostics so
                // an overlapping driver stop cannot be published as an
                // unexpected control failure.
                if monitored_shutdown.load(Ordering::Acquire) {
                    let _ = remove_supervisor().await;
                    return;
                }
                handle_docker_runtime_failure(failure_context, reason, message).await;
                // Publish the reason before removing the container. Readiness
                // may inspect it after cleanup and must still see exit 78.
                let _ = remove_supervisor().await;
            },
        }
    });
    DockerControlProcess::Dedicated {
        supervisor_id: tracked_supervisor_id,
        shutdown: Some(shutdown),
        intentional_shutdown,
        task,
    }
}

async fn wait_for_docker_supervisor_ready(
    docker: &Docker,
    supervisor_id: &str,
    workload_container_id: &str,
    sandbox_id: &str,
    failures: &Arc<Mutex<HashMap<String, DockerRuntimeFailure>>>,
) -> Result<(), Status> {
    // The monitor records a workspace rejection before it removes the
    // supervisor, so a later failed inspection must still report it.
    match poll_docker_supervisor_ready(docker, supervisor_id, workload_container_id, sandbox_id)
        .await
    {
        Ok(()) => Ok(()),
        Err(status) => Err(recorded_workspace_validation_failure(failures, sandbox_id)
            .await
            .unwrap_or(status)),
    }
}

async fn poll_docker_supervisor_ready(
    docker: &Docker,
    supervisor_id: &str,
    workload_container_id: &str,
    sandbox_id: &str,
) -> Result<(), Status> {
    // Gateway provisioning deadlines own startup expiration, including policy
    // repairs that extend the window. Unhealthy means not ready while the
    // supervisor is quarantined; only a stopped process is a startup failure.
    loop {
        let sandbox = docker
            .inspect_container(workload_container_id, None)
            .await
            .map_err(|error| {
                Status::internal(format!("inspect Docker sandbox container: {error}"))
            })?;
        if sandbox.state.unwrap_or_default().running == Some(false) {
            return Err(Status::unavailable(
                "Docker sandbox exited before supervisor became ready",
            ));
        }
        let inspected = docker
            .inspect_container(supervisor_id, None)
            .await
            .map_err(|error| {
                Status::internal(format!("inspect Docker supervisor container: {error}"))
            })?;
        let state = inspected.state.unwrap_or_default();
        match state.health.and_then(|health| health.status) {
            Some(HealthStatusEnum::HEALTHY) => return Ok(()),
            _ if state.running == Some(false)
                && state.exit_code
                    == Some(i64::from(SUPERVISOR_EXIT_WORKSPACE_VALIDATION_FAILED)) =>
            {
                let log_tail = docker_container_log_tail(docker, supervisor_id).await;
                warn!(sandbox_id, supervisor_id, supervisor_logs = %log_tail, "Docker sandbox rejected the image working directory");
                return Err(workspace_validation_status());
            }
            _ if state.running == Some(false) => {
                let log_tail = docker_container_log_tail(docker, supervisor_id).await;
                warn!(sandbox_id, supervisor_id, supervisor_logs = %log_tail, "Docker supervisor exited before becoming ready");
                return Err(Status::unavailable(format!(
                    "Docker supervisor exited before becoming ready{}",
                    format_log_tail(&log_tail)
                )));
            }
            _ => tokio::time::sleep(Duration::from_millis(100)).await,
        }
    }
}

/// Bollard reports nonzero Docker wait statuses as errors, not successful
/// responses. Both forms must preserve the sandbox's workspace failure reason.
fn docker_supervisor_wait_failure(
    result: Option<Result<ContainerWaitResponse, BollardError>>,
) -> (&'static str, String) {
    match result {
        Some(Ok(status)) => (
            supervisor_exit_reason(status.status_code),
            format!(
                "Docker supervisor container exited with status {}",
                status.status_code
            ),
        ),
        Some(Err(BollardError::DockerContainerWaitError { code, error })) => (
            supervisor_exit_reason(code),
            format!("Docker supervisor container exited with status {code}: {error}"),
        ),
        Some(Err(error)) => (
            "ControlSupervisorExited",
            format!("failed to wait for Docker supervisor container: {error}"),
        ),
        None => (
            "ControlSupervisorExited",
            "Docker supervisor wait stream ended unexpectedly".to_string(),
        ),
    }
}

async fn recorded_workspace_validation_failure(
    failures: &Arc<Mutex<HashMap<String, DockerRuntimeFailure>>>,
    sandbox_id: &str,
) -> Option<Status> {
    let failures = failures.lock().await;
    failures
        .get(sandbox_id)
        .filter(|failure| failure.reason == CONDITION_WORKSPACE_VALIDATION_FAILED)
        .map(|_| workspace_validation_status())
}

/// Startup failure for a supervisor that exited because the sandbox rejected
/// the image working directory. The message is fixed text, because supervisor
/// output may contain secrets, and identifies the failure for
/// [`supervisor_start_failure_reason`].
fn workspace_validation_status() -> Status {
    Status::failed_precondition(WORKSPACE_VALIDATION_FAILED_MESSAGE)
}

/// Condition reason for a supervisor that failed before becoming ready.
fn supervisor_start_failure_reason(status: &Status, default: &'static str) -> &'static str {
    if status.code() == tonic::Code::FailedPrecondition
        && status.message() == WORKSPACE_VALIDATION_FAILED_MESSAGE
    {
        CONDITION_WORKSPACE_VALIDATION_FAILED
    } else {
        default
    }
}

/// Condition reason for a supervisor that exited with `status_code`.
fn supervisor_exit_reason(status_code: i64) -> &'static str {
    if status_code == i64::from(SUPERVISOR_EXIT_WORKSPACE_VALIDATION_FAILED) {
        CONDITION_WORKSPACE_VALIDATION_FAILED
    } else {
        "ControlSupervisorExited"
    }
}

fn format_log_tail(log_tail: &str) -> String {
    // gRPC status messages travel in HTTP/2 headers. A full 16 KiB container
    // tail can exceed the client's 16 KiB header budget and hide the real
    // error behind PROTOCOL_ERROR. Allow for up to 3x percent-encoding expansion.
    const MAX_STATUS_LOG_TAIL_BYTES: usize = 1024;
    if log_tail.is_empty() {
        String::new()
    } else if log_tail.len() > MAX_STATUS_LOG_TAIL_BYTES {
        let mut start = log_tail.len() - MAX_STATUS_LOG_TAIL_BYTES;
        while !log_tail.is_char_boundary(start) {
            start += 1;
        }
        format!("; log tail: [truncated] {}", &log_tail[start..])
    } else {
        format!("; log tail: {log_tail}")
    }
}

async fn docker_container_log_tail(docker: &Docker, container_id: &str) -> String {
    const MAX_LOG_TAIL_BYTES: usize = 16 * 1024;
    let options = LogsOptionsBuilder::default()
        .stdout(true)
        .stderr(true)
        .tail("80")
        .build();
    let mut stream = docker.logs(container_id, Some(options));
    let mut output = Vec::new();
    while let Some(result) = stream.next().await {
        let Ok(chunk) = result else {
            break;
        };
        output.extend_from_slice(chunk.as_ref());
        if output.len() > MAX_LOG_TAIL_BYTES {
            output.drain(..output.len() - MAX_LOG_TAIL_BYTES);
        }
    }
    String::from_utf8_lossy(&output).trim().to_string()
}

async fn handle_docker_runtime_failure(
    context: DockerRuntimeFailureContext,
    reason: &'static str,
    message: String,
) {
    context.failures.lock().await.insert(
        context.sandbox.id.clone(),
        DockerRuntimeFailure {
            reason,
            message: message.clone(),
        },
    );

    let mut snapshot = pending_sandbox_snapshot(
        &context.sandbox,
        &context.sandbox_namespace,
        error_condition(reason, &message),
        false,
    );
    if let Some(status) = snapshot.status.as_mut() {
        status.instance_id.clone_from(&context.container_id);
    }
    let _ = context.events.send(WatchSandboxesEvent {
        payload: Some(watch_sandboxes_event::Payload::Sandbox(
            WatchSandboxesSandboxEvent {
                sandbox: Some(snapshot),
            },
        )),
    });
    let _ = context.events.send(WatchSandboxesEvent {
        payload: Some(watch_sandboxes_event::Payload::PlatformEvent(
            WatchSandboxesPlatformEvent {
                sandbox_id: context.sandbox.id.clone(),
                event: Some(platform_event(
                    "docker",
                    "Warning",
                    reason,
                    format!("{message}; stopping the isolated workload container"),
                )),
            },
        )),
    });

    match context
        .docker
        .stop_container(
            &context.container_id,
            Some(
                StopContainerOptionsBuilder::default()
                    .t(docker_stop_timeout_secs(context.stop_timeout_secs))
                    .build(),
            ),
        )
        .await
    {
        Ok(()) => info!(
            sandbox_id = %context.sandbox.id,
            container_id = %context.container_id,
            "Stopped Docker sandbox after control supervisor failure"
        ),
        Err(error) if is_not_found_error(&error) || is_not_modified_error(&error) => {}
        Err(error) => warn!(
            sandbox_id = %context.sandbox.id,
            container_id = %context.container_id,
            %error,
            "Failed to stop Docker sandbox after control supervisor failure"
        ),
    }
}

async fn stop_docker_control_process(process: DockerControlProcess) {
    match process {
        DockerControlProcess::Dedicated {
            mut shutdown,
            intentional_shutdown,
            task,
            ..
        } => {
            intentional_shutdown.store(true, Ordering::Release);
            if let Some(shutdown) = shutdown.take() {
                let _ = shutdown.send(());
            }
            let _ = task.await;
        }
        DockerControlProcess::Shared {
            supervisor,
            sandbox_id,
        } => {
            supervisor.withdraw(&sandbox_id);
        }
    }
}

// Failed or interrupted creation can leave a retained workspace. Keep its
// independent ownership record until explicit deletion removes that volume.
fn cleanup_failed_docker_boundary_state(
    sandbox: &DriverSandbox,
    config: &DockerDriverRuntimeConfig,
) {
    let Ok(path) = workspace::record_path(&sandbox.id, config) else {
        return;
    };
    match std::fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            cleanup_docker_boundary_state(sandbox, config);
        }
        _ => {} // Preserve unreadable/invalid records too; recovery fails closed.
    }
}

fn cleanup_docker_boundary_state(sandbox: &DriverSandbox, config: &DockerDriverRuntimeConfig) {
    cleanup_docker_boundary_state_by_id(&sandbox.id, config);
}

fn cleanup_docker_boundary_state_by_id(sandbox_id: &str, config: &DockerDriverRuntimeConfig) {
    if let Some(shared) = config.shared_supervisor.as_deref() {
        shared.forget(sandbox_id);
    } else {
        #[cfg(unix)]
        if let Ok(dir) =
            openshell_container_runtime::shared_supervisor::default_shared_socket_dir(sandbox_id)
            && openshell_container_runtime::shared_supervisor::validate_owned_dir(&dir).is_ok()
        {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
    let Ok(directory) = docker_boundary_state_dir_by_id(sandbox_id, config) else {
        return;
    };
    if let Err(error) = std::fs::remove_dir_all(&directory)
        && error.kind() != std::io::ErrorKind::NotFound
    {
        warn!(
            %sandbox_id,
            path = %directory.display(),
            %error,
            "Failed to remove Docker boundary state directory"
        );
    }
}

fn docker_child_environment(sandbox: &DriverSandbox) -> HashMap<String, String> {
    let mut environment = sandbox
        .spec
        .as_ref()
        .and_then(|spec| spec.template.as_ref())
        .map_or_else(HashMap::new, |template| template.environment.clone());
    if let Some(spec) = sandbox.spec.as_ref() {
        environment.extend(spec.environment.clone());
    }
    for protected in [
        openshell_core::sandbox_env::ENDPOINT,
        openshell_core::sandbox_env::GATEWAY_TLS_SERVER_NAME,
        openshell_core::sandbox_env::MAIN_PROCESS_SPEC,
        openshell_core::sandbox_env::NETWORK_RUNTIME_CAPABILITIES,
        openshell_core::sandbox_env::OCI_IMAGE_USER,
        openshell_core::sandbox_env::SANDBOX,
        openshell_core::sandbox_env::SANDBOX_GID,
        openshell_core::sandbox_env::SANDBOX_ID,
        openshell_core::sandbox_env::SANDBOX_TOKEN,
        openshell_core::sandbox_env::SANDBOX_TOKEN_FILE,
        openshell_core::sandbox_env::SANDBOX_UID,
        openshell_core::sandbox_env::SSH_SOCKET_PATH,
        openshell_core::sandbox_env::TLS_CA,
        openshell_core::sandbox_env::TLS_CERT,
        openshell_core::sandbox_env::TLS_KEY,
        openshell_core::sandbox_env::USER_ENVIRONMENT,
    ] {
        environment.remove(protected);
    }
    environment
}

/// Environment that lets the supervisor export spans, joining the current
/// trace, OCSF events, and relayed workload traces, identifying the gateway
/// that launched it.
fn supervisor_otlp_environment(config: &DockerDriverRuntimeConfig) -> Vec<String> {
    let exports = config.supervisor_otlp.environment();
    let trace_context = config
        .supervisor_otlp
        .traces
        .iter()
        .flat_map(|_| openshell_otel::current_trace_context_environment());
    let gateway_name = config
        .supervisor_gateway_name
        .iter()
        .map(|name| (openshell_core::sandbox_env::GATEWAY_NAME, name.clone()));
    exports
        .into_iter()
        .chain(trace_context)
        .chain(gateway_name)
        .map(|(name, value)| format!("{name}={value}"))
        .collect()
}

fn build_boundary_environment(
    sandbox: &DriverSandbox,
    config: &DockerDriverRuntimeConfig,
) -> Vec<String> {
    vec![
        format!(
            "{}={}",
            openshell_core::sandbox_env::LOG_LEVEL,
            openshell_core::driver_utils::sandbox_log_level(sandbox, &config.log_level)
        ),
        format!(
            "{}={}",
            openshell_core::sandbox_env::TELEMETRY_ENABLED,
            openshell_core::telemetry::enabled_env_value()
        ),
    ]
}

fn docker_cdi_gpu_inventory(info: &SystemInfo) -> CdiGpuInventory {
    CdiGpuInventory::new(
        info.discovered_devices
            .as_deref()
            .unwrap_or_default()
            .iter()
            .filter(|device| device.source.as_deref() == Some("cdi"))
            .filter_map(|device| device.id.as_deref()),
    )
}

/// Oldest Docker Engine major version the driver is supported on.
const MIN_DOCKER_ENGINE_MAJOR: u64 = 28;

/// Warn text when the daemon is a Docker Engine older than the supported
/// minimum. Older engines fail sandbox bundle staging with opaque errors.
fn unsupported_docker_engine_warning(version: &SystemVersion) -> Option<String> {
    let engine = version
        .components
        .iter()
        .flatten()
        .find(|component| component.name == "Engine")?;
    let major: u64 = engine
        .version
        .split(|c: char| !c.is_ascii_digit())
        .next()?
        .parse()
        .ok()?;
    (major < MIN_DOCKER_ENGINE_MAJOR).then(|| {
        format!(
            "Docker Engine {} is older than the supported minimum {MIN_DOCKER_ENGINE_MAJOR}.0; sandbox creation may fail. See the support matrix in the OpenShell docs.",
            engine.version
        )
    })
}

fn docker_info_reports_wsl2(info: &SystemInfo) -> bool {
    [
        info.kernel_version.as_deref(),
        info.operating_system.as_deref(),
    ]
    .into_iter()
    .flatten()
    .any(os_or_kernel_reports_wsl2)
}

fn os_or_kernel_reports_wsl2(value: &str) -> bool {
    let value = value.to_ascii_lowercase();
    value.contains("wsl2") || value.contains("microsoft-standard")
}

fn docker_gpu_selection_status(err: CdiGpuSelectionError) -> Status {
    Status::failed_precondition(err.to_string())
}

#[cfg(test)]
fn build_container_create_body(
    sandbox: &DriverSandbox,
    config: &DockerDriverRuntimeConfig,
) -> Result<ContainerCreateBody, Status> {
    let template = sandbox
        .spec
        .as_ref()
        .and_then(|spec| spec.template.as_ref())
        .ok_or_else(|| Status::invalid_argument("sandbox.spec.template is required"))?;
    let driver_config = docker_driver_config(template, config.enable_bind_mounts)?;
    let gpu_requirements = sandbox
        .spec
        .as_ref()
        .and_then(|spec| driver_gpu_requirements(spec.resource_requirements.as_ref()));
    let cdi_devices = if let Some(cdi_devices) = driver_config.cdi_devices.as_ref() {
        validate_cdi_gpu_device_request(gpu_requirements, cdi_devices, "driver_config.cdi_devices")
            .map_err(Status::invalid_argument)?;
        Some(cdi_devices.as_slice())
    } else {
        None
    };
    build_container_create_body_with_gpu_devices(sandbox, config, &driver_config, cdi_devices)
}

#[cfg(test)]
fn build_container_create_body_with_gpu_devices(
    sandbox: &DriverSandbox,
    config: &DockerDriverRuntimeConfig,
    driver_config: &DockerSandboxDriverConfig,
    gpu_device_ids: Option<&[String]>,
) -> Result<ContainerCreateBody, Status> {
    let template = sandbox
        .spec
        .as_ref()
        .and_then(|spec| spec.template.as_ref())
        .ok_or_else(|| Status::invalid_argument("sandbox.spec.template is required"))?;
    let workload_identity = ResolvedWorkloadIdentity::new(
        1000,
        1000,
        Vec::new(),
        "test".to_string(),
        template.image.clone(),
    )
    .map_err(|error| Status::internal(error.to_string()))?;
    build_container_create_body_for_image(
        sandbox,
        config,
        driver_config,
        gpu_device_ids,
        &DockerImageMetadata {
            id: template.image.clone(),
            user: String::new(),
            working_dir: String::new(),
            volumes: Vec::new(),
        },
        &workload_identity,
    )
}

fn build_container_create_body_for_image(
    sandbox: &DriverSandbox,
    config: &DockerDriverRuntimeConfig,
    driver_config: &DockerSandboxDriverConfig,
    gpu_device_ids: Option<&[String]>,
    image: &DockerImageMetadata,
    workload_identity: &ResolvedWorkloadIdentity,
) -> Result<ContainerCreateBody, Status> {
    if let Some(device_ids) = gpu_device_ids {
        validate_cdi_device_names(device_ids, "driver_config.cdi_devices")
            .map_err(Status::invalid_argument)?;
    }
    let spec = sandbox
        .spec
        .as_ref()
        .ok_or_else(|| Status::invalid_argument("sandbox.spec is required"))?;
    let template = spec
        .template
        .as_ref()
        .ok_or_else(|| Status::invalid_argument("sandbox.spec.template is required"))?;
    let resource_limits = docker_resource_limits(template)?;
    let workspace_root = driver_mounts::resolve_oci_workspace_root(&image.working_dir)
        .map_err(Status::failed_precondition)?;
    driver_mounts::validate_workspace_control_path(&workspace_root, BOUNDARY_MOUNT_PATH)
        .map_err(Status::failed_precondition)?;
    for volume in &image.volumes {
        driver_mounts::validate_container_mount_target(volume).map_err(|error| {
            Status::failed_precondition(format!(
                "invalid image-declared volume '{volume}': {error}"
            ))
        })?;
        driver_mounts::validate_workspace_mount_target(volume, &workspace_root).map_err(|_| {
            Status::failed_precondition(format!(
                "image-declared volume '{volume}' masks OCI WorkingDir '{workspace_root}' before workspace validation"
            ))
        })?;
        driver_mounts::validate_mount_control_path(volume, BOUNDARY_MOUNT_PATH)
            .map_err(Status::failed_precondition)?;
    }
    let mount_targets = driver_config.mounts.iter().map(|mount| {
        match mount {
            DockerDriverMountConfig::Bind { target, .. }
            | DockerDriverMountConfig::Volume { target, .. }
            | DockerDriverMountConfig::Tmpfs { target, .. }
            | DockerDriverMountConfig::Image { target, .. } => target,
        }
        .as_str()
    });
    driver_mounts::validate_workspace_mount_targets(
        mount_targets.clone(),
        &workspace_root,
        &[BOUNDARY_MOUNT_PATH],
    )
    .map_err(Status::failed_precondition)?;
    let mut user_mounts = docker_driver_mounts(driver_config)?;
    if let Some(mount) = workspace::mount(sandbox, config, image)? {
        user_mounts.push(mount);
    }
    user_mounts.push(Mount {
        target: Some(BOUNDARY_MOUNT_PATH.to_string()),
        source: Some(docker_channel_volume_name(sandbox, config)),
        typ: Some(MountTypeEnum::VOLUME),
        read_only: Some(false),
        volume_options: Some(MountVolumeOptions {
            no_copy: Some(true),
            ..Default::default()
        }),
        ..Default::default()
    });
    // The runtime only dials the supervisor-owned socket; it never writes here.
    if let Some(shared) = config.shared_supervisor.as_deref() {
        let socket_dir = shared
            .prepare_socket_dir(&sandbox.id)
            .map_err(shared::status_from_shared_error)?;
        user_mounts.push(Mount {
            target: Some(BOUNDARY_CONTROL_MOUNT_PATH.to_string()),
            source: Some(socket_dir.display().to_string()),
            typ: Some(MountTypeEnum::BIND),
            read_only: Some(true),
            ..Default::default()
        });
    } else {
        user_mounts.push(Mount {
            target: Some(BOUNDARY_CONTROL_MOUNT_PATH.to_string()),
            source: Some(docker_control_volume_name_by_id(&sandbox.id, config)),
            typ: Some(MountTypeEnum::VOLUME),
            read_only: Some(true),
            volume_options: Some(MountVolumeOptions {
                no_copy: Some(true),
                ..Default::default()
            }),
            ..Default::default()
        });
    }

    let connected_target = if config.connected_folders.is_some() {
        let mount = connected_folders::share_mount(&sandbox.id, &workspace_root)?;
        let target = connected_folders::container_target(&workspace_root)?;
        for path in image
            .volumes
            .iter()
            .map(String::as_str)
            .chain(mount_targets)
        {
            driver_mounts::validate_mount_control_path(path, &target)
                .map_err(Status::failed_precondition)?;
        }
        user_mounts.push(mount);
        Some(target)
    } else {
        None
    };
    let user_bind_strings = docker_driver_bind_strings(driver_config)?;
    let device_requests = gpu_device_ids.map(|device_ids| {
        vec![DeviceRequest {
            driver: Some("cdi".to_string()),
            device_ids: Some(device_ids.to_vec()),
            ..Default::default()
        }]
    });
    let mut labels = template.labels.clone();
    if config.shared_supervisor.is_some() {
        labels.insert(LABEL_SHARED_SUPERVISOR.to_string(), "true".to_string());
    }
    // Persistence is recorded in protected driver state, never inferred from
    // or published over caller-owned template labels.
    labels.insert(
        "openshell.ai/private-image-volume-targets".into(),
        serde_json::to_string(&image.volumes)
            .map_err(|error| Status::internal(error.to_string()))?,
    );
    labels.insert(
        openshell_core::resource_admission::CONFIG_USED_LABEL.into(),
        template
            .driver_config
            .as_ref()
            .is_some_and(|config| !config.fields.is_empty())
            .to_string(),
    );
    labels.insert(
        LABEL_MANAGED_BY.to_string(),
        LABEL_MANAGED_BY_VALUE.to_string(),
    );
    labels.insert(LABEL_SANDBOX_ID.to_string(), sandbox.id.clone());
    labels.insert(LABEL_SANDBOX_NAME.to_string(), sandbox.name.clone());
    labels.insert(
        LABEL_SANDBOX_WORKSPACE.to_string(),
        sandbox.workspace.clone(),
    );
    // The list/get/find paths filter by `config.sandbox_namespace`, so use
    // the same value here. `DriverSandbox.namespace` is unset on the request
    // path (the gateway elides it), and using it would produce containers
    // that the driver itself cannot find afterwards.
    labels.insert(
        LABEL_SANDBOX_NAMESPACE.to_string(),
        config.sandbox_namespace.clone(),
    );
    labels.insert(
        LABEL_ISOLATION_BACKEND.to_string(),
        LABEL_ISOLATION_BACKEND_OPEN_SHELL.to_string(),
    );
    labels.insert(
        LABEL_ISOLATION_ROLE.to_string(),
        LABEL_ISOLATION_ROLE_SANDBOX.to_string(),
    );
    labels.remove(connected_folders::LABEL_CONNECTED_FOLDERS);
    labels.remove(connected_folders::LABEL_CONNECTED_TARGET);
    if let Some(target) = connected_target {
        labels.insert(
            connected_folders::LABEL_CONNECTED_TARGET.to_string(),
            target,
        );
        labels.insert(
            connected_folders::LABEL_CONNECTED_FOLDERS.to_string(),
            connected_folders::LABEL_CONNECTED_FOLDERS_VALUE.to_string(),
        );
    }

    Ok(ContainerCreateBody {
        image: Some(image.id.clone()),
        user: Some(format!(
            "{}:{}",
            workload_identity.uid, workload_identity.gid
        )),
        // The image workspace may need to be created or rejected by the
        // supervisor, so do not let the OCI runtime chdir there first.
        working_dir: Some("/".to_string()),
        env: Some(build_boundary_environment(sandbox, config)),
        entrypoint: Some(vec![SANDBOX_BINARY_PATH.to_string()]),
        // The image cannot append inherited arguments or select either role.
        cmd: Some(vec![
            "--bootstrap".to_string(),
            BOUNDARY_CONFIG_MOUNT_PATH.to_string(),
        ]),
        labels: Some(labels),
        host_config: Some(HostConfig {
            nano_cpus: resource_limits.nano_cpus,
            memory: resource_limits.memory_bytes,
            pids_limit: docker_pids_limit(config.sandbox_pids_limit)?,
            device_requests,
            binds: {
                let mut binds = build_binds(sandbox, config);
                binds.extend(user_bind_strings);
                Some(binds)
            },
            mounts: Some(user_mounts),
            // Canonical main-process exit is terminal. Runtime restart would
            // silently create a new process generation behind the gateway.
            restart_policy: None,
            group_add: Some(
                workload_identity
                    .supplementary_gids
                    .iter()
                    .map(u32::to_string)
                    .collect(),
            ),
            cap_drop: Some(vec!["ALL".to_string()]),
            cap_add: None,
            security_opt: Some({
                let mut options = vec!["no-new-privileges:true".to_string()];
                if let Some(option) = config
                    .app_armor_profile
                    .as_ref()
                    .and_then(AppArmorProfile::oci_security_opt)
                {
                    options.push(option);
                }
                options
            }),
            network_mode: Some("none".to_string()),
            dns: Some(vec!["127.0.0.53".to_string()]),
            // Docker otherwise copies the host's search domains. Like the
            // Podman, Kubernetes, and VM resolvers, send names to policy DNS
            // exactly as written so short names never expand to host domains.
            dns_search: Some(vec![".".to_string()]),
            tmpfs: Some(HashMap::from([(
                openshell_sandbox_backend::SUPERVISOR_CA_RUNTIME_DIR.to_string(),
                format!(
                    "rw,noexec,nosuid,nodev,size=1m,uid={},gid={},mode=0755",
                    workload_identity.uid, workload_identity.gid
                ),
            )])),
            sysctls: Some(HashMap::from([(
                "net.ipv4.ip_unprivileged_port_start".to_string(),
                "0".to_string(),
            )])),
            extra_hosts: None,
            ..Default::default()
        }),
        networking_config: None,
        ..Default::default()
    })
}

/// Reject driver requests that arrive with neither a sandbox id nor a
/// sandbox name. Without this guard, downstream label filters degenerate
/// to "match every managed container in the namespace", which would let
/// `delete_sandbox`/`stop_sandbox`/`get_sandbox` pick an arbitrary
/// sandbox out of the set the driver manages.
fn require_sandbox_identifier(sandbox_id: &str, sandbox_name: &str) -> Result<(), Status> {
    if sandbox_id.is_empty() && sandbox_name.is_empty() {
        return Err(Status::invalid_argument(
            "sandbox_id or sandbox_name is required",
        ));
    }
    Ok(())
}

fn docker_resource_limits(
    template: &DriverSandboxTemplate,
) -> Result<DockerResourceLimits, Status> {
    let Some(resources) = template.resources.as_ref() else {
        return Ok(DockerResourceLimits::default());
    };

    if !resources.cpu_request.trim().is_empty() {
        return Err(Status::failed_precondition(
            "docker compute driver does not support resources.requests.cpu",
        ));
    }
    if !resources.memory_request.trim().is_empty() {
        return Err(Status::failed_precondition(
            "docker compute driver does not support resources.requests.memory",
        ));
    }

    Ok(DockerResourceLimits {
        nano_cpus: parse_cpu_limit(&resources.cpu_limit)?,
        memory_bytes: parse_memory_limit(&resources.memory_limit)?,
    })
}

fn validate_docker_proxy_auth_file(config: &UpstreamProxyConfig) -> CoreResult<()> {
    let Some(path) = config.proxy_auth_file.as_ref() else {
        return Ok(());
    };
    let raw = openshell_core::driver_utils::read_upstream_proxy_credential_file(
        path.to_str()
            .ok_or_else(|| Error::config("proxy_auth_file must be valid UTF-8"))?,
    )
    .map_err(Error::config)?;
    openshell_core::driver_utils::parse_upstream_proxy_credential(&raw)
        .map_err(|error| Error::config(format!("proxy_auth_file is invalid: {error}")))?;
    Ok(())
}

fn validate_docker_proxy_ca_bundle(config: &DockerComputeConfig) -> CoreResult<()> {
    let Some(path) = config.proxy_ca_bundle.as_ref() else {
        return Ok(());
    };
    if path.as_os_str().is_empty() {
        return Err(Error::config("proxy_ca_bundle must not be empty when set"));
    }
    let path = path
        .to_str()
        .ok_or_else(|| Error::config("proxy_ca_bundle must be valid UTF-8"))?;
    openshell_core::driver_utils::read_upstream_proxy_ca_bundle_file(path, "proxy_ca_bundle")
        .map_err(Error::config)?;
    Ok(())
}

fn docker_upstream_proxy_cli_args(
    config: &UpstreamProxyConfig,
    proxy_ca_bundle_configured: bool,
) -> Vec<String> {
    let mut args = Vec::new();
    if let Some(url) = config.https_proxy.as_ref() {
        args.extend(["--upstream-proxy".to_string(), url.clone()]);
    }
    if let Some(no_proxy) = config.no_proxy.as_ref() {
        args.extend(["--upstream-no-proxy".to_string(), no_proxy.clone()]);
    }
    if config.proxy_auth_file.is_some() {
        args.extend([
            "--upstream-proxy-auth-file".to_string(),
            SUPERVISOR_PROXY_AUTH_MOUNT_PATH.to_string(),
        ]);
    }
    if config.proxy_auth_allow_insecure == Some(true) {
        args.push("--upstream-proxy-auth-allow-insecure".to_string());
    }
    if config.proxy_connect_by_hostname == Some(true) {
        args.push("--upstream-proxy-connect-by-hostname".to_string());
    }
    if proxy_ca_bundle_configured {
        let flag = if config.https_proxy.is_some() {
            "--upstream-proxy-ca-bundle"
        } else {
            "--additional-ca-bundle"
        };
        args.extend([
            flag.to_string(),
            SUPERVISOR_PROXY_CA_BUNDLE_MOUNT_PATH.to_string(),
        ]);
    }
    args
}

fn validate_sandbox_pids_limit(value: Option<std::num::NonZeroI64>) -> CoreResult<()> {
    if value.is_some_and(|value| value.get() <= 0) {
        return Err(Error::config(
            "docker sandbox_pids_limit must be positive when set",
        ));
    }
    Ok(())
}

fn validate_image_pull_policy(policy: ImagePullPolicy) -> CoreResult<()> {
    if policy == ImagePullPolicy::Newer {
        return Err(Error::config(
            "docker image_pull_policy = \"newer\" is supported only by the Podman compute driver",
        ));
    }
    Ok(())
}

fn validate_docker_app_armor_profile(
    profile: Option<&AppArmorProfile>,
    info: &SystemInfo,
) -> CoreResult<()> {
    let requires_apparmor = matches!(
        profile,
        Some(AppArmorProfile::RuntimeDefault | AppArmorProfile::Localhost(_))
    );
    if !requires_apparmor {
        return Ok(());
    }
    let available = info.security_options.as_ref().is_some_and(|options| {
        options
            .iter()
            .any(|option| option.to_ascii_lowercase().contains("apparmor"))
    });
    if !available {
        return Err(Error::config(
            "app_armor_profile requires AppArmor, but Docker reports it is unavailable; enable AppArmor on the daemon host or set app_armor_profile = \"Unconfined\" explicitly",
        ));
    }
    Ok(())
}

fn docker_pids_limit(value: Option<std::num::NonZeroI64>) -> Result<Option<i64>, Status> {
    if value.is_some_and(|value| value.get() < 0) {
        return Err(Status::failed_precondition(
            "docker sandbox_pids_limit must be positive when set",
        ));
    }
    Ok(value.map(std::num::NonZeroI64::get))
}

#[allow(clippy::cast_possible_truncation)]
fn parse_cpu_limit(value: &str) -> Result<Option<i64>, Status> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(None);
    }
    if let Some(millicores) = value.strip_suffix('m') {
        let millicores = millicores.parse::<i64>().map_err(|_| {
            Status::failed_precondition(format!(
                "invalid docker cpu_limit '{value}'; expected an integer or millicore quantity",
            ))
        })?;
        if millicores <= 0 {
            return Err(Status::failed_precondition(
                "docker cpu_limit must be greater than zero",
            ));
        }
        return Ok(Some(millicores.saturating_mul(1_000_000)));
    }

    let cores = value.parse::<f64>().map_err(|_| {
        Status::failed_precondition(format!(
            "invalid docker cpu_limit '{value}'; expected an integer or millicore quantity",
        ))
    })?;
    if !cores.is_finite() || cores <= 0.0 {
        return Err(Status::failed_precondition(
            "docker cpu_limit must be greater than zero",
        ));
    }

    Ok(Some((cores * 1_000_000_000.0).round() as i64))
}

#[allow(clippy::cast_possible_truncation)]
fn parse_memory_limit(value: &str) -> Result<Option<i64>, Status> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(None);
    }

    let number_end = value
        .find(|ch: char| !(ch.is_ascii_digit() || ch == '.'))
        .unwrap_or(value.len());
    let (number, suffix) = value.split_at(number_end);
    let amount = number.parse::<f64>().map_err(|_| {
        Status::failed_precondition(format!(
            "invalid docker memory_limit '{value}'; expected a Kubernetes-style quantity",
        ))
    })?;
    if !amount.is_finite() || amount <= 0.0 {
        return Err(Status::failed_precondition(
            "docker memory_limit must be greater than zero",
        ));
    }

    let multiplier = match suffix {
        "" => 1_f64,
        "Ki" => 1024_f64,
        "Mi" => 1024_f64.powi(2),
        "Gi" => 1024_f64.powi(3),
        "Ti" => 1024_f64.powi(4),
        "Pi" => 1024_f64.powi(5),
        "Ei" => 1024_f64.powi(6),
        "K" => 1000_f64,
        "M" => 1000_f64.powi(2),
        "G" => 1000_f64.powi(3),
        "T" => 1000_f64.powi(4),
        "P" => 1000_f64.powi(5),
        "E" => 1000_f64.powi(6),
        _ => {
            return Err(Status::failed_precondition(format!(
                "invalid docker memory_limit suffix '{suffix}'",
            )));
        }
    };

    Ok(Some((amount * multiplier).round() as i64))
}

fn sandbox_from_container_summary(summary: &ContainerSummary) -> Option<DriverSandbox> {
    let labels = summary.labels.as_ref()?;
    let id = labels.get(LABEL_SANDBOX_ID)?.clone();
    let name = labels.get(LABEL_SANDBOX_NAME)?.clone();
    let namespace = labels
        .get(LABEL_SANDBOX_NAMESPACE)
        .cloned()
        .unwrap_or_default();
    let workspace = labels
        .get(LABEL_SANDBOX_WORKSPACE)
        .cloned()
        .unwrap_or_default();

    Some(DriverSandbox {
        id,
        name: name.clone(),
        namespace,
        spec: None,
        status: Some(driver_status_from_summary(summary, &name)),
        workspace,
    })
}

fn driver_status_from_summary(
    summary: &ContainerSummary,
    sandbox_name: &str,
) -> DriverSandboxStatus {
    let state = summary.state.unwrap_or(ContainerSummaryStateEnum::EMPTY);
    let (ready, reason, message, deleting) = container_ready_condition(state);

    DriverSandboxStatus {
        name: summary_container_name(summary).unwrap_or_else(|| sandbox_name.to_string()),
        instance_id: summary.id.clone().unwrap_or_default(),
        agent_fd: String::new(),
        sandbox_fd: String::new(),
        conditions: vec![DriverCondition {
            r#type: "Ready".to_string(),
            status: ready.to_string(),
            reason: reason.to_string(),
            message: message.to_string(),
            transition_time: None,
        }],
        deleting,
        ..Default::default()
    }
}

/// Refine an exited Docker sandbox's `Ready` condition from inspected state.
///
/// A signal kill (exit 137/143 = SIGKILL/SIGTERM, not OOM) is the signature of
/// a machine/daemon restart terminating a running container. Reclassify it from
/// the generic terminal `ContainerExited` to the recoverable
/// `ContainerRuntimeRestart` so gateway startup can revive it. OOM kills and
/// ordinary application exits stay `ContainerExited` and terminal.
fn apply_docker_exit_classification(sandbox: &mut DriverSandbox, state: &ContainerState) {
    if state.oom_killed == Some(true) {
        return;
    }
    let Some(code) = state.exit_code.filter(|&code| matches!(code, 137 | 143)) else {
        return;
    };
    let Some(condition) = sandbox
        .status
        .as_mut()
        .and_then(|status| status.conditions.iter_mut().find(|c| c.r#type == "Ready"))
    else {
        return;
    };
    if condition.reason != CONDITION_EXITED {
        return;
    }
    condition.reason = CONDITION_RUNTIME_RESTART.to_string();
    condition.message = format!("Container terminated by signal (exit code {code})");
}

fn container_ready_condition(
    state: ContainerSummaryStateEnum,
) -> (&'static str, &'static str, &'static str, bool) {
    match state {
        ContainerSummaryStateEnum::RUNNING => {
            ("True", "BackendReady", "Container is running", false)
        }
        ContainerSummaryStateEnum::CREATED => ("False", "Starting", "Container created", false),
        ContainerSummaryStateEnum::RESTARTING => (
            "False",
            "ContainerRestarting",
            "Container is restarting after a failure",
            false,
        ),
        ContainerSummaryStateEnum::EMPTY => {
            ("False", "Starting", "Container state is unknown", false)
        }
        ContainerSummaryStateEnum::REMOVING => {
            ("False", "Deleting", "Container is being removed", true)
        }
        ContainerSummaryStateEnum::PAUSED => {
            ("False", "ContainerPaused", "Container is paused", false)
        }
        ContainerSummaryStateEnum::EXITED => ("False", CONDITION_EXITED, "Container exited", false),
        ContainerSummaryStateEnum::DEAD => ("False", "ContainerDead", "Container is dead", false),
    }
}

fn summary_container_name(summary: &ContainerSummary) -> Option<String> {
    summary
        .names
        .as_ref()
        .and_then(|names| names.first())
        .map(|name| name.trim_start_matches('/').to_string())
        .filter(|name| !name.is_empty())
}

fn summary_container_target(summary: &ContainerSummary) -> Option<String> {
    // Prefer the container ID: it's stable while the container exists and is
    // accepted by Docker APIs just like a name. Fall back to the parsed name
    // for transient summaries that do not include an ID.
    summary
        .id
        .as_deref()
        .filter(|id| !id.is_empty())
        .map(str::to_string)
        .or_else(|| summary_container_name(summary))
}

/// States from which a managed container can be brought back to running by
/// `start_container`. Skip `Restarting` (already coming up), `Removing`,
/// `Dead` (terminal), `Paused` (needs `unpause`, not `start`), and
/// `Running` (nothing to do).
fn container_state_needs_start(state: ContainerSummaryStateEnum) -> bool {
    matches!(
        state,
        ContainerSummaryStateEnum::EXITED | ContainerSummaryStateEnum::CREATED
    )
}

fn docker_stop_timeout_secs(timeout_secs: u32) -> i32 {
    i32::try_from(timeout_secs).unwrap_or(i32::MAX)
}

fn driver_sandbox_reports_container_exit(sandbox: &DriverSandbox) -> bool {
    sandbox.status.as_ref().is_some_and(|status| {
        status.conditions.iter().any(|condition| {
            condition.r#type == "Ready"
                && condition.status.eq_ignore_ascii_case("false")
                && condition.reason == "ContainerExited"
        })
    })
}

fn docker_polled_exit_is_stale(
    previous_finished_at: &str,
    current_state: Option<&ContainerState>,
) -> bool {
    let Some(current_state) = current_state else {
        return false;
    };

    if current_state.status != Some(ContainerStateStatusEnum::EXITED) {
        // The list response said Exited, but inspect has already observed a
        // newer state. Publishing the older list result would regress it.
        return true;
    }

    current_state.finished_at.as_deref() == Some(previous_finished_at)
}

fn label_filters(values: impl IntoIterator<Item = String>) -> HashMap<String, Vec<String>> {
    HashMap::from([("label".to_string(), values.into_iter().collect())])
}

fn managed_container_label_filters(
    sandbox_namespace: &str,
    extra_values: impl IntoIterator<Item = String>,
) -> HashMap<String, Vec<String>> {
    let mut values = vec![format!(
        "{LABEL_ISOLATION_ROLE}={LABEL_ISOLATION_ROLE_SANDBOX}"
    )];
    values.extend(extra_values);
    managed_resource_label_filters(sandbox_namespace, values)
}

fn managed_resource_label_filters(
    sandbox_namespace: &str,
    extra_values: impl IntoIterator<Item = String>,
) -> HashMap<String, Vec<String>> {
    let mut values = vec![
        format!("{LABEL_MANAGED_BY}={LABEL_MANAGED_BY_VALUE}"),
        format!("{LABEL_SANDBOX_NAMESPACE}={sandbox_namespace}"),
    ];
    values.extend(extra_values);
    label_filters(values)
}

/// Maximum Docker container name length. Docker's own limit is 253 bytes, but
/// we cap at a conservative 200 to leave headroom for tooling that truncates
/// names further.
const MAX_CONTAINER_NAME_LEN: usize = 200;
const CONTAINER_NAME_PREFIX: &str = "openshell-";

fn container_name_for_sandbox(sandbox: &DriverSandbox) -> String {
    let id_suffix = sanitize_docker_name(&sandbox.id);
    let workspace = sanitize_docker_name(&sandbox.workspace);
    let name = sanitize_docker_name(&sandbox.name);

    // Format: openshell-{workspace}--{name}-{id}
    // The workspace and id are never truncated — they ensure uniqueness.
    // Only the sandbox name portion is truncated when the total exceeds
    // MAX_CONTAINER_NAME_LEN.

    if name.is_empty() {
        let mut base = format!("{CONTAINER_NAME_PREFIX}{workspace}---{id_suffix}");
        if base.len() > MAX_CONTAINER_NAME_LEN {
            base.truncate(MAX_CONTAINER_NAME_LEN);
        }
        return trim_container_name_tail(base);
    }

    // Reserve space for fixed parts: prefix + workspace + "--" + "-" + id
    let reserved = CONTAINER_NAME_PREFIX.len() + workspace.len() + 2 + 1 + id_suffix.len();
    if reserved >= MAX_CONTAINER_NAME_LEN {
        let mut base = format!("{CONTAINER_NAME_PREFIX}{workspace}---{id_suffix}");
        base.truncate(MAX_CONTAINER_NAME_LEN);
        return trim_container_name_tail(base);
    }

    let name_budget = MAX_CONTAINER_NAME_LEN - reserved;
    let truncated_name = if name.len() > name_budget {
        trim_container_name_tail(name[..name_budget].to_string())
    } else {
        name
    };
    format!("{CONTAINER_NAME_PREFIX}{workspace}--{truncated_name}-{id_suffix}")
}

/// Normalize an image reference for a pull request by appending `:latest`
/// when it carries neither an explicit tag nor a digest.
///
/// The Docker daemon's `create_image` endpoint interprets a `fromImage` with
/// no tag as "every tag in the repository" and pulls them all, so a bare
/// `--from` reference such as `nicolaka/netshoot` must be resolved to a single
/// tag the way `docker pull` (and the Podman driver) do.
///
/// Parsing mirrors [`openshell_core::driver_utils::supervisor_image_tag`]: only
/// the final path component may carry a tag, so a registry port such as the
/// `:5000` in `registry:5000/team/app` is not mistaken for one, and a
/// digest-pinned reference (`...@sha256:...`) already names an exact image and
/// is left untouched. A separate helper is needed because `supervisor_image_tag`
/// resolves a bare reference to an implied `latest` and so cannot distinguish a
/// reference that still needs a tag appended.
///
/// Examples:
/// - `"nicolaka/netshoot"` → `"nicolaka/netshoot:latest"`
/// - `"foo:1.2"` → `"foo:1.2"` (already tagged)
/// - `"foo@sha256:abc"` → `"foo@sha256:abc"` (digest-pinned)
/// - `"registry:5000/team/app"` → `"registry:5000/team/app:latest"`
/// - `"registry:5000/team/app:v1"` → `"registry:5000/team/app:v1"`
fn normalize_pull_reference(image: &str) -> Cow<'_, str> {
    // A digest-pinned reference already identifies an exact image.
    if image.contains('@') {
        return Cow::Borrowed(image);
    }
    // A `:` only denotes a tag in the final path component; earlier ones are
    // registry ports (e.g. `registry:5000/team/app`).
    let last_component = image.rsplit('/').next().unwrap_or(image);
    if last_component.contains(':') {
        Cow::Borrowed(image)
    } else {
        Cow::Owned(format!("{image}:latest"))
    }
}

/// Docker container names may not end with `-`, `.`, or `_`. Truncation can
/// leave one of those trailing, so strip them before returning.
fn trim_container_name_tail(mut value: String) -> String {
    while value
        .chars()
        .last()
        .is_some_and(|ch| matches!(ch, '-' | '.' | '_'))
    {
        value.pop();
    }
    value
}

fn sanitize_docker_name(value: &str) -> String {
    value
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '.' | '-') {
                ch.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect::<String>()
        .trim_matches('-')
        .to_string()
}

async fn pull_supervisor_image(docker: &Docker, image: &str) -> CoreResult<()> {
    let mut stream = docker.create_image(
        Some(CreateImageOptions {
            from_image: Some(normalize_pull_reference(image).into_owned()),
            ..Default::default()
        }),
        None,
        None,
    );
    while let Some(result) = stream.next().await {
        result.map_err(|err| {
            Error::config(format!(
                "failed to pull Docker supervisor image '{image}': {err}",
            ))
        })?;
    }
    Ok(())
}

/// Enable connected folders after a self-test: classify the Docker host, make
/// the helper image available, and prepare the share root (removing share
/// directories of sandboxes that no longer exist). Any failure disables the
/// feature for this driver process; sandboxes are then created without the
/// share and attach requests fail closed.
async fn init_connected_folders(
    docker: &Docker,
    docker_config: &DockerComputeConfig,
    info: &SystemInfo,
) -> Option<ConnectedFoldersRuntime> {
    let config = &docker_config.connected_folders;
    let Some(host_kind) = connected_folders::DockerHostKind::detect(
        info.operating_system.as_deref(),
        info.os_type.as_deref(),
    ) else {
        warn!("connected folders disabled: unsupported Docker platform");
        return None;
    };
    let policy = match config.policy() {
        Ok(policy) => policy,
        Err(error) => {
            warn!(%error, "connected folders disabled: invalid policy");
            return None;
        }
    };
    // On Docker Desktop every allowed root must lie in a virtiofs share;
    // the helper's self-test checks that the share is mounted.
    let virtiofs_sources = if host_kind.uses_virtiofs() {
        match policy
            .roots()
            .iter()
            .map(|root| host_kind.daemon_path(root))
            .collect::<Result<Vec<_>, _>>()
        {
            Ok(sources) => sources,
            Err(error) => {
                warn!(%error, "connected folders disabled: invalid allowed root");
                return None;
            }
        }
    } else {
        Vec::new()
    };
    let helper_image = config.helper_image().to_string();
    if let Err(error) = ensure_connected_helper_image(docker, &helper_image).await {
        warn!(%error, "connected folders disabled: helper image unavailable");
        return None;
    }
    let labels = connected_folder_helper_labels(&docker_config.sandbox_label, None);
    if let Err(error) = connected_folders::run_helper(
        docker,
        &helper_image,
        labels,
        &connected_folders::HelperOp::Init { virtiofs_sources },
    )
    .await
    {
        warn!(error = %error.message(), "connected folders disabled: self-test failed");
        return None;
    }
    info!(?host_kind, "connected folders enabled");
    Some(ConnectedFoldersRuntime {
        policy,
        host_kind,
        helper_image,
    })
}

fn connected_folder_helper_labels(
    sandbox_namespace: &str,
    sandbox_id: Option<&str>,
) -> HashMap<String, String> {
    let mut labels = HashMap::from([
        (
            LABEL_MANAGED_BY.to_string(),
            LABEL_MANAGED_BY_VALUE.to_string(),
        ),
        (
            LABEL_SANDBOX_NAMESPACE.to_string(),
            sandbox_namespace.to_string(),
        ),
        (
            LABEL_ISOLATION_ROLE.to_string(),
            connected_folders::LABEL_ISOLATION_ROLE_CONNECTED_FOLDERS.to_string(),
        ),
    ]);
    if let Some(sandbox_id) = sandbox_id {
        labels.insert(LABEL_SANDBOX_ID.to_string(), sandbox_id.to_string());
    }
    labels
}

async fn ensure_connected_helper_image(docker: &Docker, image: &str) -> CoreResult<()> {
    if docker.inspect_image(image).await.is_err() {
        pull_supervisor_image(docker, image).await?;
        docker.inspect_image(image).await.map_err(|error| {
            Error::config(format!("inspect connected folders helper image: {error}"))
        })?;
    }
    Ok(())
}

async fn ensure_supervisor_image(docker: &Docker, image: &str) -> CoreResult<String> {
    let local_image_present = docker.inspect_image(image).await.is_ok();
    if supervisor_image_should_refresh(image) {
        info!(image = image, "Refreshing mutable Docker supervisor image");
        if let Err(error) = pull_supervisor_image(docker, image).await {
            if !local_image_present {
                return Err(error);
            }
            warn!(
                image = image,
                error = %error,
                "failed to refresh mutable Docker supervisor image; using the local image",
            );
        }
    } else if !local_image_present {
        pull_supervisor_image(docker, image).await?;
    }
    let inspect = docker.inspect_image(image).await.map_err(|error| {
        Error::config(format!(
            "failed to inspect Docker supervisor image '{image}': {error}"
        ))
    })?;
    inspect.id.filter(|id| !id.is_empty()).ok_or_else(|| {
        Error::config(format!(
            "Docker supervisor image '{image}' has no immutable image ID"
        ))
    })
}

/// Read the trusted sandbox binary from the operator's `sandbox_runtime_path`.
async fn load_sandbox_binary(path: &Path) -> CoreResult<Vec<u8>> {
    validate_linux_elf_binary(path).map_err(Error::config)?;
    tokio::fs::read(path).await.map_err(|error| {
        Error::config(format!(
            "failed to read trusted sandbox binary '{}': {error}",
            path.display()
        ))
    })
}

async fn download_path_from_container(
    docker: &Docker,
    container_name: &str,
    path: &str,
) -> CoreResult<Vec<u8>> {
    let options = DownloadFromContainerOptionsBuilder::default()
        .path(path)
        .build();
    let mut stream = docker.download_from_container(container_name, Some(options));

    let mut tar_bytes = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk: Bytes = chunk.map_err(|err| {
            Error::config(format!(
                "failed to read '{path}' from '{container_name}': {err}",
            ))
        })?;
        tar_bytes.extend_from_slice(&chunk);
    }

    extract_first_tar_entry(&tar_bytes).map_err(|err| {
        Error::config(format!(
            "failed to extract '{path}' from tar archive returned by '{container_name}': {err}",
        ))
    })
}

fn canonicalize_existing_file(path: &Path, description: &str) -> CoreResult<PathBuf> {
    if !path.is_file() {
        return Err(Error::config(format!(
            "{description} '{}' does not exist or is not a file",
            path.display()
        )));
    }
    std::fs::canonicalize(path).map_err(|err| {
        Error::config(format!(
            "failed to resolve {description} '{}': {err}",
            path.display()
        ))
    })
}

fn docker_guest_tls_configured(docker_config: &DockerComputeConfig) -> bool {
    docker_config.guest_tls_ca.is_some()
}

fn default_docker_supervisor_grpc_endpoint(gateway_port: u16, tls: bool) -> String {
    let scheme = if tls { "https" } else { "http" };
    format!("{scheme}://127.0.0.1:{gateway_port}")
}

fn default_docker_bridge_endpoint(
    gateway_bind_address: SocketAddr,
    tls: bool,
    desktop: bool,
) -> Option<String> {
    let scheme = if tls { "https" } else { "http" };
    if desktop || gateway_bind_address.ip().is_unspecified() {
        Some(format!(
            "{scheme}://{HOST_DOCKER_INTERNAL}:{}",
            gateway_bind_address.port()
        ))
    } else if !gateway_bind_address.ip().is_loopback() {
        Some(format!("{scheme}://{gateway_bind_address}"))
    } else {
        None
    }
}

fn validate_docker_host_gateway_ip(
    ip: IpAddr,
    mode: DockerSupervisorNetworkMode,
) -> CoreResult<IpAddr> {
    let normalized = match ip {
        IpAddr::V6(ip) => ip.to_ipv4_mapped().map_or(IpAddr::V6(ip), IpAddr::V4),
        ip @ IpAddr::V4(_) => ip,
    };
    if normalized.is_unspecified()
        || normalized.is_multicast()
        || (mode == DockerSupervisorNetworkMode::Bridge && normalized.is_loopback())
        || matches!(normalized, IpAddr::V4(ip) if ip.is_link_local() || ip.is_broadcast())
        || matches!(normalized, IpAddr::V6(ip) if ip.is_unicast_link_local())
    {
        return Err(Error::config(format!(
            "invalid Docker host_gateway_ip '{ip}' for {mode:?} networking"
        )));
    }
    Ok(normalized)
}

fn docker_host_gateway_resolver_body(image: &str, namespace: &str) -> ContainerCreateBody {
    ContainerCreateBody {
        image: Some(image.to_string()),
        user: Some(format!("{SUPERVISOR_UID}:{SUPERVISOR_GID}")),
        entrypoint: Some(vec![SUPERVISOR_IMAGE_CONTROL_BINARY_PATH.to_string()]),
        cmd: Some(vec!["--help".to_string()]),
        labels: Some(HashMap::from([
            (
                LABEL_MANAGED_BY.to_string(),
                LABEL_MANAGED_BY_VALUE.to_string(),
            ),
            (LABEL_SANDBOX_NAMESPACE.to_string(), namespace.to_string()),
            (
                LABEL_ISOLATION_ROLE.to_string(),
                LABEL_ISOLATION_ROLE_STAGING.to_string(),
            ),
        ])),
        host_config: Some(HostConfig {
            network_mode: Some("none".to_string()),
            extra_hosts: Some(vec![format!("{HOST_OPEN_SHELL_INTERNAL}:host-gateway")]),
            cap_drop: Some(vec!["ALL".to_string()]),
            security_opt: Some(vec!["no-new-privileges:true".to_string()]),
            readonly_rootfs: Some(true),
            ..Default::default()
        }),
        ..Default::default()
    }
}

fn parse_docker_host_gateway_hosts(contents: &[u8]) -> CoreResult<IpAddr> {
    let hosts = std::str::from_utf8(contents).map_err(|error| {
        Error::config(format!(
            "Docker host-gateway hosts file is not UTF-8: {error}"
        ))
    })?;
    let mut addresses = std::collections::BTreeSet::new();
    for line in hosts.lines() {
        let mut fields = line.split('#').next().unwrap_or("").split_whitespace();
        let Some(address) = fields.next() else {
            continue;
        };
        if fields.any(|host| host.eq_ignore_ascii_case(HOST_OPEN_SHELL_INTERNAL)) {
            addresses.insert(address.parse::<IpAddr>().map_err(|error| {
                Error::config(format!("invalid Docker host-gateway hosts entry: {error}"))
            })?);
        }
    }
    let ipv4 = addresses
        .iter()
        .copied()
        .filter(IpAddr::is_ipv4)
        .collect::<Vec<_>>();
    let candidates = if ipv4.is_empty() {
        addresses.into_iter().collect::<Vec<_>>()
    } else {
        ipv4
    };
    let [ip] = candidates.as_slice() else {
        return Err(Error::config(
            "Docker host-gateway resolver did not return one unique address per family",
        ));
    };
    validate_docker_host_gateway_ip(*ip, DockerSupervisorNetworkMode::Bridge)
}

/// Verify that the Docker daemon shares the gateway's filesystem namespace for
/// the shared supervisor's socket directory by bind-mounting a unique probe
/// directory into an unstarted container and reading back a random nonce.
async fn verify_docker_shared_control_dir_access(
    docker: &Docker,
    image: &str,
    namespace: &str,
    shared: &dyn SharedSupervisor,
) -> bool {
    let probe_id = format!("probe-{:032x}", rand::random::<u128>());
    let Ok(probe_dir) = shared.prepare_socket_dir(&probe_id) else {
        return false;
    };
    let nonce = format!("{:032x}", rand::random::<u128>());
    let probe_file = probe_dir.join("probe");
    let wrote = {
        #[cfg(unix)]
        {
            use std::io::Write as _;
            use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};

            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o644)
                .open(&probe_file)
                .and_then(|mut file| {
                    file.set_permissions(std::fs::Permissions::from_mode(0o644))?;
                    file.write_all(nonce.as_bytes())
                })
                .is_ok()
        }
        #[cfg(not(unix))]
        {
            std::fs::write(&probe_file, nonce.as_bytes()).is_ok()
        }
    };
    if !wrote {
        shared.forget(&probe_id);
        return false;
    }

    let container_name = format!("{}-shared-probe", temp_extract_container_name());
    let probe_target = format!("{BOUNDARY_CONTROL_MOUNT_PATH}/probe");
    let body = ContainerCreateBody {
        image: Some(image.to_string()),
        user: Some(format!("{SUPERVISOR_UID}:{SUPERVISOR_GID}")),
        entrypoint: Some(vec![SUPERVISOR_IMAGE_CONTROL_BINARY_PATH.to_string()]),
        cmd: Some(vec!["--help".to_string()]),
        labels: Some(HashMap::from([
            (
                LABEL_MANAGED_BY.to_string(),
                LABEL_MANAGED_BY_VALUE.to_string(),
            ),
            (LABEL_SANDBOX_NAMESPACE.to_string(), namespace.to_string()),
            (
                LABEL_ISOLATION_ROLE.to_string(),
                LABEL_ISOLATION_ROLE_STAGING.to_string(),
            ),
        ])),
        host_config: Some(HostConfig {
            network_mode: Some("none".to_string()),
            cap_drop: Some(vec!["ALL".to_string()]),
            security_opt: Some(vec!["no-new-privileges:true".to_string()]),
            readonly_rootfs: Some(true),
            mounts: Some(vec![Mount {
                target: Some(BOUNDARY_CONTROL_MOUNT_PATH.to_string()),
                source: Some(probe_dir.display().to_string()),
                typ: Some(MountTypeEnum::BIND),
                read_only: Some(true),
                ..Default::default()
            }]),
            ..Default::default()
        }),
        ..Default::default()
    };

    let verified = tokio::time::timeout(HOST_GATEWAY_CLEANUP_TIMEOUT, async {
        docker
            .create_container(
                Some(
                    CreateContainerOptionsBuilder::default()
                        .name(container_name.as_str())
                        .build(),
                ),
                body,
            )
            .await
            .ok()?;
        let bytes = download_path_from_container(docker, &container_name, &probe_target)
            .await
            .ok()?;
        Some(bytes == nonce.as_bytes())
    })
    .await
    .ok()
    .flatten()
    .unwrap_or(false);

    let _ = tokio::time::timeout(
        HOST_GATEWAY_CLEANUP_TIMEOUT,
        docker.remove_container(
            &container_name,
            Some(RemoveContainerOptionsBuilder::default().force(true).build()),
        ),
    )
    .await;
    shared.forget(&probe_id);
    verified
}

/// Resolve once at driver construction; all sandbox launches reuse the cached pin.
async fn resolve_docker_host_gateway(
    docker: &Docker,
    image: &str,
    namespace: &str,
) -> CoreResult<IpAddr> {
    let name = format!("{}-host-gateway", temp_extract_container_name());
    let result = tokio::time::timeout(HOST_GATEWAY_RESOLUTION_TIMEOUT, async {
        docker
            .create_container(
                Some(
                    CreateContainerOptionsBuilder::default()
                        .name(name.as_str())
                        .build(),
                ),
                docker_host_gateway_resolver_body(image, namespace),
            )
            .await
            .map_err(|error| {
                Error::config(format!("create Docker host-gateway resolver: {error}"))
            })?;
        docker.start_container(&name, None).await.map_err(|error| {
            Error::config(format!("start Docker host-gateway resolver: {error}"))
        })?;
        let mut wait = docker.wait_container(
            &name,
            None::<bollard::query_parameters::WaitContainerOptions>,
        );
        let status = wait
            .next()
            .await
            .ok_or_else(|| Error::config("Docker host-gateway resolver wait ended"))?
            .map_err(|error| {
                Error::config(format!("wait for Docker host-gateway resolver: {error}"))
            })?;
        if status.status_code != 0 {
            return Err(Error::config(format!(
                "Docker host-gateway resolver exited with status {}",
                status.status_code
            )));
        }
        let hosts = download_path_from_container(docker, &name, "/etc/hosts").await?;
        parse_docker_host_gateway_hosts(&hosts)
    })
    .await
    .map_err(|_| Error::config("Docker host-gateway resolution timed out"))
    .and_then(std::convert::identity);

    // Remove by the unique name even after a timed-out create request.
    let cleanup = tokio::time::timeout(
        HOST_GATEWAY_CLEANUP_TIMEOUT,
        docker.remove_container(
            &name,
            Some(RemoveContainerOptionsBuilder::default().force(true).build()),
        ),
    )
    .await
    .map_err(|_| {
        Error::config(format!(
            "cleanup Docker host-gateway resolver '{name}' timed out"
        ))
    })
    .and_then(|removed| match removed {
        Ok(())
        | Err(BollardError::DockerResponseServerError {
            status_code: 404, ..
        }) => Ok(()),
        Err(error) => Err(Error::config(format!(
            "remove Docker host-gateway resolver '{name}': {error}"
        ))),
    });
    if let Err(error) = &cleanup {
        warn!(container = %name, %error, "Failed to clean up Docker host-gateway resolver");
    }
    let ip = result?;
    cleanup?;
    Ok(ip)
}

fn docker_supervisor_networking(
    config: &DockerDriverRuntimeConfig,
) -> Result<(DockerSupervisorNetworkMode, String), Status> {
    let mode = match config.supervisor_network_mode {
        DockerSupervisorNetworkMode::Auto => DockerSupervisorNetworkMode::Host,
        mode => mode,
    };
    let endpoint = if mode == DockerSupervisorNetworkMode::Bridge
        && !config.supervisor_endpoint_explicit
    {
        config.bridge_default_endpoint.clone().ok_or_else(|| Status::failed_precondition(
            "Docker bridge supervisor cannot reach a Linux gateway bound only to loopback; configure a bridge-reachable gateway bind_address and grpc_endpoint, or use supervisor_network_mode = 'host' when the runtime permits host networking",
        ))?
    } else {
        config.supervisor_grpc_endpoint.clone()
    };
    if mode == DockerSupervisorNetworkMode::Bridge {
        let url = Url::parse(&endpoint).map_err(|error| {
            Status::failed_precondition(format!("invalid Docker supervisor endpoint: {error}"))
        })?;
        if matches!(url.host(), Some(url::Host::Domain(host)) if host.eq_ignore_ascii_case("localhost"))
            || matches!(url.host(), Some(url::Host::Ipv4(ip)) if ip.is_loopback() || ip.is_unspecified())
            || matches!(url.host(), Some(url::Host::Ipv6(ip)) if ip.is_loopback() || ip.is_unspecified())
        {
            return Err(Status::failed_precondition(
                "Docker bridge supervisor grpc_endpoint must be reachable outside the gateway's loopback namespace; use host.docker.internal or a reachable gateway address",
            ));
        }
    }
    Ok((mode, endpoint))
}

pub(crate) fn docker_guest_tls_paths(
    docker_config: &DockerComputeConfig,
) -> CoreResult<Option<DockerGuestTlsPaths>> {
    let tls_flags_provided = docker_config.guest_tls_ca.is_some()
        || docker_config.guest_tls_cert.is_some()
        || docker_config.guest_tls_key.is_some();

    if docker_config.guest_tls_cert.is_some() || docker_config.guest_tls_key.is_some() {
        return Err(Error::config(
            "guest_tls_cert and guest_tls_key are no longer supported; sandboxes authenticate to the gateway with bearer tokens",
        ));
    }

    if !docker_config.grpc_endpoint.starts_with("https://") {
        if tls_flags_provided {
            return Err(Error::config(format!(
                "guest_tls_ca was provided but grpc_endpoint is '{}'; TLS materials require an https:// endpoint",
                docker_config.grpc_endpoint,
            )));
        }
        return Ok(None);
    }

    if docker_config.guest_tls_ca.is_none() {
        return Err(Error::config(
            "docker compute driver requires guest_tls_ca when grpc_endpoint uses https://",
        ));
    }

    let Some(ca) = docker_config.guest_tls_ca.clone() else {
        return Err(Error::config(
            "guest_tls_ca is required when Docker sandbox TLS materials are configured",
        ));
    };
    Ok(Some(DockerGuestTlsPaths {
        ca: canonicalize_existing_file(&ca, "docker TLS CA certificate")?,
    }))
}

fn is_not_found_error(err: &BollardError) -> bool {
    matches!(
        err,
        BollardError::DockerResponseServerError {
            status_code: 404,
            ..
        }
    )
}

fn is_removal_in_progress_error(err: &BollardError) -> bool {
    matches!(
        err,
        BollardError::DockerResponseServerError {
            status_code: 409,
            message,
        } if message.contains("removal of container") && message.contains("is already in progress")
    )
}

fn is_not_modified_error(err: &BollardError) -> bool {
    matches!(
        err,
        BollardError::DockerResponseServerError {
            status_code: 304,
            ..
        }
    )
}

fn create_status_from_docker_error(operation: &str, err: BollardError) -> Status {
    if matches!(
        err,
        BollardError::DockerResponseServerError {
            status_code: 409,
            ..
        }
    ) {
        Status::already_exists("sandbox already exists")
    } else {
        internal_status(operation, err)
    }
}

fn internal_status(operation: &str, err: BollardError) -> Status {
    Status::internal(format!("{operation} failed: {err}"))
}

#[cfg(test)]
mod tests;
