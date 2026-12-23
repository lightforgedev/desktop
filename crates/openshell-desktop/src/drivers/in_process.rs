// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! In-memory `tokio::io::duplex` tonic gRPC transport for compiled-in desktop
//! compute drivers.

use hyper_util::rt::TokioIo;
use openshell_server::{AcquiredRemoteDriverEndpoint, ComputeDriverInstance};
use opentelemetry::propagation::TextMapPropagator as _;
use opentelemetry::trace::TraceContextExt as _;
use opentelemetry_sdk::propagation::TraceContextPropagator;
use tokio::io::DuplexStream;
use tokio_stream::wrappers::UnboundedReceiverStream;
use tonic::service::Routes;
use tonic::transport::{Channel, Endpoint, Server, Uri};
use tower_http::trace::MakeSpan;
use tracing_opentelemetry::OpenTelemetrySpanExt as _;

/// Buffer size for each in-memory duplex connection between the gateway and a
/// compiled-in compute driver.
const IN_PROCESS_DUPLEX_BUFFER_BYTES: usize = 64 * 1024;

struct DropGuard<F: FnOnce()>(Option<F>);

impl<F: FnOnce()> Drop for DropGuard<F> {
    fn drop(&mut self) {
        if let Some(cleanup) = self.0.take() {
            cleanup();
        }
    }
}

/// Serve `routes` on an in-memory `tokio::io::duplex` transport and return a
/// `ComputeDriverInstance` wired to it over the public protobuf gRPC contract.
///
/// The background tonic server intentionally stays callable across the
/// gateway's `shutdown_rx` signal so `cleanup_on_shutdown()` can complete its
/// `StopSandbox` sweep before teardown. It stops when every clone of the
/// returned channel drops (closing `incoming` and the duplex connections) or
/// when the Tokio runtime drops the spawned task on exit; either way
/// `on_shutdown` runs exactly once.
///
/// Must be called from within a Tokio runtime.
pub fn serve_in_process_grpc(
    driver_name: &'static str,
    routes: Routes,
    on_shutdown: impl FnOnce() + Send + 'static,
) -> ComputeDriverInstance {
    let (channel, _server) = spawn_in_process_grpc(driver_name, routes, on_shutdown);
    ComputeDriverInstance::ManagedRemote(AcquiredRemoteDriverEndpoint::unmanaged(
        driver_name,
        channel,
    ))
}

/// Spawn the in-process tonic server and return a lazily connecting channel to
/// it. The first RPC opens the duplex connection.
fn spawn_in_process_grpc(
    driver_name: &'static str,
    routes: Routes,
    on_shutdown: impl FnOnce() + Send + 'static,
) -> (Channel, tokio::task::JoinHandle<()>) {
    let cleanup = DropGuard(Some(on_shutdown));
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<std::io::Result<DuplexStream>>();
    let incoming = UnboundedReceiverStream::new(rx);

    let server = tokio::spawn(async move {
        let _cleanup = cleanup;
        if let Err(error) = Server::builder()
            .layer(
                openshell_otel::compute_driver_rpc_layer()
                    .make_span_with(InProcessComputeDriverRpcSpan),
            )
            .add_routes(routes)
            .serve_with_incoming(incoming)
            .await
        {
            tracing::error!(
                driver = driver_name,
                error = %error,
                "in-process compute driver gRPC server exited with error"
            );
        }
    });

    let channel = Endpoint::from_static("http://in-process.invalid").connect_with_connector_lazy(
        tower::service_fn(move |_: Uri| {
            let tx = tx.clone();
            async move {
                let (client, server) = tokio::io::duplex(IN_PROCESS_DUPLEX_BUFFER_BYTES);
                tx.send(Ok(server)).map_err(|_| {
                    std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "in-process compute driver gRPC server stopped",
                    )
                })?;
                Ok::<_, std::io::Error>(TokioIo::new(client))
            }
        }),
    );

    (channel, server)
}

/// Mirror of [`openshell_otel::ComputeDriverRpcSpan`] emitting server spans
/// under [`openshell_otel::IN_PROCESS_COMPUTE_DRIVER_TARGET`] so in-process
/// tonic RPC server spans are exported under the selected driver's OTLP service
/// name rather than the gateway's.
///
/// TODO(ai-openshell/openshell#6510): replace with
/// `openshell_otel::in_process_compute_driver_rpc_layer()` once available
/// upstream so the `rpc.*` / `otel.*` span schema has a single source of truth.
#[derive(Debug, Clone, Copy)]
struct InProcessComputeDriverRpcSpan;

impl<B> MakeSpan<B> for InProcessComputeDriverRpcSpan {
    fn make_span(&mut self, request: &http::Request<B>) -> tracing::Span {
        let rpc = openshell_otel::compute_driver_rpc_operation(request.uri().path());
        let span = tracing::info_span!(
            target: openshell_otel::IN_PROCESS_COMPUTE_DRIVER_TARGET,
            "driver_rpc",
            otel.name = rpc.map_or("grpc", |rpc| rpc.operation),
            otel.kind = "server",
            otel.status_code = tracing::field::Empty,
            rpc.system.name = "grpc",
            rpc.method = rpc.map_or("_OTHER", |rpc| rpc.operation),
            rpc.response.status_code = tracing::field::Empty,
            error.type = tracing::field::Empty,
        );
        let parent = TraceContextPropagator::new().extract_with_context(
            &opentelemetry::Context::new(),
            &openshell_otel::HeaderMapExtractor::new(request.headers()),
        );
        if parent.span().span_context().is_valid() {
            let _ = span.set_parent(parent);
        }
        span
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Duration;

    use openshell_core::proto::compute::v1::compute_driver_client::ComputeDriverClient;
    use openshell_core::proto::compute::v1::compute_driver_configuration_updates_client::ComputeDriverConfigurationUpdatesClient;
    use openshell_core::proto::compute::v1::compute_driver_configuration_updates_server::{
        ComputeDriverConfigurationUpdates, ComputeDriverConfigurationUpdatesServer,
    };
    use openshell_core::proto::compute::v1::compute_driver_server::{
        ComputeDriver, ComputeDriverServer,
    };
    use openshell_core::proto::compute::v1::{
        AuthenticateSandboxRequest, AuthenticateSandboxResponse, CreateSandboxRequest,
        CreateSandboxResponse, DeleteSandboxRequest, DeleteSandboxResponse, DeleteWorkspaceRequest,
        DeleteWorkspaceResponse, EnsureWorkspaceRequest, EnsureWorkspaceResponse,
        GetCapabilitiesRequest, GetCapabilitiesResponse, GetSandboxRequest, GetSandboxResponse,
        ListSandboxesRequest, ListSandboxesResponse, StartSandboxRequest, StartSandboxResponse,
        StopSandboxRequest, StopSandboxResponse, SuspendSandboxRequest, SuspendSandboxResponse,
        UpdateSandboxConfigurationRequest, UpdateSandboxConfigurationResponse,
        ValidateSandboxCreateRequest, ValidateSandboxCreateResponse, WatchSandboxesEvent,
        WatchSandboxesRequest,
    };
    use opentelemetry::trace::SpanKind;
    use opentelemetry_sdk::trace::{InMemorySpanExporterBuilder, SdkTracerProvider};
    use tonic::{Request, Response, Status};
    use tracing::Instrument as _;
    use tracing_subscriber::layer::SubscriberExt as _;

    #[derive(Clone, Default)]
    struct StubComputeDriver {
        stop_calls: Arc<AtomicUsize>,
    }

    #[tonic::async_trait]
    impl ComputeDriverConfigurationUpdates for StubComputeDriver {
        async fn update_sandbox_configuration(
            &self,
            _request: Request<UpdateSandboxConfigurationRequest>,
        ) -> Result<Response<UpdateSandboxConfigurationResponse>, Status> {
            Ok(Response::new(UpdateSandboxConfigurationResponse::default()))
        }
    }

    #[tonic::async_trait]
    impl ComputeDriver for StubComputeDriver {
        async fn attach_connected_folder(
            &self,
            _request: Request<openshell_core::proto::compute::v1::AttachConnectedFolderRequest>,
        ) -> Result<
            Response<openshell_core::proto::compute::v1::AttachConnectedFolderResponse>,
            Status,
        > {
            Err(Status::unimplemented(
                "test stub does not support connected folders",
            ))
        }

        async fn detach_connected_folder(
            &self,
            _request: Request<openshell_core::proto::compute::v1::DetachConnectedFolderRequest>,
        ) -> Result<
            Response<openshell_core::proto::compute::v1::DetachConnectedFolderResponse>,
            Status,
        > {
            Err(Status::unimplemented(
                "test stub does not support connected folders",
            ))
        }
        type WatchSandboxesStream = tokio_stream::Empty<Result<WatchSandboxesEvent, Status>>;

        async fn authenticate_sandbox(
            &self,
            _request: Request<AuthenticateSandboxRequest>,
        ) -> Result<Response<AuthenticateSandboxResponse>, Status> {
            Err(Status::unimplemented("unused in test"))
        }

        async fn get_capabilities(
            &self,
            _request: Request<GetCapabilitiesRequest>,
        ) -> Result<Response<GetCapabilitiesResponse>, Status> {
            Ok(Response::new(GetCapabilitiesResponse::default()))
        }

        async fn validate_sandbox_create(
            &self,
            request: Request<ValidateSandboxCreateRequest>,
        ) -> Result<Response<ValidateSandboxCreateResponse>, Status> {
            if request.into_inner().sandbox.is_none() {
                return Err(Status::invalid_argument("sandbox is required"));
            }
            Ok(Response::new(ValidateSandboxCreateResponse::default()))
        }

        async fn create_sandbox(
            &self,
            _request: Request<CreateSandboxRequest>,
        ) -> Result<Response<CreateSandboxResponse>, Status> {
            let backend = tracing::info_span!(
                target: "openshell_driver_test::compute",
                "driver.operation"
            );
            drop(backend.enter());
            drop(backend);
            Ok(Response::new(CreateSandboxResponse::default()))
        }

        async fn get_sandbox(
            &self,
            _request: Request<GetSandboxRequest>,
        ) -> Result<Response<GetSandboxResponse>, Status> {
            Err(Status::unimplemented("unused in test"))
        }

        async fn list_sandboxes(
            &self,
            _request: Request<ListSandboxesRequest>,
        ) -> Result<Response<ListSandboxesResponse>, Status> {
            Err(Status::unimplemented("unused in test"))
        }

        async fn stop_sandbox(
            &self,
            _request: Request<StopSandboxRequest>,
        ) -> Result<Response<StopSandboxResponse>, Status> {
            self.stop_calls.fetch_add(1, Ordering::SeqCst);
            Ok(Response::new(StopSandboxResponse::default()))
        }

        async fn start_sandbox(
            &self,
            _request: Request<StartSandboxRequest>,
        ) -> Result<Response<StartSandboxResponse>, Status> {
            Err(Status::unimplemented("unused in test"))
        }

        async fn suspend_sandbox(
            &self,
            _request: Request<SuspendSandboxRequest>,
        ) -> Result<Response<SuspendSandboxResponse>, Status> {
            Err(Status::unimplemented("unused in test"))
        }

        async fn delete_sandbox(
            &self,
            _request: Request<DeleteSandboxRequest>,
        ) -> Result<Response<DeleteSandboxResponse>, Status> {
            Err(Status::unimplemented("unused in test"))
        }

        async fn watch_sandboxes(
            &self,
            _request: Request<WatchSandboxesRequest>,
        ) -> Result<Response<Self::WatchSandboxesStream>, Status> {
            Err(Status::unimplemented("unused in test"))
        }

        async fn ensure_workspace(
            &self,
            _request: Request<EnsureWorkspaceRequest>,
        ) -> Result<Response<EnsureWorkspaceResponse>, Status> {
            Err(Status::unimplemented("unused in test"))
        }

        async fn delete_workspace(
            &self,
            _request: Request<DeleteWorkspaceRequest>,
        ) -> Result<Response<DeleteWorkspaceResponse>, Status> {
            Err(Status::unimplemented("unused in test"))
        }
    }

    #[tokio::test]
    async fn in_process_grpc_round_trips_proto_rpcs_and_cleans_up_after_release() {
        let cleaned_up = Arc::new(AtomicBool::new(false));
        let cleaned_up_flag = Arc::clone(&cleaned_up);
        let stub = StubComputeDriver::default();
        let stop_calls = Arc::clone(&stub.stop_calls);
        let routes = Routes::new(ComputeDriverServer::new(stub.clone()))
            .add_service(ComputeDriverConfigurationUpdatesServer::new(stub));

        let (channel, server) = spawn_in_process_grpc("stub", routes, move || {
            cleaned_up_flag.store(true, Ordering::SeqCst);
        });

        let mut compute = ComputeDriverClient::new(channel.clone());
        compute
            .get_capabilities(GetCapabilitiesRequest::default())
            .await
            .expect("ComputeDriver RPC succeeds over in-process duplex channel");

        let mut updates = ComputeDriverConfigurationUpdatesClient::new(channel);
        updates
            .update_sandbox_configuration(UpdateSandboxConfigurationRequest::default())
            .await
            .expect(
                "ComputeDriverConfigurationUpdates RPC succeeds over in-process duplex channel",
            );

        // The server outlives the gateway's `shutdown_rx` signal by design so
        // `cleanup_on_shutdown()` can complete its `StopSandbox` sweep before
        // the transport is released.
        compute
            .stop_sandbox(StopSandboxRequest::default())
            .await
            .expect("StopSandbox sweep RPC reaches the in-process driver");
        assert_eq!(stop_calls.load(Ordering::SeqCst), 1);
        assert!(
            !cleaned_up.load(Ordering::SeqCst),
            "cleanup must remain deferred while clients are connected"
        );

        drop(compute);
        drop(updates);
        tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("in-process server stops promptly after transport release")
            .expect("in-process server task exits cleanly");
        assert!(
            cleaned_up.load(Ordering::SeqCst),
            "shutdown cleanup should run once the transport is released"
        );
    }

    #[tokio::test]
    async fn in_process_grpc_runs_cleanup_when_server_task_is_dropped() {
        let cleaned_up = Arc::new(AtomicBool::new(false));
        let cleaned_up_flag = Arc::clone(&cleaned_up);
        let routes = Routes::new(ComputeDriverServer::new(StubComputeDriver::default()));

        let (channel, server) = spawn_in_process_grpc("stub", routes, move || {
            cleaned_up_flag.store(true, Ordering::SeqCst);
        });

        let mut compute = ComputeDriverClient::new(channel);
        compute
            .get_capabilities(GetCapabilitiesRequest::default())
            .await
            .expect("initial RPC opens HTTP/2 duplex connection");

        // Mirror Tokio runtime teardown dropping the spawned server task even
        // while a client handle remains live.
        server.abort();
        let _ = server.await;
        assert!(
            cleaned_up.load(Ordering::SeqCst),
            "drop guard should run cleanup when the server task is dropped"
        );
        drop(compute);
    }

    #[tokio::test]
    async fn in_process_grpc_runs_cleanup_when_channel_drops_before_first_rpc() {
        let cleaned_up = Arc::new(AtomicBool::new(false));
        let cleaned_up_flag = Arc::clone(&cleaned_up);
        let routes = Routes::new(ComputeDriverServer::new(StubComputeDriver::default()));

        // The channel connects lazily, so a driver that is built and then
        // discarded (for example when gateway startup fails) never opens a
        // duplex connection. Dropping it must still stop the server.
        let (channel, server) = spawn_in_process_grpc("stub", routes, move || {
            cleaned_up_flag.store(true, Ordering::SeqCst);
        });
        drop(channel);
        tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("in-process server stops promptly when the unused channel drops")
            .expect("in-process server task exits cleanly");
        assert!(
            cleaned_up.load(Ordering::SeqCst),
            "shutdown cleanup should run when the channel drops before any RPC"
        );
    }

    #[tokio::test]
    async fn in_process_grpc_preserves_driver_rpc_server_boundary_and_trace_context() {
        const DRIVER_TRACING: openshell_otel::ComputeDriverTracing =
            openshell_otel::ComputeDriverTracing::new(
                "openshell-driver-test",
                "openshell_driver_test",
            );

        let _tracing_lock = openshell_otel_test_support::tracing_test_lock().await;
        let gateway_exporter = InMemorySpanExporterBuilder::new().build();
        let gateway_provider = SdkTracerProvider::builder()
            .with_simple_exporter(gateway_exporter.clone())
            .build();
        let driver_exporter = InMemorySpanExporterBuilder::new().build();
        let driver_provider = SdkTracerProvider::builder()
            .with_simple_exporter(driver_exporter.clone())
            .build();
        let dispatch = tracing::Dispatch::new(
            tracing_subscriber::registry()
                .with(openshell_otel::layer_excluding_target_prefixes(
                    &gateway_provider,
                    "openshell-gateway",
                    DRIVER_TRACING.in_process_targets(),
                ))
                .with(DRIVER_TRACING.in_process_layer(&driver_provider)),
        );
        let _dispatch = tracing::dispatcher::set_default(&dispatch);

        let routes = Routes::new(ComputeDriverServer::new(StubComputeDriver::default()));
        let (channel, server) = spawn_in_process_grpc("test", routes, || {});

        let mut client =
            ComputeDriverClient::with_interceptor(channel, openshell_otel::TraceContextInterceptor);

        let create_client_span = tracing::info_span!(
            target: "openshell_server::compute",
            "driver",
            otel.name = "openshell.compute.v1.ComputeDriver/CreateSandbox",
            otel.kind = "client"
        );
        async {
            client
                .create_sandbox(CreateSandboxRequest::default())
                .await
                .expect("CreateSandbox RPC succeeds");

            let unrelated = tracing::info_span!(
                target: "openshell_driver_other::compute",
                "other.operation"
            );
            drop(unrelated.enter());
            drop(unrelated);
        }
        .instrument(create_client_span)
        .await;

        let validate_client_span = tracing::info_span!(
            target: "openshell_server::compute",
            "driver",
            otel.name = "openshell.compute.v1.ComputeDriver/ValidateSandboxCreate",
            otel.kind = "client"
        );
        client
            .validate_sandbox_create(ValidateSandboxCreateRequest { sandbox: None })
            .instrument(validate_client_span)
            .await
            .expect_err("missing sandbox should fail");

        drop(client);
        tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("in-process server stops before flushing spans")
            .expect("in-process server task exits cleanly");

        gateway_provider.force_flush().expect("flush gateway");
        driver_provider.force_flush().expect("flush driver");

        let gateway_spans = gateway_exporter
            .get_finished_spans()
            .expect("gateway spans");
        let driver_spans = driver_exporter.get_finished_spans().expect("driver spans");

        let client_span = gateway_spans
            .iter()
            .find(|span| {
                span.name == "openshell.compute.v1.ComputeDriver/CreateSandbox"
                    && span.span_kind == SpanKind::Client
            })
            .expect("gateway exporter should contain CreateSandbox client span");
        assert!(
            !gateway_spans
                .iter()
                .any(|span| span.span_kind == SpanKind::Server),
            "gateway exporter must not receive the driver server span"
        );

        let server_span = driver_spans
            .iter()
            .find(|span| {
                span.name == "openshell.compute.v1.ComputeDriver/CreateSandbox"
                    && span.span_kind == SpanKind::Server
            })
            .expect("driver exporter should contain CreateSandbox server span");
        assert_eq!(
            server_span.span_context.trace_id(),
            client_span.span_context.trace_id(),
            "client and server spans must share the same trace ID"
        );
        assert_eq!(
            server_span.parent_span_id,
            client_span.span_context.span_id(),
            "driver server span must be parented to the gateway client span"
        );
        assert!(server_span.attributes.iter().any(|attr| {
            attr.key.as_str() == "rpc.method"
                && attr.value.to_string() == "openshell.compute.v1.ComputeDriver/CreateSandbox"
        }));
        assert!(
            server_span
                .attributes
                .iter()
                .all(|attr| attr.key.as_str() != "rpc.service"),
            "RPC semantic conventions integrate the service into rpc.method"
        );
        assert!(server_span.attributes.iter().any(|attr| {
            attr.key.as_str() == "rpc.response.status_code" && attr.value.to_string() == "OK"
        }));

        assert!(
            gateway_spans
                .iter()
                .any(|span| span.name == "other.operation"),
            "unrelated driver targets must remain gateway spans"
        );
        assert!(
            driver_spans
                .iter()
                .all(|span| span.name != "other.operation"),
            "the selected driver provider must not claim unrelated driver spans"
        );
        assert!(
            gateway_spans
                .iter()
                .all(|span| span.name != "driver.operation"),
            "the gateway provider must not claim the selected driver's backend spans"
        );
        assert!(
            driver_spans
                .iter()
                .any(|span| span.name == "driver.operation"),
            "the selected driver provider must export backend spans from the selected driver"
        );

        let failed = driver_spans
            .iter()
            .find(|span| {
                span.name == "openshell.compute.v1.ComputeDriver/ValidateSandboxCreate"
                    && span.span_kind == SpanKind::Server
            })
            .expect("driver exporter should contain failed ValidateSandboxCreate server span");
        assert!(matches!(
            failed.status,
            opentelemetry::trace::Status::Error { .. }
        ));
        assert!(failed.attributes.iter().any(|attr| {
            attr.key.as_str() == "rpc.response.status_code"
                && attr.value.to_string() == "INVALID_ARGUMENT"
        }));

        gateway_provider.shutdown().expect("shutdown gateway");
        driver_provider.shutdown().expect("shutdown driver");
    }
}
