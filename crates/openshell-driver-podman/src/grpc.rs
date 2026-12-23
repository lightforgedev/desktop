// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::result_large_err)] // gRPC handlers return Result<_, tonic::Status>

use futures::{Stream, StreamExt};
use openshell_core::proto::compute::v1::{
    CreateSandboxRequest, CreateSandboxResponse, DeleteSandboxRequest, DeleteSandboxResponse,
    DeleteWorkspaceRequest, DeleteWorkspaceResponse, EnsureWorkspaceRequest,
    EnsureWorkspaceResponse, GetCapabilitiesRequest, GetCapabilitiesResponse, GetSandboxRequest,
    GetSandboxResponse, ListSandboxesRequest, ListSandboxesResponse, StartSandboxRequest,
    StartSandboxResponse, StopSandboxRequest, StopSandboxResponse, SuspendSandboxRequest,
    SuspendSandboxResponse, ValidateSandboxCreateRequest, ValidateSandboxCreateResponse,
    WatchSandboxesEvent, WatchSandboxesRequest, compute_driver_server::ComputeDriver,
};
use std::pin::Pin;
use tonic::{Request, Response, Status};

use crate::PodmanComputeDriver;

type ComputeDriverWatchStream =
    Pin<Box<dyn Stream<Item = Result<WatchSandboxesEvent, Status>> + Send + 'static>>;

#[tonic::async_trait]
impl openshell_core::compute::ComputeDriver for PodmanComputeDriver {}

#[tonic::async_trait]
impl ComputeDriver for PodmanComputeDriver {
    async fn attach_connected_folder(
        &self,
        _request: Request<openshell_core::proto::compute::v1::AttachConnectedFolderRequest>,
    ) -> Result<Response<openshell_core::proto::compute::v1::AttachConnectedFolderResponse>, Status>
    {
        Err(Status::unimplemented(
            "Podman does not support connected folders",
        ))
    }

    async fn detach_connected_folder(
        &self,
        _request: Request<openshell_core::proto::compute::v1::DetachConnectedFolderRequest>,
    ) -> Result<Response<openshell_core::proto::compute::v1::DetachConnectedFolderResponse>, Status>
    {
        Err(Status::unimplemented(
            "Podman does not support connected folders",
        ))
    }
    async fn authenticate_sandbox(
        &self,
        _request: Request<openshell_core::proto::compute::v1::AuthenticateSandboxRequest>,
    ) -> Result<Response<openshell_core::proto::compute::v1::AuthenticateSandboxResponse>, Status>
    {
        Err(Status::unimplemented(
            "podman does not authenticate sandbox credentials",
        ))
    }

    async fn get_capabilities(
        &self,
        request: Request<GetCapabilitiesRequest>,
    ) -> Result<Response<GetCapabilitiesResponse>, Status> {
        let capabilities = self.capabilities().map_err(Status::from)?;
        openshell_core::extension_protocol::validate_gateway_metadata(
            openshell_core::extension_protocol::ExtensionFamily::Compute,
            "podman",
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
        self.validate_sandbox_create(&sandbox)
            .await
            .map_err(Status::from)?;
        Ok(Response::new(ValidateSandboxCreateResponse {}))
    }

    async fn get_sandbox(
        &self,
        request: Request<GetSandboxRequest>,
    ) -> Result<Response<GetSandboxResponse>, Status> {
        let request = request.into_inner();
        if request.sandbox_id.is_empty() {
            return Err(Status::invalid_argument("sandbox_id is required"));
        }
        let sandbox = self
            .get_sandbox(&request.sandbox_id)
            .await
            .map_err(Status::from)?
            .ok_or_else(|| Status::not_found("sandbox not found"))?;
        Ok(Response::new(GetSandboxResponse {
            sandbox: Some(sandbox),
        }))
    }

    async fn list_sandboxes(
        &self,
        _request: Request<ListSandboxesRequest>,
    ) -> Result<Response<ListSandboxesResponse>, Status> {
        let sandboxes = self.list_sandboxes().await.map_err(Status::from)?;
        Ok(Response::new(ListSandboxesResponse { sandboxes }))
    }

    async fn create_sandbox(
        &self,
        request: Request<CreateSandboxRequest>,
    ) -> Result<Response<CreateSandboxResponse>, Status> {
        let sandbox = request
            .into_inner()
            .sandbox
            .ok_or_else(|| Status::invalid_argument("sandbox is required"))?;
        Box::pin(self.create_sandbox(&sandbox))
            .await
            .map_err(Status::from)?;
        Ok(Response::new(CreateSandboxResponse::default()))
    }

    async fn suspend_sandbox(
        &self,
        _request: Request<SuspendSandboxRequest>,
    ) -> Result<Response<SuspendSandboxResponse>, Status> {
        Err(Status::unimplemented(
            "the Podman compute driver does not support sandbox suspend",
        ))
    }

    async fn stop_sandbox(
        &self,
        request: Request<StopSandboxRequest>,
    ) -> Result<Response<StopSandboxResponse>, Status> {
        let request = request.into_inner();
        if request.sandbox_id.is_empty() {
            return Err(Status::invalid_argument("sandbox_id is required"));
        }
        self.stop_sandbox(&request.sandbox_id)
            .await
            .map_err(Status::from)?;
        Ok(Response::new(StopSandboxResponse {}))
    }

    async fn start_sandbox(
        &self,
        request: Request<StartSandboxRequest>,
    ) -> Result<Response<StartSandboxResponse>, Status> {
        let request = request.into_inner();
        if request.sandbox_id.is_empty() {
            return Err(Status::invalid_argument("sandbox_id is required"));
        }
        Box::pin(self.start_sandbox(
            &request.sandbox_id,
            &request.generation_id,
            &request.launch_authentication,
            request.sandbox.as_ref(),
        ))
        .await
        .map_err(Status::from)?;
        Ok(Response::new(StartSandboxResponse::default()))
    }

    async fn delete_sandbox(
        &self,
        request: Request<DeleteSandboxRequest>,
    ) -> Result<Response<DeleteSandboxResponse>, Status> {
        let request = request.into_inner();
        if request.sandbox_id.is_empty() {
            return Err(Status::invalid_argument("sandbox_id is required"));
        }
        let deleted = self
            .delete_sandbox(&request.sandbox_id)
            .await
            .map_err(Status::from)?;
        Ok(Response::new(DeleteSandboxResponse { deleted }))
    }

    type WatchSandboxesStream = ComputeDriverWatchStream;

    async fn watch_sandboxes(
        &self,
        _request: Request<WatchSandboxesRequest>,
    ) -> Result<Response<Self::WatchSandboxesStream>, Status> {
        let stream = self.watch_sandboxes().await.map_err(Status::from)?;
        let stream = stream.map(|item| item.map_err(|err| Status::internal(err.to_string())));
        Ok(Response::new(Box::pin(stream)))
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::PodmanComputeConfig;
    use crate::container;
    use crate::test_utils::{StubResponse, spawn_podman_stub, unique_socket_path};
    use hyper::StatusCode;
    use openshell_core::ComputeDriverError;
    use std::path::PathBuf;

    type TestDriverClient =
        openshell_core::proto::compute::v1::compute_driver_client::ComputeDriverClient<
            tonic::transport::Channel,
        >;

    fn request_with_traceparent<T>(message: T) -> Request<T> {
        let mut request = Request::new(message);
        request.metadata_mut().insert(
            "traceparent",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
                .parse()
                .unwrap(),
        );
        request
    }

    async fn standalone_traced_client() -> (
        TestDriverClient,
        tokio::sync::oneshot::Sender<()>,
        tokio::task::JoinHandle<Result<(), tonic::transport::Error>>,
    ) {
        use openshell_core::proto::compute::v1::compute_driver_server::ComputeDriverServer;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (shutdown, shutdown_rx) = tokio::sync::oneshot::channel();
        let driver = PodmanComputeDriver::for_tests(PodmanComputeConfig::default());
        let server = tokio::spawn(async move {
            tonic::transport::Server::builder()
                .layer(openshell_otel::compute_driver_rpc_layer())
                .add_service(ComputeDriverServer::new(driver))
                .serve_with_incoming_shutdown(
                    tokio_stream::wrappers::TcpListenerStream::new(listener),
                    async {
                        let _ = shutdown_rx.await;
                    },
                )
                .await
        });
        let client = TestDriverClient::connect(format!("http://{address}"))
            .await
            .unwrap();
        (client, shutdown, server)
    }

    #[test]
    fn precondition_driver_errors_map_to_failed_precondition_status() {
        let status: Status =
            ComputeDriverError::Precondition("sandbox container is not running".to_string()).into();

        assert_eq!(status.code(), tonic::Code::FailedPrecondition);
        assert_eq!(status.message(), "sandbox container is not running");
    }

    #[test]
    fn already_exists_driver_errors_map_to_already_exists_status() {
        let status: Status = ComputeDriverError::AlreadyExists.into();
        assert_eq!(status.code(), tonic::Code::AlreadyExists);
    }

    #[test]
    fn not_found_driver_errors_map_to_not_found_status() {
        let status: Status = ComputeDriverError::NotFound.into();
        assert_eq!(status.code(), tonic::Code::NotFound);
    }

    #[tokio::test]
    async fn standalone_rpc_layer_propagates_context_and_records_errors() {
        use opentelemetry_sdk::trace::{InMemorySpanExporterBuilder, SdkTracerProvider};
        use tracing_subscriber::layer::SubscriberExt as _;

        let _tracing_lock = openshell_otel_test_support::tracing_test_lock().await;
        let exporter = InMemorySpanExporterBuilder::new().build();
        let provider = SdkTracerProvider::builder()
            .with_simple_exporter(exporter.clone())
            .build();
        let dispatch = tracing::Dispatch::new(
            tracing_subscriber::registry().with(crate::otel_tracing::TRACING.layer(&provider)),
        );
        let _dispatch = tracing::dispatcher::set_default(&dispatch);
        let (mut client, shutdown, server) = standalone_traced_client().await;

        client
            .get_capabilities(request_with_traceparent(GetCapabilitiesRequest {
                gateway: Some(openshell_core::extension_protocol::gateway_metadata(
                    openshell_core::extension_protocol::ExtensionFamily::Compute,
                )),
            }))
            .await
            .expect("capabilities should succeed");
        client
            .validate_sandbox_create(request_with_traceparent(ValidateSandboxCreateRequest {
                sandbox: None,
            }))
            .await
            .expect_err("missing sandbox should fail");
        drop(client);
        shutdown.send(()).unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(5), server)
            .await
            .expect("standalone test server should stop")
            .expect("standalone test server should not panic")
            .expect("standalone test server should stop cleanly");
        provider.force_flush().unwrap();

        let spans = exporter.get_finished_spans().unwrap();
        let capabilities = spans
            .iter()
            .filter(|span| span.name == "openshell.compute.v1.ComputeDriver/GetCapabilities")
            .collect::<Vec<_>>();
        assert_eq!(capabilities.len(), 1, "exactly one RPC span is expected");
        assert_eq!(
            capabilities[0].span_context.trace_id().to_string(),
            "4bf92f3577b34da6a3ce929d0e0e4736"
        );
        assert_eq!(
            capabilities[0].parent_span_id.to_string(),
            "00f067aa0ba902b7"
        );
        assert_eq!(
            capabilities[0].span_kind,
            opentelemetry::trace::SpanKind::Server
        );
        assert!(capabilities[0].attributes.iter().any(|attribute| {
            attribute.key.as_str() == "rpc.response.status_code"
                && attribute.value.to_string() == "OK"
        }));

        let failed = spans
            .iter()
            .find(|span| span.name == "openshell.compute.v1.ComputeDriver/ValidateSandboxCreate")
            .expect("failed RPC span should be exported");
        assert!(matches!(
            failed.status,
            opentelemetry::trace::Status::Error { .. }
        ));
        assert!(failed.attributes.iter().any(|attribute| {
            attribute.key.as_str() == "rpc.response.status_code"
                && attribute.value.to_string() == "INVALID_ARGUMENT"
        }));
        provider.shutdown().unwrap();
    }

    fn test_driver(socket_path: PathBuf) -> PodmanComputeDriver {
        let config = PodmanComputeConfig {
            socket_path: Some(socket_path),
            stop_timeout_secs: 10,
            ..PodmanComputeConfig::default()
        };
        PodmanComputeDriver::for_tests(config)
    }

    fn api_path(path: &str) -> String {
        format!("/v5.0.0{path}")
    }

    #[tokio::test]
    async fn delete_sandbox_rejects_missing_sandbox_id() {
        let driver = test_driver(unique_socket_path("missing-id"));

        let err = ComputeDriver::delete_sandbox(
            &driver,
            Request::new(DeleteSandboxRequest {
                sandbox_id: String::new(),
                name: "demo".to_string(),
            }),
        )
        .await
        .expect_err("missing sandbox_id should fail");

        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert_eq!(err.message(), "sandbox_id is required");
    }

    #[tokio::test]
    async fn delete_sandbox_forwards_request_sandbox_id_to_driver_cleanup() {
        let sandbox_id = "sandbox-abc";
        let volume_name = container::volume_name(sandbox_id);
        let (socket_path, request_log, handle) = spawn_podman_stub(
            "forward-id",
            vec![
                StubResponse::new(StatusCode::NOT_FOUND, ""), // companion
                StubResponse::new(StatusCode::NOT_FOUND, ""), // channel
                // list_containers returns empty (container already gone)
                StubResponse::new(StatusCode::OK, "[]"),
                StubResponse::new(StatusCode::NOT_FOUND, ""), // control volume
                StubResponse::new(
                    StatusCode::OK,
                    serde_json::json!({
                        "Name": volume_name, "Labels": {container::LABEL_SANDBOX_ID: sandbox_id}
                    })
                    .to_string(),
                ),
                // remove_volume
                StubResponse::new(StatusCode::NO_CONTENT, ""),
            ],
        );
        let driver = test_driver(socket_path.clone());

        let response = ComputeDriver::delete_sandbox(
            &driver,
            Request::new(DeleteSandboxRequest {
                sandbox_id: sandbox_id.to_string(),
                name: "demo".to_string(),
            }),
        )
        .await
        .expect("delete should succeed")
        .into_inner();

        assert!(
            !response.deleted,
            "already-removed containers should still report deleted=false"
        );
        handle.await.expect("stub task should finish");
        let requests = request_log
            .lock()
            .expect("request log lock should not be poisoned")
            .clone();
        assert!(requests.contains(&format!(
            "DELETE {}",
            api_path(&format!("/libpod/volumes/{volume_name}"))
        )));
        let _ = std::fs::remove_file(socket_path);
    }
}
