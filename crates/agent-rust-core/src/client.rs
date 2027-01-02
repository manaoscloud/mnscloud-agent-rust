use crate::{
    config::AgentConfig, identity::StoredIdentity, CompleteRequest, FailRequest, HeartbeatRequest,
    JobLeaseResponse, ProgressRequest,
};
use futures_util::Stream;
use reqwest::{
    header::{HeaderMap, HeaderValue, AUTHORIZATION},
    Client, StatusCode,
};
use serde::{de::DeserializeOwned, Serialize};
use std::{io, time::Duration};

pub const JSON_RESPONSE_LIMIT: usize = 4 * 1024 * 1024;
pub const IMPLEMENTATION_HEADER: &str = "x-mnscloud-agent-implementation";

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("request failed: {0}")]
    Request(#[from] reqwest::Error),
    #[error("response body exceeded {0} bytes")]
    BodyTooLarge(usize),
    #[error("HTTP {status}: {message}")]
    Http { status: StatusCode, message: String },
    #[error("invalid response: {0}")]
    Decode(#[from] serde_json::Error),
}

impl ClientError {
    pub fn is_implementation_fenced(&self) -> bool {
        matches!(
            self,
            Self::Http { status, message }
                if *status == StatusCode::CONFLICT
                    && message.contains("AGENT_IMPLEMENTATION_FENCED")
        )
    }
}

#[derive(Clone)]
pub struct ProtocolClient {
    client: Client,
    base: String,
    timeout: Duration,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MigrationStatus {
    pub agent_uuid: String,
    pub implementation: String,
    pub migration_state: String,
    pub migration_uuid: Option<String>,
    pub migration_source: Option<String>,
    pub migration_target: Option<String>,
    pub draining: bool,
    pub implementation_fenced: bool,
    pub last_heartbeat_at: Option<String>,
    pub in_flight_count: u64,
}

impl ProtocolClient {
    pub fn new(config: &AgentConfig) -> Result<Self, ClientError> {
        // ring keeps the static musl build free of C/cmake toolchains (aws-lc-rs). rustls deprecates
        // it only because it lacks post-quantum key exchange; revisit when ring gains ML-KEM.
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let mut builder = Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_millis(config.request_timeout_ms));
        if let Some(proxy) = &config.proxy {
            builder = builder.proxy(reqwest::Proxy::all(proxy)?);
        }
        let configured_base = config.api_base.trim_end_matches('/');
        let base = configured_base
            .strip_suffix("/api/v1")
            .unwrap_or(configured_base)
            .to_owned();
        Ok(Self {
            client: builder.build()?,
            base,
            timeout: Duration::from_millis(config.request_timeout_ms),
        })
    }
    fn headers(identity: Option<&StoredIdentity>) -> HeaderMap {
        let mut headers = HeaderMap::new();
        if let Some(identity) = identity {
            if let Ok(value) = HeaderValue::from_str(&identity.agent_uuid) {
                headers.insert("x-mnscloud-agent-uuid", value);
            }
            if let Ok(value) = HeaderValue::from_str(&format!("Bearer {}", identity.agent_token)) {
                headers.insert(AUTHORIZATION, value);
            }
            headers.insert(IMPLEMENTATION_HEADER, HeaderValue::from_static("rust"));
        }
        headers
    }

    #[cfg(test)]
    pub(crate) fn headers_for_test(identity: Option<&StoredIdentity>) -> HeaderMap {
        Self::headers(identity)
    }
    async fn post<T: Serialize, R: DeserializeOwned>(
        &self,
        path: &str,
        body: &T,
        identity: Option<&StoredIdentity>,
    ) -> Result<R, ClientError> {
        let mut response = self
            .client
            .post(format!("{}/api/v1{}", self.base, path))
            .headers(Self::headers(identity))
            .json(body)
            .timeout(self.timeout)
            .send()
            .await?;
        if response
            .content_length()
            .is_some_and(|length| length as usize > JSON_RESPONSE_LIMIT)
        {
            return Err(ClientError::BodyTooLarge(JSON_RESPONSE_LIMIT));
        }
        let status = response.status();
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            if bytes.len() + chunk.len() > JSON_RESPONSE_LIMIT {
                return Err(ClientError::BodyTooLarge(JSON_RESPONSE_LIMIT));
            }
            bytes.extend_from_slice(&chunk);
        }
        if !status.is_success() {
            let message = String::from_utf8_lossy(&bytes).chars().take(500).collect();
            return Err(ClientError::Http { status, message });
        }
        Ok(serde_json::from_slice(&bytes)?)
    }
    async fn request<R: DeserializeOwned>(
        &self,
        method: reqwest::Method,
        path: &str,
        identity: Option<&StoredIdentity>,
    ) -> Result<R, ClientError> {
        let response = self
            .client
            .request(method, format!("{}/api/v1{}", self.base, path))
            .headers(Self::headers(identity))
            .timeout(self.timeout)
            .send()
            .await?;
        let status = response.status();
        let bytes = response.bytes().await?.to_vec();
        if bytes.len() > JSON_RESPONSE_LIMIT {
            return Err(ClientError::BodyTooLarge(JSON_RESPONSE_LIMIT));
        }
        if !status.is_success() {
            return Err(ClientError::Http {
                status,
                message: String::from_utf8_lossy(&bytes).chars().take(500).collect(),
            });
        }
        Ok(serde_json::from_slice(&bytes)?)
    }
    async fn get<R: DeserializeOwned>(
        &self,
        path: &str,
        identity: Option<&StoredIdentity>,
    ) -> Result<R, ClientError> {
        self.request(reqwest::Method::GET, path, identity).await
    }
    async fn delete<R: DeserializeOwned>(
        &self,
        path: &str,
        identity: Option<&StoredIdentity>,
    ) -> Result<R, ClientError> {
        self.request(reqwest::Method::DELETE, path, identity).await
    }
    pub async fn enroll(&self, body: &serde_json::Value) -> Result<serde_json::Value, ClientError> {
        self.post("/agent/enroll", body, None).await
    }
    pub async fn heartbeat(
        &self,
        body: &HeartbeatRequest,
        identity: &StoredIdentity,
    ) -> Result<serde_json::Value, ClientError> {
        let mut body = body.clone();
        body.implementation = Some("rust".to_owned());
        self.post("/agent/heartbeat", &body, Some(identity)).await
    }

    async fn migration_post(
        &self,
        path: &str,
        body: serde_json::Value,
        identity: &StoredIdentity,
    ) -> Result<MigrationStatus, ClientError> {
        let response: serde_json::Value = self.post(path, &body, Some(identity)).await?;
        serde_json::from_value(
            response
                .get("data")
                .cloned()
                .unwrap_or(response),
        )
        .map_err(ClientError::Decode)
    }

    pub async fn migration_drain(
        &self,
        target_implementation: &str,
        identity: &StoredIdentity,
    ) -> Result<MigrationStatus, ClientError> {
        self.migration_post(
            "/agent/migration/drain",
            serde_json::json!({"targetImplementation": target_implementation}),
            identity,
        )
        .await
    }

    pub async fn migration_status(
        &self,
        identity: &StoredIdentity,
    ) -> Result<MigrationStatus, ClientError> {
        let response: serde_json::Value = self.get("/agent/migration/status", Some(identity)).await?;
        serde_json::from_value(
            response
                .get("data")
                .cloned()
                .unwrap_or(response),
        )
        .map_err(ClientError::Decode)
    }

    pub async fn migration_activate(
        &self,
        migration_uuid: &str,
        expected_implementation: &str,
        identity: &StoredIdentity,
    ) -> Result<MigrationStatus, ClientError> {
        self.migration_post(
            "/agent/migration/activate",
            serde_json::json!({
                "migrationUUID": migration_uuid,
                "expectedImplementation": expected_implementation
            }),
            identity,
        )
        .await
    }

    pub async fn migration_revert(
        &self,
        migration_uuid: &str,
        identity: &StoredIdentity,
    ) -> Result<MigrationStatus, ClientError> {
        self.migration_post(
            "/agent/migration/revert",
            serde_json::json!({"migrationUUID": migration_uuid}),
            identity,
        )
        .await
    }

    pub async fn migration_finish(
        &self,
        migration_uuid: &str,
        implementation: &str,
        identity: &StoredIdentity,
    ) -> Result<MigrationStatus, ClientError> {
        self.migration_post(
            "/agent/migration/finish",
            serde_json::json!({"migrationUUID": migration_uuid, "implementation": implementation}),
            identity,
        )
        .await
    }
    pub async fn inventory(
        &self,
        body: &serde_json::Value,
        identity: &StoredIdentity,
    ) -> Result<serde_json::Value, ClientError> {
        self.post("/agent/inventory", body, Some(identity)).await
    }
    pub async fn lease(&self, identity: &StoredIdentity) -> Result<JobLeaseResponse, ClientError> {
        self.post(
            "/agent/jobs/lease",
            &serde_json::json!({"limit": 1, "waitSeconds": 20}),
            Some(identity),
        )
        .await
    }
    pub async fn network_device_material(
        &self,
        job_uuid: &str,
        identity: &StoredIdentity,
    ) -> Result<serde_json::Value, ClientError> {
        self.post(
            &format!("/agent/cyber-security/network-devices/{job_uuid}/material"),
            &serde_json::json!({}),
            Some(identity),
        )
        .await
    }
    pub async fn database_principal_material(
        &self,
        job_uuid: &str,
        lease_uuid: &str,
        identity: &StoredIdentity,
    ) -> Result<serde_json::Value, ClientError> {
        self.post(
            &format!("/agent/database-principals/{job_uuid}/material"),
            &serde_json::json!({"leaseUUID": lease_uuid}),
            Some(identity),
        )
        .await
    }
    pub async fn database_principal_result(
        &self,
        job_uuid: &str,
        lease_uuid: &str,
        result: &serde_json::Value,
        identity: &StoredIdentity,
    ) -> Result<serde_json::Value, ClientError> {
        let mut body = serde_json::json!({"leaseUUID": lease_uuid});
        if let (Some(target), Some(source)) = (body.as_object_mut(), result.as_object()) {
            if let Some(error) = source.get("errorCode") {
                target.insert("errorCode".into(), error.clone());
            }
        }
        self.post(
            &format!("/agent/database-principals/{job_uuid}/result"),
            &body,
            Some(identity),
        )
        .await
    }
    pub async fn authentication_database_material(
        &self,
        job_uuid: &str,
        lease_uuid: &str,
        identity: &StoredIdentity,
    ) -> Result<serde_json::Value, ClientError> {
        self.post(
            &format!("/authentication/runtime/database-operations/{job_uuid}/material"),
            &serde_json::json!({"leaseUUID": lease_uuid}),
            Some(identity),
        )
        .await
    }
    pub async fn authentication_database_result(
        &self,
        job_uuid: &str,
        lease_uuid: &str,
        result: &serde_json::Value,
        identity: &StoredIdentity,
    ) -> Result<serde_json::Value, ClientError> {
        let mut body = serde_json::json!({"leaseUUID": lease_uuid});
        if let (Some(target), Some(source)) = (body.as_object_mut(), result.as_object()) {
            for key in ["caPem", "errorCode"] {
                if let Some(value) = source.get(key) {
                    target.insert(key.into(), value.clone());
                }
            }
        }
        self.post(
            &format!("/authentication/runtime/database-operations/{job_uuid}/result"),
            &body,
            Some(identity),
        )
        .await
    }
    pub async fn authentication_lifecycle_report(
        &self,
        job_uuid: &str,
        lease_uuid: &str,
        identity: &StoredIdentity,
    ) -> Result<serde_json::Value, ClientError> {
        self.post(
            &format!("/authentication/runtime/installations/{job_uuid}/report"),
            &serde_json::json!({"state": "failed", "leaseUUID": lease_uuid}),
            Some(identity),
        )
        .await
    }
    pub async fn progress(
        &self,
        body: &ProgressRequest,
        identity: &StoredIdentity,
    ) -> Result<serde_json::Value, ClientError> {
        let path = if body.job_uuid.is_empty() {
            "/agent/jobs/progress".to_owned()
        } else {
            format!("/agent/jobs/{}/progress", body.job_uuid)
        };
        self.post(&path, body, Some(identity)).await
    }
    pub async fn complete(
        &self,
        body: &CompleteRequest,
        identity: &StoredIdentity,
    ) -> Result<serde_json::Value, ClientError> {
        let path = if body.job_uuid.is_empty() {
            "/agent/jobs/complete".to_owned()
        } else {
            format!("/agent/jobs/{}/complete", body.job_uuid)
        };
        self.post(&path, body, Some(identity)).await
    }
    pub async fn fail(
        &self,
        body: &FailRequest,
        identity: &StoredIdentity,
    ) -> Result<serde_json::Value, ClientError> {
        let path = if body.job_uuid.is_empty() {
            "/agent/jobs/fail".to_owned()
        } else {
            format!("/agent/jobs/{}/fail", body.job_uuid)
        };
        self.post(&path, body, Some(identity)).await
    }

    pub async fn website_acme_create(
        &self,
        name: &str,
        value: &str,
        identity: &StoredIdentity,
    ) -> Result<serde_json::Value, ClientError> {
        let response: serde_json::Value = self
            .post(
                "/agent/website/acme-challenges",
                &serde_json::json!({"name": name, "value": value}),
                Some(identity),
            )
            .await?;
        Ok(response.get("data").cloned().unwrap_or(response))
    }

    pub async fn website_acme_get(
        &self,
        uuid: &str,
        identity: &StoredIdentity,
    ) -> Result<serde_json::Value, ClientError> {
        let response: serde_json::Value = self
            .get(
                &format!("/agent/website/acme-challenges/{uuid}"),
                Some(identity),
            )
            .await?;
        Ok(response.get("data").cloned().unwrap_or(response))
    }

    pub async fn website_acme_release(
        &self,
        uuid: &str,
        identity: &StoredIdentity,
    ) -> Result<serde_json::Value, ClientError> {
        let response: serde_json::Value = self
            .delete(
                &format!("/agent/website/acme-challenges/{uuid}"),
                Some(identity),
            )
            .await?;
        Ok(response.get("data").cloned().unwrap_or(response))
    }

    pub async fn website_edge_certificate(
        &self,
        body: &serde_json::Value,
        identity: &StoredIdentity,
    ) -> Result<serde_json::Value, ClientError> {
        let response: serde_json::Value = self
            .post("/agent/website/edge-certificates", body, Some(identity))
            .await?;
        Ok(response.get("data").cloned().unwrap_or(response))
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn transfer_source<S>(
        &self,
        transfer_uuid: &str,
        identity: &StoredIdentity,
        lease_uuid: &str,
        file_size: u64,
        range_start: u64,
        range_status: u16,
        content_length: u64,
        stream: S,
    ) -> Result<(), ClientError>
    where
        S: Stream<Item = Result<Vec<u8>, io::Error>> + Send + 'static,
    {
        let endpoint = reqwest::Url::parse(&self.base).map_err(|e| ClientError::Http {
            status: StatusCode::BAD_REQUEST,
            message: e.to_string(),
        })?;
        if endpoint.scheme() != "https"
            || endpoint.host_str().is_none()
            || endpoint.username() != ""
            || endpoint.password().is_some()
            || endpoint.query().is_some()
            || endpoint.fragment().is_some()
            || !matches!(endpoint.path().trim_matches('/'), "" | "api/v1")
        {
            return Err(ClientError::Http {
                status: StatusCode::BAD_REQUEST,
                message: "invalid transfer endpoint".into(),
            });
        }
        let transfer_uuid =
            uuid::Uuid::parse_str(transfer_uuid).map_err(|e| ClientError::Http {
                status: StatusCode::BAD_REQUEST,
                message: e.to_string(),
            })?;
        let mut headers = Self::headers(Some(identity));
        headers.insert(
            "x-mnscloud-lease-uuid",
            HeaderValue::from_str(lease_uuid).map_err(|e| ClientError::Http {
                status: StatusCode::BAD_REQUEST,
                message: e.to_string(),
            })?,
        );
        headers.insert(
            "content-type",
            HeaderValue::from_static("application/octet-stream"),
        );
        headers.insert(
            "content-length",
            HeaderValue::from_str(&content_length.to_string()).expect("numeric header"),
        );
        headers.insert(
            "x-mnscloud-file-size",
            HeaderValue::from_str(&file_size.to_string()).expect("numeric header"),
        );
        headers.insert(
            "x-mnscloud-range-start",
            HeaderValue::from_str(&range_start.to_string()).expect("numeric header"),
        );
        headers.insert(
            "x-mnscloud-file-status",
            HeaderValue::from_str(&range_status.to_string()).expect("numeric header"),
        );
        let api_path = if endpoint.path().trim_matches('/') == "api/v1" {
            ""
        } else {
            "/api/v1"
        };
        let response = self
            .client
            .post(format!(
                "{}{api_path}/filesystem/transfers/{transfer_uuid}/source",
                self.base,
            ))
            .headers(headers)
            .body(reqwest::Body::wrap_stream(stream))
            .timeout(self.timeout)
            .send()
            .await?;
        if response.status() != StatusCode::NO_CONTENT {
            return Err(ClientError::Http {
                status: response.status(),
                message: "transfer receiver rejected the file".into(),
            });
        }
        Ok(())
    }
}

pub fn truncate_error_code(value: &str) -> String {
    value.chars().take(80).collect()
}
pub fn truncate_message(value: &str) -> String {
    value.chars().take(500).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        config::AgentConfig, identity::StoredIdentity, CompleteRequest, FailRequest,
        ProgressRequest,
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    fn identity() -> StoredIdentity {
        StoredIdentity {
            agent_uuid: "11111111-1111-4111-8111-111111111111".into(),
            agent_token: "token".into(),
        }
    }
    #[tokio::test]
    async fn protocol_operations_use_expected_routes_and_reject_oversized_body() {
        async fn server(large: bool) -> String {
            let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
            let address = listener.local_addr().unwrap();
            tokio::spawn(async move {
                loop {
                    let Ok((mut stream, _)) = listener.accept().await else {
                        break;
                    };
                    let mut request = [0u8; 1024];
                    let _ = stream.read(&mut request).await;
                    let body = if large {
                        "x".repeat(JSON_RESPONSE_LIMIT + 1)
                    } else {
                        r#"{"status":"success","data":{"jobs":[]}}"#.to_string()
                    };
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(response.as_bytes()).await;
                }
            });
            format!("http://{}", address)
        }
        let config = AgentConfig {
            api_base: server(false).await,
            ..Default::default()
        };
        let client = ProtocolClient::new(&config).unwrap();
        let id = identity();
        client.enroll(&serde_json::json!({"enrollmentToken":"x","agentUUID":"11111111-1111-4111-8111-111111111111"})).await.unwrap();
        client
            .heartbeat(&crate::HeartbeatRequest::default(), &id)
            .await
            .unwrap();
        client.lease(&id).await.unwrap();
        client
            .progress(
                &ProgressRequest {
                    job_uuid: String::new(),
                    job_type: "x".into(),
                    lease_token: None,
                    step: None,
                    percent: None,
                    message: None,
                },
                &id,
            )
            .await
            .unwrap();
        client
            .complete(
                &CompleteRequest {
                    job_uuid: String::new(),
                    job_type: "x".into(),
                    lease_token: None,
                    result: None,
                    extra: None,
                    message: None,
                },
                &id,
            )
            .await
            .unwrap();
        client
            .fail(
                &FailRequest {
                    job_uuid: String::new(),
                    job_type: "x".into(),
                    lease_token: None,
                    error_code: None,
                    message: None,
                    result: None,
                },
                &id,
            )
            .await
            .unwrap();
        let large_config = AgentConfig {
            api_base: server(true).await,
            ..config.clone()
        };
        let large_client = ProtocolClient::new(&large_config).unwrap();
        assert!(matches!(
            large_client
                .heartbeat(&crate::HeartbeatRequest::default(), &id)
                .await,
            Err(ClientError::BodyTooLarge(_))
        ));
    }

    #[test]
    fn authenticated_headers_fence_rust_implementation() {
        let headers = ProtocolClient::headers_for_test(Some(&identity()));
        assert_eq!(headers.get(IMPLEMENTATION_HEADER).unwrap(), "rust");
    }
}
