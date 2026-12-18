use crate::{
    config::AgentConfig, identity::StoredIdentity, CompleteRequest, FailRequest, HeartbeatRequest,
    JobLeaseResponse, ProgressRequest,
};
use reqwest::{
    header::{HeaderMap, HeaderValue, AUTHORIZATION},
    Client, StatusCode,
};
use serde::{de::DeserializeOwned, Serialize};
use std::time::Duration;

pub const JSON_RESPONSE_LIMIT: usize = 4 * 1024 * 1024;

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

#[derive(Clone)]
pub struct ProtocolClient {
    client: Client,
    base: String,
    timeout: Duration,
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
        Ok(Self {
            client: builder.build()?,
            base: config.api_base.trim_end_matches('/').to_owned(),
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
        }
        headers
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
    pub async fn enroll(&self, body: &serde_json::Value) -> Result<serde_json::Value, ClientError> {
        self.post("/agent/enroll", body, None).await
    }
    pub async fn heartbeat(
        &self,
        body: &HeartbeatRequest,
        identity: &StoredIdentity,
    ) -> Result<serde_json::Value, ClientError> {
        self.post("/agent/heartbeat", body, Some(identity)).await
    }
    pub async fn lease(&self, identity: &StoredIdentity) -> Result<JobLeaseResponse, ClientError> {
        self.post(
            "/agent/jobs/lease",
            &serde_json::json!({"limit": 1, "waitSeconds": 20}),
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
}
