use crate::{config::AgentConfig, identity::StoredIdentity};
use reqwest::header::{HeaderMap, HeaderValue, AUTHORIZATION};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs,
    future::Future,
    io,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    pin::Pin,
    time::Duration,
};

const PACKAGE_SIZE_LIMIT: usize = 64 * 1024 * 1024;
const CATALOG_SIZE_LIMIT: usize = 4 * 1024 * 1024;
#[derive(Debug, thiserror::Error)]
pub enum ReleaseSourceError {
    #[error("{0}")]
    Io(#[from] io::Error),
    #[error("request failed: {0}")]
    Request(#[from] reqwest::Error),
    #[error("invalid release catalog: {0}")]
    Catalog(String),
    #[error("release file {file}: {message}")]
    File { file: String, message: String },
}
pub type ReleaseFetch = Pin<Box<dyn Future<Output = Result<PathBuf, ReleaseSourceError>> + Send>>;
pub trait ReleaseSource {
    fn fetch(&self, version: &str, staging: &Path) -> ReleaseFetch;
}

pub type HelperCall<'a> = Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>>;

pub trait UpdateHelper: Send + Sync {
    fn call(&self, operation: agent_rust_helper::Operation) -> HelperCall<'_>;
}

impl UpdateHelper for crate::helper_client::HelperClient {
    fn call(&self, operation: agent_rust_helper::Operation) -> HelperCall<'_> {
        Box::pin(async move {
            self.call(operation)
                .await
                .map(|_| ())
                .map_err(|e| e.to_string())
        })
    }
}
pub struct LocalDirSource {
    pub root: PathBuf,
}
impl ReleaseSource for LocalDirSource {
    fn fetch(&self, version: &str, staging: &Path) -> ReleaseFetch {
        let source = self.root.join(version);
        let staging = staging.to_owned();
        Box::pin(async move {
            crate::installer::create_dir_mode_if_missing(&staging, 0o750)?;
            for entry in fs::read_dir(source)? {
                let e = entry?;
                if !e.path().is_file() {
                    continue;
                }
                fs::copy(e.path(), staging.join(e.file_name()))?;
                fs::set_permissions(
                    staging.join(e.file_name()),
                    fs::Permissions::from_mode(0o600),
                )?;
            }
            for required in ["SHA256SUMS", "SHA256SUMS.minisig"] {
                if !staging.join(required).is_file() {
                    return Err(ReleaseSourceError::Io(io::Error::new(
                        io::ErrorKind::NotFound,
                        required,
                    )));
                }
            }
            Ok(staging)
        })
    }
}

#[derive(Clone)]
pub struct ApiPackageSource {
    client: reqwest::Client,
    base: String,
    identity: StoredIdentity,
}

impl ApiPackageSource {
    pub fn new(config: &AgentConfig, identity: StoredIdentity) -> Result<Self, ReleaseSourceError> {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let mut builder = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_millis(config.request_timeout_ms));
        if let Some(proxy) = &config.proxy {
            builder = builder.proxy(reqwest::Proxy::all(proxy)?);
        }
        Ok(Self {
            client: builder.build()?,
            base: config.api_base.trim_end_matches('/').to_owned(),
            identity,
        })
    }
    fn headers(&self) -> HeaderMap {
        let mut headers = HeaderMap::new();
        if let Ok(value) = HeaderValue::from_str(&self.identity.agent_uuid) {
            headers.insert("x-mnscloud-agent-uuid", value);
        }
        if let Ok(value) = HeaderValue::from_str(&format!("Bearer {}", self.identity.agent_token)) {
            headers.insert(AUTHORIZATION, value);
        }
        headers.insert(
            "x-mnscloud-agent-implementation",
            HeaderValue::from_static("rust"),
        );
        headers
    }

    /// Mirrors the Deno `downloadRuntimePackage` flow for private Git bundles.
    pub async fn download_runtime_package(
        &self,
        product: &str,
        version: &str,
        state_dir: &Path,
    ) -> Result<Option<(PathBuf, String)>, ReleaseSourceError> {
        if !matches!(product, "mnscloud-dns" | "mnscloud-isp-edge")
            || semver::Version::parse(version).is_err()
        {
            return Ok(None);
        }
        let url = format!(
            "{}/api/v1/agent/runtime/packages/{}/{}",
            self.base, product, version
        );
        let response = self.client.get(url).headers(self.headers()).send().await?;
        if !response.status().is_success() {
            return Ok(None);
        }
        let expected = response
            .headers()
            .get("X-Content-SHA256")
            .and_then(|value| value.to_str().ok())
            .map(str::trim)
            .map(str::to_ascii_lowercase)
            .filter(|value| {
                value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
            });
        let Some(expected) = expected else {
            return Ok(None);
        };
        let directory = state_dir.join("runtime-packages");
        crate::installer::create_dir_mode_if_missing(&directory, 0o700)?;
        let target = directory.join(format!("{}-{}.bundle", product, version));
        let temp = directory.join(format!(".{}.tmp-{}", product, uuid::Uuid::new_v4()));
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp)?;
        let mut hasher = Sha256::new();
        let mut size = 0u64;
        let mut response = response;
        while let Some(chunk) = response.chunk().await? {
            size = size.saturating_add(chunk.len() as u64);
            if size > 100 * 1024 * 1024 {
                let _ = fs::remove_file(&temp);
                return Ok(None);
            }
            hasher.update(&chunk);
            use std::io::Write;
            file.write_all(&chunk)?;
        }
        file.sync_all()?;
        let actual = format!("{:x}", hasher.finalize());
        if actual != expected {
            let _ = fs::remove_file(&temp);
            return Ok(None);
        }
        fs::rename(temp, &target)?;
        Ok(Some((target, expected)))
    }
}

#[derive(Debug, Deserialize)]
struct ArtifactCatalog {
    status: String,
    data: ArtifactCatalogData,
}
#[derive(Debug, Deserialize)]
struct ArtifactCatalogData {
    version: String,
    files: Vec<ArtifactFile>,
}
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ArtifactFile {
    file_name: String,
    sha256: String,
    size_bytes: u64,
}

impl ReleaseSource for ApiPackageSource {
    fn fetch(&self, version: &str, staging: &Path) -> ReleaseFetch {
        let this = self.clone();
        let version = version.to_owned();
        let staging = staging.to_owned();
        Box::pin(async move {
            crate::installer::create_dir_mode_if_missing(&staging, 0o750)?;
            let catalog_url = format!(
                "{}/api/v1/agent/runtime/artifacts/mnscloud-agent-rust/{}",
                this.base, version
            );
            let response = this
                .client
                .get(catalog_url)
                .headers(this.headers())
                .send()
                .await?;
            if !response.status().is_success() {
                return Err(ReleaseSourceError::Catalog(format!(
                    "HTTP {}",
                    response.status()
                )));
            }
            let body = response.bytes().await?;
            if body.len() > CATALOG_SIZE_LIMIT {
                return Err(ReleaseSourceError::Catalog("response is too large".into()));
            }
            let catalog: ArtifactCatalog = serde_json::from_slice(&body)
                .map_err(|e| ReleaseSourceError::Catalog(e.to_string()))?;
            if catalog.status != "success" {
                return Err(ReleaseSourceError::Catalog("status was not success".into()));
            }
            if catalog.data.version != version {
                return Err(ReleaseSourceError::Catalog(format!(
                    "catalog answered version {} for {}",
                    catalog.data.version, version
                )));
            }
            let arch = match std::env::consts::ARCH {
                "x86_64" | "aarch64" => std::env::consts::ARCH,
                other => {
                    return Err(ReleaseSourceError::Catalog(format!(
                        "unsupported architecture: {other}"
                    )))
                }
            };
            let tarball = format!(
                "mnscloud-agent-rust-{}-{}-unknown-linux-musl.tar.gz",
                catalog.data.version, arch
            );
            let names = [tarball, "SHA256SUMS".into(), "SHA256SUMS.minisig".into()];
            for name in names {
                let entry = catalog
                    .data
                    .files
                    .iter()
                    .find(|file| file.file_name == name)
                    .ok_or_else(|| ReleaseSourceError::File {
                        file: name.clone(),
                        message: "missing from release catalog".into(),
                    })?;
                if entry.size_bytes > PACKAGE_SIZE_LIMIT as u64 {
                    return Err(ReleaseSourceError::File {
                        file: name.clone(),
                        message: "exceeds 64 MiB size limit".into(),
                    });
                }
                let url = format!(
                    "{}/api/v1/agent/runtime/artifacts/mnscloud-agent-rust/{}/{}",
                    this.base, catalog.data.version, name
                );
                let response = this.client.get(url).headers(this.headers()).send().await?;
                if !response.status().is_success() {
                    return Err(ReleaseSourceError::File {
                        file: name.clone(),
                        message: format!("HTTP {}", response.status()),
                    });
                }
                let expected_header = response
                    .headers()
                    .get("X-Content-SHA256")
                    .and_then(|value| value.to_str().ok())
                    .ok_or_else(|| ReleaseSourceError::File {
                        file: name.clone(),
                        message: "missing X-Content-SHA256".into(),
                    })?;
                if !expected_header.eq_ignore_ascii_case(&entry.sha256) {
                    return Err(ReleaseSourceError::File {
                        file: name.clone(),
                        message: "catalog and response header SHA-256 differ".into(),
                    });
                }
                if response
                    .content_length()
                    .is_some_and(|size| size > PACKAGE_SIZE_LIMIT as u64)
                {
                    return Err(ReleaseSourceError::File {
                        file: name.clone(),
                        message: "exceeds 64 MiB size limit".into(),
                    });
                }
                let temp = staging.join(format!(".{}.tmp-{}", name, uuid::Uuid::new_v4()));
                let mut file = fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&temp)?;
                let mut hasher = Sha256::new();
                let mut size = 0u64;
                let mut response = response;
                while let Some(chunk) = response.chunk().await? {
                    size += chunk.len() as u64;
                    if size > PACKAGE_SIZE_LIMIT as u64 || size > entry.size_bytes {
                        let _ = fs::remove_file(&temp);
                        return Err(ReleaseSourceError::File {
                            file: name.clone(),
                            message: "response exceeded catalog size".into(),
                        });
                    }
                    hasher.update(&chunk);
                    use std::io::Write;
                    file.write_all(&chunk)?;
                }
                file.sync_all()?;
                let actual = format!("{:x}", hasher.finalize());
                if size != entry.size_bytes || !actual.eq_ignore_ascii_case(&entry.sha256) {
                    let _ = fs::remove_file(&temp);
                    return Err(ReleaseSourceError::File {
                        file: name.clone(),
                        message: "SHA-256 or size mismatch".into(),
                    });
                }
                fs::rename(temp, staging.join(name))?;
            }
            Ok(staging)
        })
    }
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PendingUpdate {
    pub version: String,
    pub previous: String,
    #[serde(default)]
    pub confirmed: bool,
    #[serde(rename = "startedAt")]
    pub started_at: String,
    #[serde(rename = "jobUUID")]
    pub job_uuid: String,
    #[serde(
        rename = "leaseToken",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub lease_token: Option<String>,
    #[serde(rename = "targetRef", default, skip_serializing_if = "Option::is_none")]
    pub target_ref: Option<String>,
    #[serde(
        rename = "targetBuildRef",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub target_build_ref: Option<String>,
}

pub fn mark_confirmed(path: &Path) -> io::Result<()> {
    let mut marker: PendingUpdate = serde_json::from_slice(&fs::read(path)?)?;
    marker.confirmed = true;
    let temporary = path.with_extension(format!("confirmed-{}", uuid::Uuid::new_v4()));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)?;
    use std::io::Write;
    file.write_all(&serde_json::to_vec_pretty(&marker).map_err(io::Error::other)?)?;
    file.sync_all()?;
    fs::rename(temporary, path)
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdateResult {
    pub version: String,
    pub outcome: String,
    pub reason: Option<String>,
}
pub fn write_pending(path: &Path, marker: &PendingUpdate) -> io::Result<()> {
    let temporary = path.with_extension(format!("tmp-{}", uuid::Uuid::new_v4()));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)?;
    use std::io::Write;
    file.write_all(&serde_json::to_vec_pretty(marker).map_err(io::Error::other)?)?;
    file.sync_all()?;
    // The operator `self-update` runs as root, but the agent user must read, rewrite and remove the
    // marker: give it to the owner of the state directory through the open descriptor (no path race).
    if nix::unistd::geteuid().is_root() {
        if let Some(parent) = path.parent() {
            use std::os::unix::fs::MetadataExt;
            let owner = fs::metadata(parent)?;
            if let Err(error) =
                std::os::unix::fs::fchown(&file, Some(owner.uid()), Some(owner.gid()))
            {
                let _ = fs::remove_file(&temporary);
                return Err(error);
            }
        }
    }
    let result = fs::hard_link(&temporary, path).map_err(|error| {
        if error.kind() == io::ErrorKind::AlreadyExists {
            io::Error::new(io::ErrorKind::AlreadyExists, "an update is already pending")
        } else {
            error
        }
    });
    let _ = fs::remove_file(temporary);
    result
}
pub fn confirm(path: &Path, version: &str) -> io::Result<bool> {
    let marker: PendingUpdate = serde_json::from_slice(&fs::read(path)?)?;
    Ok(marker.version == version)
}

pub fn write_result(path: &Path, result: &UpdateResult) -> io::Result<()> {
    let temporary = path.with_extension(format!("tmp-{}", std::process::id()));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)?;
    use std::io::Write;
    file.write_all(&serde_json::to_vec_pretty(result).map_err(io::Error::other)?)?;
    file.sync_all()?;
    fs::rename(temporary, path)
}

// One call site per entry point (job handler, operator self-update); a parameter struct would only
// rename these fields.
#[allow(clippy::too_many_arguments)]
pub async fn orchestrate<S, H>(
    source: &S,
    helper: &H,
    version: &str,
    staging: &Path,
    pending_path: &Path,
    releases_root: &Path,
    job_uuid: String,
    lease_token: Option<String>,
    target_ref: String,
    target_build_ref: Option<String>,
) -> Result<(), String>
where
    S: ReleaseSource + ?Sized,
    H: UpdateHelper + ?Sized,
{
    if pending_path.exists() {
        return Err("an update is already pending".into());
    }
    source
        .fetch(version, staging)
        .await
        .map_err(|e| e.to_string())?;
    let previous = fs::read_link(releases_root.join("current"))
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    write_pending(
        pending_path,
        &PendingUpdate {
            version: version.to_owned(),
            previous,
            confirmed: false,
            started_at: unix_timestamp(),
            job_uuid,
            lease_token,
            target_ref: Some(target_ref),
            target_build_ref,
        },
    )
    .map_err(|e| e.to_string())?;
    // A refused activation (anti-rollback floor, bad signature, helper down) changes nothing on the
    // host, so the marker must go too; otherwise every later update is refused as already pending.
    if let Err(error) = helper
        .call(agent_rust_helper::Operation::ActivateRelease {
            version: version.to_owned(),
        })
        .await
    {
        let _ = fs::remove_file(pending_path);
        return Err(error);
    }
    helper
        .call(agent_rust_helper::Operation::RestartAgent)
        .await
}

fn unix_timestamp() -> String {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs().to_string())
        .unwrap_or_else(|_| "0".into())
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        collections::BTreeMap,
        sync::{Arc, Mutex},
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    async fn artifact_server(
        files: BTreeMap<String, Vec<u8>>,
        catalog_override: Option<serde_json::Value>,
        header_override: Option<String>,
    ) -> String {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let files = Arc::new(files);
        let catalog = catalog_override.unwrap_or_else(|| {
            serde_json::json!({"status":"success","data":{"version":"1.2.3","files":files.iter().map(|(name, data)| serde_json::json!({"fileName":name,"sha256":format!("{:x}", Sha256::digest(data)),"sizeBytes":data.len(),"contentType":"application/octet-stream"})).collect::<Vec<_>>()}})
        });
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let files = files.clone();
                let catalog = catalog.clone();
                let header_override = header_override.clone();
                tokio::spawn(async move {
                    let mut request = [0u8; 4096];
                    let size = stream.read(&mut request).await.unwrap();
                    let line = String::from_utf8_lossy(&request[..size]);
                    let path = line.split_whitespace().nth(1).unwrap_or("");
                    let (body, header) = if path.ends_with("/1.2.3") {
                        (serde_json::to_vec(&catalog).unwrap(), None)
                    } else if let Some(name) = path.rsplit('/').next() {
                        match files.get(name) {
                            Some(data) => (
                                data.clone(),
                                Some(
                                    header_override
                                        .clone()
                                        .unwrap_or_else(|| format!("{:x}", Sha256::digest(data))),
                                ),
                            ),
                            None => (b"missing".to_vec(), Some(String::new())),
                        }
                    } else {
                        (b"missing".to_vec(), Some(String::new()))
                    };
                    let status = if path.ends_with("/1.2.3")
                        || files.contains_key(path.rsplit('/').next().unwrap_or(""))
                    {
                        "200 OK"
                    } else {
                        "404 Not Found"
                    };
                    let header = header
                        .map(|value| format!("X-Content-SHA256: {value}\r\n"))
                        .unwrap_or_default();
                    let response = format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\n{header}Connection: close\r\n\r\n", body.len());
                    stream.write_all(response.as_bytes()).await.unwrap();
                    stream.write_all(&body).await.unwrap();
                });
            }
        });
        format!("http://{}", address)
    }

    fn api_config(base: String) -> AgentConfig {
        AgentConfig {
            api_base: base,
            request_timeout_ms: 5_000,
            ..Default::default()
        }
    }

    fn release_files() -> BTreeMap<String, Vec<u8>> {
        let tarball = format!(
            "mnscloud-agent-rust-1.2.3-{}-unknown-linux-musl.tar.gz",
            std::env::consts::ARCH
        );
        [
            (tarball, b"tarball".to_vec()),
            ("SHA256SUMS".into(), b"sums".to_vec()),
            ("SHA256SUMS.minisig".into(), b"signature".to_vec()),
        ]
        .into_iter()
        .collect()
    }

    #[tokio::test]
    async fn api_package_source_downloads_and_verifies_release() {
        let files = release_files();
        let base = artifact_server(files, None, None).await;
        let source = ApiPackageSource::new(
            &api_config(base),
            StoredIdentity {
                agent_uuid: "u".into(),
                agent_token: "t".into(),
            },
        )
        .unwrap();
        let staging = tempfile::tempdir().unwrap();
        source.fetch("1.2.3", staging.path()).await.unwrap();
        assert_eq!(
            fs::read(staging.path().join("SHA256SUMS")).unwrap(),
            b"sums"
        );
    }

    #[tokio::test]
    async fn api_package_source_refuses_sha_mismatch() {
        let files = release_files();
        let base = artifact_server(files, None, Some("00".repeat(32))).await;
        let source = ApiPackageSource::new(
            &api_config(base),
            StoredIdentity {
                agent_uuid: "u".into(),
                agent_token: "t".into(),
            },
        )
        .unwrap();
        let staging = tempfile::tempdir().unwrap();
        assert!(source.fetch("1.2.3", staging.path()).await.is_err());
    }

    #[tokio::test]
    async fn api_package_source_refuses_oversized_and_missing_catalog_files() {
        let files = release_files();
        let oversized = serde_json::json!({"status":"success","data":{"version":"1.2.3","files":files.iter().map(|(name, data)| serde_json::json!({"fileName":name,"sha256":format!("{:x}", Sha256::digest(data)),"sizeBytes":if name == "SHA256SUMS" { PACKAGE_SIZE_LIMIT as u64 + 1 } else { data.len() as u64 }})).collect::<Vec<_>>()}});
        let base = artifact_server(files.clone(), Some(oversized), None).await;
        let source = ApiPackageSource::new(
            &api_config(base),
            StoredIdentity {
                agent_uuid: "u".into(),
                agent_token: "t".into(),
            },
        )
        .unwrap();
        assert!(source
            .fetch("1.2.3", tempfile::tempdir().unwrap().path())
            .await
            .is_err());
        let tarball = format!(
            "mnscloud-agent-rust-1.2.3-{}-unknown-linux-musl.tar.gz",
            std::env::consts::ARCH
        );
        let other_arch = if std::env::consts::ARCH == "x86_64" {
            "aarch64"
        } else {
            "x86_64"
        };
        let wrong_arch_name =
            format!("mnscloud-agent-rust-1.2.3-{other_arch}-unknown-linux-musl.tar.gz");
        let mut wrong_arch = files
            .into_iter()
            .filter(|(name, _)| name != &tarball)
            .collect::<BTreeMap<_, _>>();
        wrong_arch.insert(wrong_arch_name, b"wrong architecture".to_vec());
        let base = artifact_server(wrong_arch, None, None).await;
        let source = ApiPackageSource::new(
            &api_config(base),
            StoredIdentity {
                agent_uuid: "u".into(),
                agent_token: "t".into(),
            },
        )
        .unwrap();
        assert!(source
            .fetch("1.2.3", tempfile::tempdir().unwrap().path())
            .await
            .is_err());
    }
    #[test]
    fn root_written_marker_belongs_to_the_state_owner() {
        use std::os::unix::fs::MetadataExt;
        if !nix::unistd::geteuid().is_root() {
            return; // only root changes ownership; the CI runs the suite as root and as a user
        }
        let d = tempfile::tempdir().unwrap();
        std::os::unix::fs::chown(d.path(), Some(65534), Some(65534)).unwrap();
        let path = d.path().join("pending-update.json");
        write_pending(
            &path,
            &PendingUpdate {
                version: "1.2.3".into(),
                previous: "1.2.2".into(),
                confirmed: false,
                started_at: "0".into(),
                job_uuid: String::new(),
                lease_token: None,
                target_ref: None,
                target_build_ref: None,
            },
        )
        .unwrap();
        let meta = fs::metadata(&path).unwrap();
        assert_eq!(
            (meta.uid(), meta.gid(), meta.mode() & 0o777),
            (65534, 65534, 0o600)
        );
    }
    #[tokio::test]
    async fn local_release_source() {
        let d = tempfile::tempdir().unwrap();
        let src = d.path().join("1.2.3");
        fs::create_dir(&src).unwrap();
        fs::write(src.join("x"), "x").unwrap();
        let out = d.path().join("stage");
        let source = LocalDirSource {
            root: d.path().into(),
        };
        assert!(matches!(
            source.fetch("1.2.3", &out).await,
            Err(ReleaseSourceError::Io(e)) if e.kind() == io::ErrorKind::NotFound
        ));
        fs::write(src.join("SHA256SUMS"), "sums").unwrap();
        fs::write(src.join("SHA256SUMS.minisig"), "sig").unwrap();
        source.fetch("1.2.3", &out).await.unwrap();
        assert_eq!(fs::read_to_string(out.join("x")).unwrap(), "x");
        assert_eq!(fs::read_to_string(out.join("SHA256SUMS")).unwrap(), "sums");
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&out).unwrap().permissions().mode() & 0o777,
            0o750
        );
        assert_eq!(
            fs::metadata(out.join("SHA256SUMS"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    #[test]
    fn staging_directory_mode_survives_umask_077() {
        let _umask = crate::test_support::umask_guard(0o077);
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                use std::os::unix::fs::PermissionsExt;
                let d = tempfile::tempdir().unwrap();
                let src = d.path().join("1.2.3");
                fs::create_dir(&src).unwrap();
                fs::write(src.join("SHA256SUMS"), "sums").unwrap();
                fs::write(src.join("SHA256SUMS.minisig"), "sig").unwrap();
                let out = d.path().join("state/staging/1.2.3");
                LocalDirSource {
                    root: d.path().into(),
                }
                .fetch("1.2.3", &out)
                .await
                .unwrap();
                assert_eq!(
                    fs::metadata(&out).unwrap().permissions().mode() & 0o777,
                    0o750
                );
            });
    }
    #[test]
    fn pending_marker_and_confirm() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("pending");
        write_pending(
            &p,
            &PendingUpdate {
                version: "1.2.3".into(),
                previous: "1.2.2".into(),
                confirmed: false,
                started_at: "now".into(),
                job_uuid: "j".into(),
                lease_token: None,
                target_ref: None,
                target_build_ref: None,
            },
        )
        .unwrap();
        assert!(confirm(&p, "1.2.3").unwrap());
        assert!(!confirm(&p, "9.9.9").unwrap());
    }

    #[test]
    fn concurrent_pending_writers_have_one_winner() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("pending");
        let marker = PendingUpdate {
            version: "1.2.3".into(),
            previous: "1.2.2".into(),
            confirmed: false,
            started_at: "now".into(),
            job_uuid: "j".into(),
            lease_token: None,
            target_ref: None,
            target_build_ref: None,
        };
        let path_a = path.clone();
        let marker_a = marker.clone();
        let a = std::thread::spawn(move || write_pending(&path_a, &marker_a));
        let path_b = path.clone();
        let b = std::thread::spawn(move || write_pending(&path_b, &marker));
        let results = [a.join().unwrap(), b.join().unwrap()];
        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
        assert_eq!(
            results
                .iter()
                .filter(|result| {
                    result
                        .as_ref()
                        .is_err_and(|e| e.kind() == io::ErrorKind::AlreadyExists)
                })
                .count(),
            1
        );
    }

    #[test]
    fn confirmed_marker_survives_for_api_retry() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("pending");
        let marker = PendingUpdate {
            version: "1.2.3".into(),
            previous: "1.2.2".into(),
            confirmed: false,
            started_at: "now".into(),
            job_uuid: "j".into(),
            lease_token: None,
            target_ref: None,
            target_build_ref: None,
        };
        write_pending(&p, &marker).unwrap();
        mark_confirmed(&p).unwrap();
        let saved: PendingUpdate = serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
        assert!(saved.confirmed);
    }

    #[tokio::test]
    async fn orchestration_uses_fake_helper_and_empty_job_uuid() {
        struct FakeHelper(Arc<Mutex<Vec<agent_rust_helper::Operation>>>);
        impl UpdateHelper for FakeHelper {
            fn call(&self, operation: agent_rust_helper::Operation) -> HelperCall<'_> {
                self.0.lock().unwrap().push(operation);
                Box::pin(async { Ok(()) })
            }
        }
        let root = tempfile::tempdir().unwrap();
        let source_dir = root.path().join("source/1.2.3");
        fs::create_dir_all(&source_dir).unwrap();
        fs::write(source_dir.join("SHA256SUMS"), "sums").unwrap();
        fs::write(source_dir.join("SHA256SUMS.minisig"), "sig").unwrap();
        let source = LocalDirSource {
            root: root.path().join("source"),
        };
        let calls = Arc::new(Mutex::new(Vec::new()));
        orchestrate(
            &source,
            &FakeHelper(calls.clone()),
            "1.2.3",
            &root.path().join("stage/1.2.3"),
            &root.path().join("pending.json"),
            &root.path().join("releases"),
            String::new(),
            None,
            "v1.2.3".into(),
            None,
        )
        .await
        .unwrap();
        let marker: PendingUpdate =
            serde_json::from_slice(&fs::read(root.path().join("pending.json")).unwrap()).unwrap();
        assert!(marker.job_uuid.is_empty());
        assert_eq!(calls.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn refused_activation_leaves_no_pending_marker() {
        struct RefusingHelper;
        impl UpdateHelper for RefusingHelper {
            fn call(&self, _operation: agent_rust_helper::Operation) -> HelperCall<'_> {
                Box::pin(async { Err("release is below anti-rollback floor".to_string()) })
            }
        }
        let root = tempfile::tempdir().unwrap();
        let source_dir = root.path().join("source/1.2.3");
        fs::create_dir_all(&source_dir).unwrap();
        fs::write(source_dir.join("SHA256SUMS"), "sums").unwrap();
        fs::write(source_dir.join("SHA256SUMS.minisig"), "sig").unwrap();
        let source = LocalDirSource {
            root: root.path().join("source"),
        };
        let pending = root.path().join("pending.json");
        let error = orchestrate(
            &source,
            &RefusingHelper,
            "1.2.3",
            &root.path().join("stage/1.2.3"),
            &pending,
            &root.path().join("releases"),
            String::new(),
            None,
            "v1.2.3".into(),
            None,
        )
        .await
        .unwrap_err();
        assert!(error.contains("anti-rollback floor"));
        assert!(
            !pending.exists(),
            "a refused activation must not block the next update"
        );
    }
}
