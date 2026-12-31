use agent_rust_core::{client::ProtocolClient, config::AgentConfig, identity::StoredIdentity};
use agent_rust_helper::{
    FilesystemAction, Operation, ResultValue, FILESYSTEM_TRANSFER_CHUNK_BYTES,
};
use futures_util::stream;
use serde_json::Value;
use std::{
    io,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use crate::{CapabilityHandler, HandlerError, HandlerFuture, HandlerJob, ProgressReporter};

pub const CAPABILITY: &str = "mnscloud.filesystem.transfer.v1";

pub struct FilesystemTransferHandler {
    helper: agent_rust_core::helper_client::HelperClient,
    client: ProtocolClient,
    identity: StoredIdentity,
}

impl FilesystemTransferHandler {
    pub fn new(
        config: &AgentConfig,
        identity: StoredIdentity,
        socket: impl AsRef<std::path::Path>,
    ) -> Result<Self, HandlerError> {
        Ok(Self {
            helper: agent_rust_core::helper_client::HelperClient::new(
                socket,
                Duration::from_secs(185),
            ),
            client: ProtocolClient::new(config)
                .map_err(|e| HandlerError::Message(e.to_string()))?,
            identity,
        })
    }
}

impl CapabilityHandler for FilesystemTransferHandler {
    fn id(&self) -> &'static str {
        "filesystem.transfer"
    }
    fn capability(&self) -> &'static str {
        CAPABILITY
    }
    fn execute(&self, job: HandlerJob, _progress: Arc<dyn ProgressReporter>) -> HandlerFuture {
        let helper = self.helper.clone();
        let client = self.client.clone();
        let identity = self.identity.clone();
        Box::pin(async move { execute_transfer(&helper, &client, &identity, job).await })
    }
}

fn deadline(value: Option<&Value>) -> Result<SystemTime, HandlerError> {
    let seconds = match value {
        Some(Value::Number(number)) => number.as_f64(),
        Some(Value::String(value)) => value.parse::<f64>().ok().or_else(|| parse_iso8601(value)),
        _ => None,
    }
    .ok_or_else(|| HandlerError::Message("Invalid deadline".into()))?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| HandlerError::Message(e.to_string()))?
        .as_secs_f64();
    if seconds <= now || seconds - now > 180.0 {
        return Err(HandlerError::Message("Expired transfer".into()));
    }
    Ok(UNIX_EPOCH + Duration::from_secs_f64(seconds))
}

fn parse_iso8601(value: &str) -> Option<f64> {
    let bytes = value.as_bytes();
    if bytes.len() < 20
        || bytes.get(4) != Some(&b'-')
        || bytes.get(7) != Some(&b'-')
        || bytes.get(10) != Some(&b'T')
        || bytes.get(13) != Some(&b':')
        || bytes.get(16) != Some(&b':')
    {
        return None;
    }
    let number = |start: usize, length: usize| -> Option<i64> {
        let slice = bytes.get(start..start + length)?;
        slice.iter().try_fold(0i64, |value, byte| {
            byte.is_ascii_digit()
                .then_some(value * 10 + i64::from(byte - b'0'))
        })
    };
    let year = number(0, 4)?;
    let month = number(5, 2)?;
    let day = number(8, 2)?;
    let hour = number(11, 2)?;
    let minute = number(14, 2)?;
    let second = number(17, 2)?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    let mut cursor = 19;
    let mut fraction = 0.0;
    if bytes.get(cursor) == Some(&b'.') {
        cursor += 1;
        let start = cursor;
        while bytes.get(cursor).is_some_and(u8::is_ascii_digit) {
            cursor += 1;
        }
        if cursor == start {
            return None;
        }
        let digits = std::str::from_utf8(&bytes[start..cursor])
            .ok()?
            .parse::<f64>()
            .ok()?;
        fraction = digits / 10f64.powi((cursor - start) as i32);
    }
    let (offset_hours, offset_minutes) = match bytes.get(cursor) {
        Some(b'Z') => (0, 0),
        Some(b'+' | b'-') if bytes.len() >= cursor + 6 && bytes[cursor + 3] == b':' => {
            let sign = if bytes[cursor] == b'+' { 1 } else { -1 };
            (
                sign * number(cursor + 1, 2)? as i32,
                sign * number(cursor + 4, 2)? as i32,
            )
        }
        _ => return None,
    };
    let adjusted_month = month + if month <= 2 { -12 } else { 0 };
    let adjusted_year = year - if month <= 2 { 1 } else { 0 };
    let days = 365 * adjusted_year + adjusted_year / 4 - adjusted_year / 100
        + adjusted_year / 400
        + (153 * (adjusted_month - 3) + 2) / 5
        + day
        - 1
        - 719468;
    Some(
        (days * 86400 + hour * 3600 + minute * 60 + second) as f64 + fraction
            - f64::from(offset_hours * 3600 + offset_minutes * 60),
    )
}

pub fn parse_range(value: Option<&str>, size: u64) -> Result<(u64, u64, u16), HandlerError> {
    let Some(value) = value else {
        return Ok((0, size, 200));
    };
    let Some(value) = value.strip_prefix("bytes=") else {
        return Err(HandlerError::Message("Unsatisfiable byte range".into()));
    };
    let Some((first, last)) = value.split_once('-') else {
        return Err(HandlerError::Message("Unsatisfiable byte range".into()));
    };
    if value.matches('-').count() != 1 || size == 0 || (first.is_empty() && last.is_empty()) {
        return Err(HandlerError::Message("Unsatisfiable byte range".into()));
    }
    let (start, end) = if first.is_empty() {
        let count = last
            .parse::<u64>()
            .map_err(|_| HandlerError::Message("Unsatisfiable byte range".into()))?;
        if count == 0 {
            return Err(HandlerError::Message("Unsatisfiable byte range".into()));
        }
        (size.saturating_sub(count), size - 1)
    } else {
        let start = first
            .parse::<u64>()
            .map_err(|_| HandlerError::Message("Unsatisfiable byte range".into()))?;
        let end = if last.is_empty() {
            size - 1
        } else {
            last.parse::<u64>()
                .map_err(|_| HandlerError::Message("Unsatisfiable byte range".into()))?
                .min(size - 1)
        };
        (start, end)
    };
    if start >= size || end < start {
        return Err(HandlerError::Message("Unsatisfiable byte range".into()));
    }
    Ok((start, end - start + 1, 206))
}

fn parse_transfer_action(
    _job_action: Option<&str>,
    payload_action: Option<&str>,
) -> Result<FilesystemAction, HandlerError> {
    match payload_action {
        Some("sync" | "read") => Ok(FilesystemAction::Read),
        Some("inspect") => Ok(FilesystemAction::Inspect),
        Some("delete") => Ok(FilesystemAction::Delete),
        Some(_) | None => Err(HandlerError::Message("Unsupported transfer action".into())),
    }
}

async fn execute_transfer(
    helper: &agent_rust_core::helper_client::HelperClient,
    client: &ProtocolClient,
    identity: &StoredIdentity,
    job: HandlerJob,
) -> Result<Value, HandlerError> {
    let object = job.payload.as_object().ok_or_else(|| {
        HandlerError::Message("filesystem.transfer payload must be an object".into())
    })?;
    let source = object
        .get("source")
        .and_then(Value::as_str)
        .ok_or_else(|| HandlerError::Message("Invalid audio source".into()))?
        .to_owned();
    let relative_path = object
        .get("relativePath")
        .and_then(Value::as_str)
        .or_else(|| object.get("objectKey").and_then(Value::as_str))
        .ok_or_else(|| HandlerError::Message("Invalid audio path".into()))?;
    let relative_path = relative_path
        .strip_prefix("/var/lib/mnscloud/files/")
        .unwrap_or(relative_path)
        .to_owned();
    let action = parse_transfer_action(
        job.action.as_deref(),
        object.get("action").and_then(Value::as_str),
    )?;
    let deadline_at = deadline(object.get("expiresAt"))?;
    let expected = object
        .get("expectedSha256")
        .and_then(Value::as_str)
        .map(str::to_owned);
    if !matches!(action, FilesystemAction::Read) {
        let response = helper_call(
            helper,
            Operation::Filesystem {
                action,
                source,
                relative_path,
                offset: 0,
                length: 0,
                expected_sha256: expected,
            },
            deadline_at,
        )
        .await?;
        return filesystem_result(response);
    }
    check_deadline(deadline_at)?;
    let metadata = helper_call(
        helper,
        Operation::Filesystem {
            action: FilesystemAction::Read,
            source: source.clone(),
            relative_path: relative_path.clone(),
            offset: 0,
            length: 0,
            expected_sha256: None,
        },
        deadline_at,
    )
    .await?;
    let stored_identity = identity;
    let identity = filesystem_identity(&metadata)?;
    let size = identity.2;
    let range = parse_range(object.get("range").and_then(Value::as_str), size)?;
    let first_len = range.1.min(FILESYSTEM_TRANSFER_CHUNK_BYTES);
    check_deadline(deadline_at)?;
    let first = helper_call(
        helper,
        Operation::Filesystem {
            action: FilesystemAction::Read,
            source: source.clone(),
            relative_path: relative_path.clone(),
            offset: range.0,
            length: first_len,
            expected_sha256: None,
        },
        deadline_at,
    )
    .await?;
    let (first_identity, first_data) = filesystem_chunk(&first)?;
    if first_identity != identity {
        return Err(HandlerError::Message("Audio file changed".into()));
    }
    let first_len = first_data.len() as u64;
    let range_end = range.0 + range.1;
    let stream = stream::try_unfold(
        (
            first_data,
            first_len,
            range_end,
            source,
            relative_path,
            helper.clone(),
            deadline_at,
            identity,
        ),
        move |(first, offset, end, source, path, helper, deadline_at, identity)| async move {
            if !first.is_empty() {
                return Ok(Some((
                    first,
                    (
                        Vec::new(),
                        offset,
                        end,
                        source,
                        path,
                        helper,
                        deadline_at,
                        identity,
                    ),
                )));
            }
            if offset >= end {
                let metadata = helper_call(
                    &helper,
                    Operation::Filesystem {
                        action: FilesystemAction::Read,
                        source,
                        relative_path: path,
                        offset: 0,
                        length: 0,
                        expected_sha256: None,
                    },
                    deadline_at,
                )
                .await
                .map_err(|e| io::Error::other(e.to_string()))?;
                if filesystem_identity(&metadata).map_err(|e| io::Error::other(e.to_string()))?
                    != identity
                {
                    return Err(io::Error::other("Audio file changed"));
                }
                return Ok(None);
            }
            if SystemTime::now() >= deadline_at {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "Transfer deadline exceeded",
                ));
            }
            let remaining = end - offset;
            let length = remaining.min(FILESYSTEM_TRANSFER_CHUNK_BYTES);
            let response = helper_call(
                &helper,
                Operation::Filesystem {
                    action: FilesystemAction::Read,
                    source: source.clone(),
                    relative_path: path.clone(),
                    offset,
                    length,
                    expected_sha256: None,
                },
                deadline_at,
            )
            .await
            .map_err(|e| io::Error::other(e.to_string()))?;
            let (chunk_identity, data) =
                filesystem_chunk(&response).map_err(|e| io::Error::other(e.to_string()))?;
            if data.len() as u64 != length || chunk_identity != identity {
                return Err(io::Error::other("Audio file changed"));
            }
            let next = offset + length;
            Ok(Some((
                data,
                (
                    Vec::new(),
                    next,
                    end,
                    source,
                    path,
                    helper,
                    deadline_at,
                    identity,
                ),
            )))
        },
    );
    client
        .transfer_source(
            &job.job_uuid,
            stored_identity,
            job.lease_token
                .as_deref()
                .ok_or_else(|| HandlerError::Message("lease token is required".to_string()))?,
            size,
            range.0,
            range.2,
            range.1,
            stream,
        )
        .await
        .map_err(|e| HandlerError::Message(e.to_string()))?;
    Ok(serde_json::json!({"exists": true, "sizeBytes": size, "bytes": range.1}))
}

fn filesystem_identity(
    response: &agent_rust_helper::Response,
) -> Result<(u64, u64, u64, i64), HandlerError> {
    let Some(ResultValue::Filesystem(result)) = &response.result else {
        return Err(HandlerError::Message(
            "helper returned an unexpected filesystem result".into(),
        ));
    };
    Ok((
        result
            .dev
            .ok_or_else(|| HandlerError::Message("missing file device".into()))?,
        result
            .ino
            .ok_or_else(|| HandlerError::Message("missing file inode".into()))?,
        result
            .size_bytes
            .ok_or_else(|| HandlerError::Message("missing file size".into()))?,
        result
            .mtime_ns
            .ok_or_else(|| HandlerError::Message("missing file modification time".into()))?,
    ))
}
/// File identity as (device, inode, size, modification time in nanoseconds).
type FileIdentity = (u64, u64, u64, i64);

fn filesystem_chunk(
    response: &agent_rust_helper::Response,
) -> Result<(FileIdentity, Vec<u8>), HandlerError> {
    let identity = filesystem_identity(response)?;
    let data = match &response.result {
        Some(ResultValue::Filesystem(result)) => result.data.clone().unwrap_or_default(),
        _ => Vec::new(),
    };
    Ok((identity, data))
}
fn filesystem_result(response: agent_rust_helper::Response) -> Result<Value, HandlerError> {
    match response.result {
        Some(ResultValue::Filesystem(result)) => {
            serde_json::to_value(result).map_err(|e| HandlerError::Message(e.to_string()))
        }
        _ => Err(HandlerError::Message(
            "helper returned an unexpected filesystem result".into(),
        )),
    }
}

fn check_deadline(deadline: SystemTime) -> Result<(), HandlerError> {
    if SystemTime::now() >= deadline {
        return Err(HandlerError::Message("Transfer deadline exceeded".into()));
    }
    Ok(())
}

async fn helper_call(
    helper: &agent_rust_core::helper_client::HelperClient,
    operation: Operation,
    deadline: SystemTime,
) -> Result<agent_rust_helper::Response, HandlerError> {
    let remaining = deadline
        .duration_since(SystemTime::now())
        .map_err(|_| HandlerError::Message("Transfer deadline exceeded".into()))?;
    tokio::time::timeout(remaining, helper.call(operation))
        .await
        .map_err(|_| HandlerError::Message("Transfer deadline exceeded".into()))?
        .map_err(|e| HandlerError::Message(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parses_single_ranges() {
        assert_eq!(parse_range(None, 10).unwrap(), (0, 10, 200));
        assert_eq!(parse_range(Some("bytes=2-5"), 10).unwrap(), (2, 4, 206));
        assert_eq!(parse_range(Some("bytes=-3"), 10).unwrap(), (7, 3, 206));
        assert!(parse_range(Some("bytes=1-2,4-5"), 10).is_err());
    }

    #[test]
    fn validates_and_translates_payload_actions_without_a_default() {
        assert_eq!(
            parse_transfer_action(Some("delete"), Some("sync")).unwrap(),
            FilesystemAction::Read
        );
        assert_eq!(
            parse_transfer_action(Some("read"), Some("delete")).unwrap(),
            FilesystemAction::Delete
        );
        assert_eq!(
            parse_transfer_action(Some("delete"), Some("read")).unwrap(),
            FilesystemAction::Read,
            "the payload action must take precedence over the leased job action"
        );
        assert!(parse_transfer_action(None, None).is_err());
        assert!(parse_transfer_action(Some("sync"), Some("unknown")).is_err());
    }

    #[test]
    fn filesystem_identity_includes_device_inode_size_and_mtime() {
        let response = agent_rust_helper::Response {
            result: Some(ResultValue::Filesystem(
                agent_rust_helper::FilesystemResult {
                    exists: true,
                    dev: Some(7),
                    ino: Some(11),
                    size_bytes: Some(13),
                    sha256: None,
                    bytes: Some(0),
                    data: Some(Vec::new()),
                    mtime_ns: Some(17),
                },
            )),
            error: None,
        };
        assert_eq!(filesystem_identity(&response).unwrap(), (7, 11, 13, 17));
    }
}
