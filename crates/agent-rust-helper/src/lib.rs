use serde::{de::DeserializeOwned, Deserialize, Serialize};
use thiserror::Error;

/// Maximum serialized request body, excluding the four-byte big-endian length prefix.
pub const MAX_REQUEST_BYTES: usize = 64 * 1024;
/// Maximum serialized response body, excluding the length prefix: 1 MiB output plus the
/// 64 KiB helper envelope allowance used by the Windows helper.
pub const MAX_RESPONSE_BYTES: usize = 1024 * 1024 + 64 * 1024;
pub const MAX_OUTPUT_BYTES: usize = MAX_RESPONSE_BYTES;

#[derive(Debug, Error)]
pub enum FrameError {
    #[error("failed to serialize helper frame: {0}")]
    Serialize(#[source] serde_json::Error),
    #[error("failed to deserialize helper frame: {0}")]
    Deserialize(#[source] serde_json::Error),
    #[error("helper frame body is {length} bytes, exceeding the {limit}-byte limit")]
    BodyTooLarge { length: usize, limit: usize },
    #[error("helper frame body length {length} cannot fit in a u32 length prefix")]
    LengthOverflow { length: usize },
    #[error("helper frame has a truncated length prefix: {actual} of 4 bytes")]
    TruncatedLengthPrefix { actual: usize },
    #[error("helper frame declares a {length}-byte body, exceeding the {limit}-byte limit")]
    DeclaredBodyTooLarge { length: usize, limit: usize },
    #[error("helper frame body is truncated: expected {expected} bytes, got {actual}")]
    TruncatedBody { expected: usize, actual: usize },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum Operation {
    ServiceRestart {
        unit: String,
    },
    PackageInstall {
        name: String,
        version: Option<String>,
    },
    NftApply {
        ruleset_digest: String,
    },
    ProductUpdate {
        product: String,
        reference: String,
    },
    SchemaApply {
        plan_digest: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Request {
    pub operation: Operation,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Response {
    pub ok: bool,
    pub message: String,
}

pub fn encode_request(request: &Request) -> Result<Vec<u8>, FrameError> {
    encode_frame(request, MAX_REQUEST_BYTES)
}

pub fn encode_response(response: &Response) -> Result<Vec<u8>, FrameError> {
    encode_frame(response, MAX_RESPONSE_BYTES)
}

/// Encode a length-prefixed frame. `limit` applies to the body, not the four-byte envelope.
pub fn encode_frame<T: Serialize>(value: &T, limit: usize) -> Result<Vec<u8>, FrameError> {
    let body = serde_json::to_vec(value).map_err(FrameError::Serialize)?;
    if body.len() > limit {
        return Err(FrameError::BodyTooLarge {
            length: body.len(),
            limit,
        });
    }
    let length =
        u32::try_from(body.len()).map_err(|_| FrameError::LengthOverflow { length: body.len() })?;
    let mut frame = length.to_be_bytes().to_vec();
    frame.extend(body);
    Ok(frame)
}

/// Decode a length-prefixed frame without allocating until its declared body is validated.
pub fn decode_frame<T: DeserializeOwned>(frame: &[u8], limit: usize) -> Result<T, FrameError> {
    if frame.len() < 4 {
        return Err(FrameError::TruncatedLengthPrefix {
            actual: frame.len(),
        });
    }
    let length = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]) as usize;
    if length > limit {
        return Err(FrameError::DeclaredBodyTooLarge { length, limit });
    }
    let body = &frame[4..];
    if body.len() < length {
        return Err(FrameError::TruncatedBody {
            expected: length,
            actual: body.len(),
        });
    }
    serde_json::from_slice(&body[..length]).map_err(FrameError::Deserialize)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request_with_unit(unit: String) -> Request {
        Request {
            operation: Operation::ServiceRestart { unit },
        }
    }

    #[test]
    fn frames_typed_operation() {
        let request = request_with_unit("example.service".into());
        let encoded = encode_request(&request).expect("request should encode");
        assert!(encoded.len() < MAX_REQUEST_BYTES);
        let decoded: Request =
            decode_frame(&encoded, MAX_REQUEST_BYTES).expect("request should decode");
        assert_eq!(decoded, request);
    }

    #[test]
    fn limits_are_body_limits() {
        assert_eq!(MAX_REQUEST_BYTES, 65_536);
        assert_eq!(MAX_RESPONSE_BYTES, 1_114_112);
    }

    #[test]
    fn accepts_body_at_limit_and_rejects_body_at_limit_plus_one() {
        let at_limit = serde_json::value::Value::String("x".repeat(65_534));
        assert_eq!(
            encode_frame(&at_limit, MAX_REQUEST_BYTES)
                .expect("limit should encode")
                .len(),
            MAX_REQUEST_BYTES + 4
        );
        let over_limit = serde_json::value::Value::String("x".repeat(65_535));
        assert!(matches!(
            encode_frame(&over_limit, MAX_REQUEST_BYTES),
            Err(FrameError::BodyTooLarge { .. })
        ));
    }

    #[test]
    fn rejects_truncated_prefix() {
        assert!(matches!(
            decode_frame::<Request>(&[0, 1, 2], MAX_REQUEST_BYTES),
            Err(FrameError::TruncatedLengthPrefix { actual: 3 })
        ));
    }

    #[test]
    fn rejects_declared_length_over_limit_before_body_access() {
        let length = (MAX_REQUEST_BYTES + 1) as u32;
        assert!(matches!(
            decode_frame::<Request>(&length.to_be_bytes(), MAX_REQUEST_BYTES),
            Err(FrameError::DeclaredBodyTooLarge { .. })
        ));
    }

    #[test]
    fn rejects_truncated_body() {
        let frame = [0, 0, 0, 5, b'{', b'}'];
        assert!(matches!(
            decode_frame::<Request>(&frame, MAX_REQUEST_BYTES),
            Err(FrameError::TruncatedBody {
                expected: 5,
                actual: 2
            })
        ));
    }
}
