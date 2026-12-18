use serde::{Deserialize, Serialize};

pub const MAX_REQUEST_BYTES: usize = 64 * 1024;
pub const MAX_OUTPUT_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum Operation {
    ServiceRestart { unit: String },
    PackageInstall { name: String, version: Option<String> },
    NftApply { ruleset_digest: String },
    ProductUpdate { product: String, reference: String },
    SchemaApply { plan_digest: String },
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

pub fn encode_request(request: &Request) -> Result<Vec<u8>, serde_json::Error> {
    encode_frame(request, MAX_REQUEST_BYTES)
}

pub fn encode_response(response: &Response) -> Result<Vec<u8>, serde_json::Error> {
    encode_frame(response, MAX_OUTPUT_BYTES)
}

pub fn encode_frame<T: Serialize>(value: &T, limit: usize) -> Result<Vec<u8>, serde_json::Error> {
    let body = serde_json::to_vec(value)?;
    assert!(body.len() <= limit, "helper frame exceeds configured limit");
    let length = u32::try_from(body.len()).expect("configured helper frame limit fits u32");
    let mut frame = length.to_be_bytes().to_vec();
    frame.extend(body);
    Ok(frame)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_typed_operation() {
        let request = Request {
            operation: Operation::ServiceRestart {
                unit: "example.service".into(),
            },
        };
        let encoded = encode_request(&request).unwrap();
        assert!(encoded.len() < MAX_REQUEST_BYTES);
        assert_eq!(
            u32::from_be_bytes(encoded[..4].try_into().unwrap()) as usize,
            encoded.len() - 4
        );
        assert!(String::from_utf8(encoded[4..].to_vec()).unwrap().contains("ServiceRestart"));
    }

    #[test]
    fn limits_are_explicit() {
        assert_eq!(MAX_REQUEST_BYTES, 65_536);
        assert_eq!(MAX_OUTPUT_BYTES, 1_048_576);
    }
}
