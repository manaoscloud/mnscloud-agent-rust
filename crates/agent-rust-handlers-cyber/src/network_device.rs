//! Read-only SNMP inventory for `cyber.security.network-device.collect`.
//!
//! This module deliberately owns the complete SNMP wire implementation.  It does not invoke a
//! helper or an external binary: an unprivileged process may send UDP datagrams to port 161.

use aes::cipher::{BlockEncrypt, KeyInit};
use agent_rust_core::{client::ProtocolClient, identity::StoredIdentity};
use agent_rust_handlers_base::{
    CapabilityHandler, HandlerError, HandlerFuture, HandlerJob, ProgressReporter,
};
use hmac::{Hmac, Mac};
use serde_json::{Map, Value};
use sha1::{Digest, Sha1};
use sha2::Sha256;
use std::{
    collections::BTreeMap,
    fmt,
    future::Future,
    net::IpAddr,
    pin::Pin,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    net::UdpSocket,
    time::{timeout_at, Instant as TokioInstant},
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const NETWORK_DEVICE_COMMAND: &str = "cyber.security.network-device.collect";
pub const NETWORK_DEVICE_CAPABILITY: &str = "cyber.security.network-device.v1";
pub const NETWORK_DEVICE_FAILURE: &str = "CYBER_NETWORK_DEVICE_FAILED";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Vendor {
    MikrotikRouteros,
    FortinetFortios,
    CiscoIosxe,
    CiscoAsa,
    JuniperJunos,
    PaloaltoPanos,
    SonicwallSonicos,
    Other,
}

impl Vendor {
    fn as_str(self) -> &'static str {
        match self {
            Self::MikrotikRouteros => "mikrotik_routeros",
            Self::FortinetFortios => "fortinet_fortios",
            Self::CiscoIosxe => "cisco_iosxe",
            Self::CiscoAsa => "cisco_asa",
            Self::JuniperJunos => "juniper_junos",
            Self::PaloaltoPanos => "paloalto_panos",
            Self::SonicwallSonicos => "sonicwall_sonicos",
            Self::Other => "other",
        }
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Secret(Zeroizing<String>);
impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

#[derive(Clone)]
pub enum Credentials {
    V2c {
        community: Secret,
    },
    V3 {
        user: Zeroizing<String>,
        auth_protocol: AuthProtocol,
        auth_password: Secret,
        priv_protocol: PrivProtocol,
        priv_password: Option<Secret>,
    },
}
impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::V2c { .. } => f
                .debug_struct("V2c")
                .field("community", &"[redacted]")
                .finish(),
            Self::V3 {
                user,
                auth_protocol,
                priv_protocol,
                ..
            } => f
                .debug_struct("V3")
                .field("user", user)
                .field("auth_protocol", auth_protocol)
                .field("priv_protocol", priv_protocol)
                .finish(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthProtocol {
    Sha,
    Sha256,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivProtocol {
    Aes,
    None,
}
#[derive(Debug, Clone)]
pub struct DeviceTarget {
    pub device_uuid: String,
    pub address: String,
    pub port: u16,
    pub credentials: Credentials,
}
#[derive(Debug, Clone, PartialEq)]
pub struct DeviceResult {
    pub network_device: u8,
    pub device_uuid: String,
    pub sys_name: Option<String>,
    pub sys_descr: Option<String>,
    pub sys_object_id: Option<String>,
    pub vendor: Vendor,
    pub model: Option<String>,
    pub version: Option<String>,
    pub uptime_seconds: Option<u64>,
    pub duration_ms: u128,
}
impl serde::Serialize for DeviceResult {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let mut map = serializer.serialize_map(Some(10))?;
        map.serialize_entry("networkDevice", &self.network_device)?;
        map.serialize_entry("deviceUUID", &self.device_uuid)?;
        map.serialize_entry("sysName", &self.sys_name)?;
        map.serialize_entry("sysDescr", &self.sys_descr)?;
        map.serialize_entry("sysObjectId", &self.sys_object_id)?;
        map.serialize_entry("vendor", self.vendor.as_str())?;
        map.serialize_entry("model", &self.model)?;
        map.serialize_entry("version", &self.version)?;
        map.serialize_entry("durationMs", &self.duration_ms)?;
        map.serialize_entry("uptimeSeconds", &self.uptime_seconds)?;
        map.end()
    }
}

#[derive(Debug, thiserror::Error)]
pub enum NetworkDeviceError {
    #[error("{0}")]
    Message(String),
}
type Result<T> = std::result::Result<T, NetworkDeviceError>;
pub type ResponseValidator = Arc<dyn Fn(&[u8]) -> bool + Send + Sync>;
type TransportFuture<'a> = Pin<Box<dyn Future<Output = Result<Zeroizing<Vec<u8>>>> + Send + 'a>>;
pub trait Transport: Send + Sync {
    fn send<'a>(
        &'a self,
        address: &'a str,
        port: u16,
        packet: &'a [u8],
        validator: &'a ResponseValidator,
    ) -> TransportFuture<'a>;
}

#[derive(Debug, Clone, Copy)]
struct Tag;
impl Tag {
    const INTEGER: u8 = 2;
    const OCTETS: u8 = 4;
    const NULL: u8 = 5;
    const OID: u8 = 6;
    const SEQUENCE: u8 = 0x30;
    const TIMETICKS: u8 = 0x43;
    const GET: u8 = 0xa0;
    const RESPONSE: u8 = 0xa2;
    const REPORT: u8 = 0xa8;
}
fn ber_len(len: usize) -> Vec<u8> {
    if len < 128 {
        vec![u8::try_from(len).unwrap_or(0)]
    } else {
        let mut bytes = Vec::new();
        let mut n = len;
        while n > 0 {
            bytes.push(u8::try_from(n & 255).unwrap_or(0));
            n >>= 8;
        }
        bytes.reverse();
        let mut out = vec![0x80 | u8::try_from(bytes.len()).unwrap_or(0)];
        out.extend(bytes);
        out
    }
}
fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend(ber_len(value.len()));
    out.extend(value);
    out
}
fn join(parts: &[Vec<u8>]) -> Vec<u8> {
    parts.iter().flat_map(|part| part.iter().copied()).collect()
}
fn sequence(parts: &[Vec<u8>]) -> Vec<u8> {
    tlv(Tag::SEQUENCE, &join(parts))
}
pub fn encode_integer(value: i32) -> Vec<u8> {
    let mut bytes = value.to_be_bytes().to_vec();
    while bytes.len() > 1
        && ((bytes[0] == 0 && bytes[1] & 0x80 == 0) || (bytes[0] == 0xff && bytes[1] & 0x80 != 0))
    {
        bytes.remove(0);
    }
    tlv(Tag::INTEGER, &bytes)
}
fn encode_octets(value: &[u8]) -> Vec<u8> {
    tlv(Tag::OCTETS, value)
}
pub fn encode_oid(oid: &str) -> Result<Vec<u8>> {
    let parts = oid
        .split('.')
        .map(|part| {
            part.parse::<u64>()
                .map_err(|_| NetworkDeviceError::Message(format!("Invalid OID {oid}")))
        })
        .collect::<Result<Vec<_>>>()?;
    if parts.len() < 2 || parts[0] > 2 || (parts[0] < 2 && parts[1] > 39) {
        return Err(NetworkDeviceError::Message(format!("Invalid OID {oid}")));
    }
    let first = parts[0]
        .checked_mul(40)
        .and_then(|value| value.checked_add(parts[1]))
        .ok_or_else(|| NetworkDeviceError::Message("Invalid OID arc".into()))?;
    let mut body = encode_base128(first)?;
    for arc in parts.into_iter().skip(2) {
        body.extend(encode_base128(arc)?);
    }
    Ok(tlv(Tag::OID, &body))
}
fn encode_base128(value: u64) -> Result<Vec<u8>> {
    let mut bytes = vec![u8::try_from(value & 0x7f)
        .map_err(|_| NetworkDeviceError::Message("Invalid OID arc".into()))?];
    let mut value = value >> 7;
    while value > 0 {
        bytes.push(
            0x80 | u8::try_from(value & 0x7f)
                .map_err(|_| NetworkDeviceError::Message("Invalid OID arc".into()))?,
        );
        value >>= 7;
    }
    bytes.reverse();
    Ok(bytes)
}

#[derive(Debug, Clone)]
pub struct Node {
    pub tag: u8,
    pub value: Vec<u8>,
    pub children: Vec<Node>,
    value_offset: usize,
}
impl Drop for Node {
    fn drop(&mut self) {
        self.value.zeroize();
    }
}
pub fn decode(data: &[u8]) -> Result<Node> {
    decode_at(data, 0).map(|(node, _)| node)
}
const MAX_BER_DEPTH: usize = 16;
fn decode_at(data: &[u8], offset: usize) -> Result<(Node, usize)> {
    decode_at_depth(data, offset, 0)
}
fn decode_at_depth(data: &[u8], offset: usize, depth: usize) -> Result<(Node, usize)> {
    if depth > MAX_BER_DEPTH {
        return Err(NetworkDeviceError::Message(
            "SNMP nesting is too deep".into(),
        ));
    }
    if offset.checked_add(2).is_none_or(|end| end > data.len()) {
        return Err(NetworkDeviceError::Message("Truncated SNMP message".into()));
    }
    let tag = data[offset];
    let first = data[offset + 1];
    let (len, start) = if first & 0x80 == 0 {
        (usize::from(first), offset + 2)
    } else {
        let count = usize::from(first & 0x7f);
        let length_end = offset
            .checked_add(2)
            .and_then(|value| value.checked_add(count));
        if count == 0 || count > 4 || length_end.is_none_or(|end| end > data.len()) {
            return Err(NetworkDeviceError::Message("Invalid SNMP length".into()));
        }
        let mut len = 0usize;
        let length_end =
            length_end.ok_or_else(|| NetworkDeviceError::Message("Invalid SNMP length".into()))?;
        for byte in &data[offset + 2..length_end] {
            len = len
                .checked_mul(256)
                .and_then(|n| n.checked_add(usize::from(*byte)))
                .ok_or_else(|| NetworkDeviceError::Message("Invalid SNMP length".into()))?;
        }
        (len, length_end)
    };
    let end = start
        .checked_add(len)
        .ok_or_else(|| NetworkDeviceError::Message("Invalid SNMP length".into()))?;
    if end > data.len() {
        return Err(NetworkDeviceError::Message("Truncated SNMP message".into()));
    }
    let value = data[start..end].to_vec();
    let mut children = Vec::new();
    if tag == Tag::SEQUENCE || (0xa0..=0xa8).contains(&tag) {
        let mut cursor = start;
        while cursor < end {
            let (child, next) = decode_at_depth(data, cursor, depth + 1)?;
            children.push(child);
            cursor = next;
        }
    }
    Ok((
        Node {
            tag,
            value,
            children,
            value_offset: start,
        },
        end,
    ))
}
fn int(node: &Node) -> Result<i64> {
    if node.value.is_empty() || node.value.len() > 8 {
        return Err(NetworkDeviceError::Message("Invalid SNMP INTEGER".into()));
    }
    let negative = node.value[0] & 0x80 != 0;
    let mut value = if negative { -1i64 } else { 0i64 };
    for byte in &node.value {
        value = value
            .checked_mul(256)
            .and_then(|value| value.checked_add(i64::from(*byte)))
            .ok_or_else(|| NetworkDeviceError::Message("SNMP INTEGER overflow".into()))?;
    }
    Ok(value)
}
fn uint(node: &Node) -> Result<u64> {
    if node.value.is_empty() || node.value.len() > 8 || node.value[0] & 0x80 != 0 {
        return Err(NetworkDeviceError::Message(
            "Invalid SNMP unsigned INTEGER".into(),
        ));
    }
    node.value.iter().try_fold(0u64, |value, byte| {
        value
            .checked_mul(256)
            .and_then(|value| value.checked_add(u64::from(*byte)))
            .ok_or_else(|| NetworkDeviceError::Message("SNMP unsigned INTEGER overflow".into()))
    })
}
fn oid_value(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    let first = u64::from(bytes[0]);
    let mut parts = vec![first / 40, first % 40];
    let mut value = 0u64;
    for byte in &bytes[1..] {
        let Some(next) = value
            .checked_mul(128)
            .and_then(|value| value.checked_add(u64::from(byte & 0x7f)))
        else {
            return String::new();
        };
        value = next;
        if byte & 0x80 == 0 {
            parts.push(value);
            value = 0;
        }
    }
    parts
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(".")
}
fn node(parent: &Node, index: usize) -> Result<&Node> {
    parent
        .children
        .get(index)
        .ok_or_else(|| NetworkDeviceError::Message("Unexpected SNMP message".into()))
}
fn printable(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes)
        .chars()
        .filter(|ch| *ch == '\t' || *ch == '\n' || (*ch >= ' ' && *ch != '\u{7f}'))
        .collect::<String>()
        .trim()
        .chars()
        .take(500)
        .collect()
}
fn binding(node: &Node) -> Result<Option<String>> {
    match node.tag {
        Tag::OCTETS => Ok(Some(printable(&node.value))),
        Tag::OID => Ok(Some(oid_value(&node.value))),
        Tag::INTEGER | Tag::TIMETICKS | 0x41 | 0x42 => Ok(Some(uint(node)?.to_string())),
        _ => Ok(None),
    }
}
fn read_pdu(pdu: &Node, request_id: i32) -> Result<BTreeMap<String, Option<String>>> {
    if pdu.tag == Tag::REPORT {
        return Err(NetworkDeviceError::Message("SNMP report".into()));
    }
    if pdu.tag != Tag::RESPONSE {
        return Err(NetworkDeviceError::Message("Unexpected SNMP answer".into()));
    }
    if int(node(pdu, 0)?)? != i64::from(request_id) {
        return Err(NetworkDeviceError::Message(
            "SNMP answer to another request".into(),
        ));
    }
    let status = int(node(pdu, 1)?)?;
    if status != 0 {
        return Err(NetworkDeviceError::Message(format!(
            "The device answered with SNMP error {status}"
        )));
    }
    let mut values = BTreeMap::new();
    for item in &node(pdu, 3)?.children {
        let key = oid_value(&node(item, 0)?.value);
        let value = if node(item, 1)?.tag == 0x80
            || node(item, 1)?.tag == 0x81
            || node(item, 1)?.tag == 0x82
        {
            None
        } else {
            binding(node(item, 1)?)?
        };
        values.insert(key, value);
    }
    Ok(values)
}
fn pdu(request_id: i32, oids: &[String]) -> Result<Vec<u8>> {
    let bindings = oids
        .iter()
        .map(|oid| encode_oid(oid).map(|encoded| sequence(&[encoded, tlv(Tag::NULL, &[])])))
        .collect::<Result<Vec<_>>>()?;
    Ok(tlv(
        Tag::GET,
        &join(&[
            encode_integer(request_id),
            encode_integer(0),
            encode_integer(0),
            sequence(&bindings),
        ]),
    ))
}
pub fn encode_v2c(community: &str, request_id: i32, oids: &[String]) -> Result<Vec<u8>> {
    Ok(sequence(&[
        encode_integer(1),
        encode_octets(community.as_bytes()),
        pdu(request_id, oids)?,
    ]))
}
pub fn decode_v2c(data: &[u8], request_id: i32) -> Result<BTreeMap<String, Option<String>>> {
    let message = decode(data)?;
    if int(node(&message, 0)?)? != 1 {
        return Err(NetworkDeviceError::Message(
            "Unexpected SNMP version".into(),
        ));
    }
    read_pdu(node(&message, 2)?, request_id)
}

#[derive(Clone)]
struct Engine {
    id: Vec<u8>,
    boots: u32,
    time: u32,
}
fn auth_info(protocol: AuthProtocol) -> (&'static str, usize) {
    match protocol {
        AuthProtocol::Sha => ("sha1", 12),
        AuthProtocol::Sha256 => ("sha256", 24),
    }
}
pub fn localize_key(protocol: AuthProtocol, password: &str, engine_id: &[u8]) -> Result<Vec<u8>> {
    if password.len() < 8 {
        return Err(NetworkDeviceError::Message(
            "SNMPv3 passwords need at least 8 characters".into(),
        ));
    }
    let mut block = Zeroizing::new([0u8; 64]);
    let password_bytes = password.as_bytes();
    match protocol {
        AuthProtocol::Sha => {
            // SHA-1 is mandated by SNMPv3 USM usmHMAC96SHA key localization (RFC 3414
            // A.2.2) for device interoperability; it is not used as a general hash.
            let mut hasher = Sha1::new(); // nosemgrep
            for offset in (0..1_048_576usize).step_by(64) {
                for (index, byte) in block.iter_mut().enumerate() {
                    *byte = password_bytes[(offset + index) % password_bytes.len()];
                }
                hasher.update(*block);
            }
            let ku = Zeroizing::new(hasher.finalize().to_vec());
            let mut h = Sha1::new(); // nosemgrep
            h.update(&*ku);
            h.update(engine_id);
            h.update(&*ku);
            Ok(h.finalize().to_vec())
        }
        AuthProtocol::Sha256 => {
            let mut hasher = Sha256::new();
            for offset in (0..1_048_576usize).step_by(64) {
                for (index, byte) in block.iter_mut().enumerate() {
                    *byte = password_bytes[(offset + index) % password_bytes.len()];
                }
                hasher.update(*block);
            }
            let ku = Zeroizing::new(hasher.finalize().to_vec());
            let mut h = Sha256::new();
            h.update(&*ku);
            h.update(engine_id);
            h.update(&*ku);
            Ok(h.finalize().to_vec())
        }
    }
}
fn aes_cfb(key: &[u8], iv: &[u8], input: &[u8], decrypt: bool) -> Result<Zeroizing<Vec<u8>>> {
    if key.len() < 16 || iv.len() != 16 {
        return Err(NetworkDeviceError::Message(
            "invalid SNMPv3 AES parameters".into(),
        ));
    }
    let cipher = aes::Aes128::new_from_slice(&key[..16])
        .map_err(|_| NetworkDeviceError::Message("invalid SNMPv3 AES key".into()))?;
    let mut feedback = [0u8; 16];
    feedback.copy_from_slice(iv);
    let mut output = Zeroizing::new(vec![0u8; input.len()]);
    for (offset, chunk) in input.chunks(16).enumerate() {
        let mut block = feedback.into();
        cipher.encrypt_block(&mut block);
        let mut next = [0u8; 16];
        for (index, byte) in chunk.iter().enumerate() {
            output[offset * 16 + index] = *byte ^ block[index];
            next[index] = if decrypt {
                *byte
            } else {
                output[offset * 16 + index]
            };
        }
        feedback = next;
    }
    Ok(output)
}
fn aes_iv(engine: Engine, salt: &[u8]) -> Result<[u8; 16]> {
    if salt.len() != 8 {
        return Err(NetworkDeviceError::Message(
            "invalid SNMPv3 privacy parameters".into(),
        ));
    }
    let mut iv = [0u8; 16];
    iv[..4].copy_from_slice(&engine.boots.to_be_bytes());
    iv[4..8].copy_from_slice(&engine.time.to_be_bytes());
    iv[8..].copy_from_slice(salt);
    Ok(iv)
}
fn hmac_digest(protocol: AuthProtocol, key: &[u8], data: &[u8]) -> Vec<u8> {
    match protocol {
        AuthProtocol::Sha => {
            let Ok(mut mac) = <Hmac<Sha1> as Mac>::new_from_slice(key) else {
                return Vec::new();
            };
            mac.update(data);
            mac.finalize().into_bytes().to_vec()
        }
        AuthProtocol::Sha256 => {
            let Ok(mut mac) = <Hmac<Sha256> as Mac>::new_from_slice(key) else {
                return Vec::new();
            };
            mac.update(data);
            mac.finalize().into_bytes().to_vec()
        }
    }
}
fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let difference = left
        .iter()
        .zip(right)
        .fold(0u8, |difference, (left, right)| difference | (left ^ right));
    difference == 0
}
fn usm_report_message(oid: &str) -> &'static str {
    match oid {
        "1.3.6.1.6.3.15.1.1.1.0" => "SNMPv3 security level not supported by the device",
        "1.3.6.1.6.3.15.1.1.2.0" => "SNMPv3 time window error",
        "1.3.6.1.6.3.15.1.1.3.0" => "Unknown SNMPv3 user",
        "1.3.6.1.6.3.15.1.1.5.0" => "Wrong SNMPv3 authentication password or protocol",
        "1.3.6.1.6.3.15.1.1.6.0" => "Wrong SNMPv3 privacy password or protocol",
        _ => "The device refused the SNMPv3 request",
    }
}
fn usm(engine: Engine, user: &str, auth: &[u8], priv_params: &[u8]) -> Vec<u8> {
    sequence(&[
        encode_octets(&engine.id),
        encode_unsigned_integer(engine.boots),
        encode_unsigned_integer(engine.time),
        encode_octets(user.as_bytes()),
        encode_octets(auth),
        encode_octets(priv_params),
    ])
}
fn encode_unsigned_integer(value: u32) -> Vec<u8> {
    let mut bytes = value.to_be_bytes().to_vec();
    while bytes.len() > 1 && bytes[0] == 0 {
        bytes.remove(0);
    }
    if bytes.first().is_some_and(|byte| byte & 0x80 != 0) {
        bytes.insert(0, 0);
    }
    tlv(Tag::INTEGER, &bytes)
}
// SNMPv3 message fields are encoded together; a struct would only rename them.
#[allow(clippy::too_many_arguments)]
fn encode_v3(
    credentials: Option<&Credentials>,
    engine: Engine,
    auth_key: Option<&[u8]>,
    priv_key: Option<&[u8]>,
    message_id: i32,
    request_id: i32,
    oids: &[String],
    salt: &[u8; 8],
) -> Result<Zeroizing<Vec<u8>>> {
    let (auth_protocol, priv_enabled, user) = match credentials {
        Some(Credentials::V3 {
            user,
            auth_protocol,
            priv_protocol,
            ..
        }) => (
            Some(*auth_protocol),
            *priv_protocol == PrivProtocol::Aes,
            user.as_str(),
        ),
        _ => (None, false, ""),
    };
    let flags =
        (if auth_protocol.is_some() { 1 } else { 0 }) | (if priv_enabled { 2 } else { 0 }) | 4;
    let scoped_plain = Zeroizing::new(sequence(&[
        encode_octets(&engine.id),
        encode_octets(&[]),
        pdu(request_id, oids)?,
    ]));
    let (data, priv_params): (Zeroizing<Vec<u8>>, Zeroizing<Vec<u8>>) = if priv_enabled {
        let key = priv_key
            .ok_or_else(|| NetworkDeviceError::Message("SNMPv3 privacy key missing".into()))?;
        (
            Zeroizing::new(salt.to_vec()),
            Zeroizing::new(encode_octets(&aes_cfb(
                key,
                &aes_iv(engine.clone(), salt[..].as_ref())?,
                &scoped_plain,
                false,
            )?)),
        )
    } else {
        (scoped_plain, Zeroizing::new(Vec::new()))
    };
    let header = sequence(&[
        encode_integer(message_id),
        encode_integer(65507),
        encode_octets(&[u8::try_from(flags).unwrap_or(0)]),
        encode_integer(3),
    ]);
    let build = |auth: &[u8]| {
        sequence(&[
            encode_integer(3),
            header.clone(),
            encode_octets(&usm(engine.clone(), user, auth, &priv_params)),
            data.to_vec(),
        ])
    };
    let mut packet = Zeroizing::new(build(&vec![
        0u8;
        auth_protocol.map_or(0, |p| auth_info(p).1)
    ]));
    if let (Some(protocol), Some(key)) = (auth_protocol, auth_key) {
        let digest = hmac_digest(protocol, key, &packet);
        packet = Zeroizing::new(build(&digest[..auth_info(protocol).1]));
    }
    Ok(packet)
}

struct UdpTransport;
impl Transport for UdpTransport {
    fn send<'a>(
        &'a self,
        address: &'a str,
        port: u16,
        packet: &'a [u8],
        validator: &'a ResponseValidator,
    ) -> TransportFuture<'a> {
        Box::pin(async move {
            let ip: IpAddr = address
                .parse()
                .map_err(|_| NetworkDeviceError::Message("invalid device address".into()))?;
            let socket = UdpSocket::bind(if ip.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" })
                .await
                .map_err(|error| {
                    NetworkDeviceError::Message(format!("SNMP socket failed: {error}"))
                })?;
            let target = (ip, port);
            let mut receive_error = None;
            for attempt in 0..2 {
                if let Err(error) = socket.send_to(packet, target).await {
                    if attempt == 1 {
                        return Err(NetworkDeviceError::Message(format!(
                            "SNMP request to {address}:{port} failed: {error}"
                        )));
                    }
                    continue;
                }
                let deadline = TokioInstant::now() + Duration::from_secs(3);
                let mut buffer = vec![0u8; 65535];
                loop {
                    match timeout_at(deadline, socket.recv_from(&mut buffer)).await {
                        Ok(Ok((length, remote))) if remote.ip() == ip && remote.port() == port => {
                            let response = Zeroizing::new(buffer[..length].to_vec());
                            if validator(&response) {
                                return Ok(response);
                            }
                        }
                        Ok(Ok(_)) => {}
                        Ok(Err(error)) => {
                            receive_error = Some(error.to_string());
                            break;
                        }
                        Err(_) => break,
                    }
                }
            }
            if let Some(error) = receive_error {
                Err(NetworkDeviceError::Message(format!(
                    "SNMP request to {address}:{port} failed: {error}"
                )))
            } else {
                Err(NetworkDeviceError::Message(format!(
                    "No SNMP answer from {address}:{port} (timeout): check the address, the UDP port, the firewall and the credential"
                )))
            }
        })
    }
}

pub fn allowed_address(address: &str) -> bool {
    let Ok(ip) = address.parse::<IpAddr>() else {
        return false;
    };
    if let IpAddr::V6(ipv6) = ip {
        if let Some(ipv4) = ipv6.to_ipv4() {
            return allowed_address(&ipv4.to_string());
        }
    }
    match ip {
        IpAddr::V4(ip) => {
            let [first, second, _, _] = ip.octets();
            first != 0 && first != 127 && first < 224 && !(first == 169 && second == 254)
        }
        IpAddr::V6(ip) => {
            !ip.is_unspecified()
                && !ip.is_loopback()
                && !ip.is_multicast()
                && (ip.segments()[0] & 0xffc0) != 0xfe80
        }
    }
}

struct Session<'a> {
    target: &'a DeviceTarget,
    transport: &'a dyn Transport,
    request_id: i32,
    engine: Option<Engine>,
    auth_key: Option<Zeroizing<Vec<u8>>>,
    priv_key: Option<Zeroizing<Vec<u8>>>,
}
impl<'a> Session<'a> {
    fn new(target: &'a DeviceTarget, transport: &'a dyn Transport) -> Result<Self> {
        let random = salt()?;
        let request_id =
            u32::from_be_bytes([random[0], random[1], random[2], random[3]]) & 0x3fff_fffe | 1;
        Ok(Self {
            target,
            transport,
            request_id: i32::try_from(request_id).unwrap_or(1),
            engine: None,
            auth_key: None,
            priv_key: None,
        })
    }
    fn next(&mut self) -> i32 {
        self.request_id = if self.request_id >= 0x3ffffffe {
            1
        } else {
            self.request_id + 1
        };
        self.request_id
    }
    async fn get(&mut self, oids: &[String]) -> Result<BTreeMap<String, Option<String>>> {
        match &self.target.credentials {
            Credentials::V2c { community } => {
                let id = self.next();
                let packet = Zeroizing::new(encode_v2c(&community.0, id, oids)?);
                // Accept only answers carrying the community we sent, for our request id.
                let expected = Zeroizing::new(community.0.as_bytes().to_vec());
                let validator: ResponseValidator = Arc::new(move |response| {
                    decode_v2c(response, id).is_ok()
                        && v2c_community_matches(response, expected.as_slice())
                });
                let response = self
                    .transport
                    .send(&self.target.address, self.target.port, &packet, &validator)
                    .await?;
                decode_v2c(&response, id)
            }
            Credentials::V3 {
                user: _,
                auth_protocol,
                auth_password,
                priv_protocol,
                priv_password,
            } => {
                if self.engine.is_none() {
                    let id = self.next();
                    let packet = encode_v3(
                        None,
                        Engine {
                            id: Vec::new(),
                            boots: 0,
                            time: 0,
                        },
                        None,
                        None,
                        id,
                        id,
                        &[],
                        &[0; 8],
                    )?;
                    let validator: ResponseValidator =
                        Arc::new(move |response| decode_v3_engine(response, id).is_ok());
                    let response = self
                        .transport
                        .send(&self.target.address, self.target.port, &packet, &validator)
                        .await?;
                    let engine = decode_v3_engine(&response, id)?;
                    self.auth_key = Some(Zeroizing::new(localize_key(
                        *auth_protocol,
                        auth_password.as_str(),
                        &engine.id,
                    )?));
                    self.priv_key = if *priv_protocol == PrivProtocol::Aes {
                        Some(Zeroizing::new(localize_key(
                            *auth_protocol,
                            priv_password.as_ref().map_or("", Secret::as_str),
                            &engine.id,
                        )?))
                    } else {
                        None
                    };
                    self.engine = Some(engine);
                }
                for attempt in 0..2 {
                    let engine = self.engine.clone().ok_or_else(|| {
                        NetworkDeviceError::Message("SNMPv3 engine discovery failed".into())
                    })?;
                    let id = self.next();
                    let salt = salt()?;
                    let packet = encode_v3(
                        Some(&self.target.credentials),
                        engine.clone(),
                        self.auth_key.as_ref().map(|key| key.as_slice()),
                        self.priv_key.as_ref().map(|key| key.as_slice()),
                        id,
                        id,
                        oids,
                        &salt,
                    )?;
                    let credentials = self.target.credentials.clone();
                    let auth_key = self.auth_key.clone();
                    let priv_key = self.priv_key.clone();
                    let sent = Instant::now();
                    let expected_engine = engine.clone();
                    let validator: ResponseValidator = Arc::new(move |response| {
                        let Ok(answer) = decode_v3(
                            response,
                            Some(&credentials),
                            auth_key.as_ref().map(|key| key.as_slice()),
                            priv_key.as_ref().map(|key| key.as_slice()),
                            id,
                        ) else {
                            return false;
                        };
                        answer.report.is_some()
                            || (answer.engine.boots == expected_engine.boots
                                && answer.engine.time.abs_diff(expected_engine.time)
                                    <= 150u32.saturating_add(
                                        u32::try_from(sent.elapsed().as_secs()).unwrap_or(u32::MAX),
                                    ))
                    });
                    let response = self
                        .transport
                        .send(&self.target.address, self.target.port, &packet, &validator)
                        .await?;
                    let answer = decode_v3(
                        &response,
                        Some(&self.target.credentials),
                        self.auth_key.as_ref().map(|key| key.as_slice()),
                        self.priv_key.as_ref().map(|key| key.as_slice()),
                        id,
                    )?;
                    if let Some(report) = answer.report {
                        if answer.engine.id != engine.id {
                            return Err(NetworkDeviceError::Message(
                                "SNMPv3 answer from another engine".into(),
                            ));
                        }
                        if report == "1.3.6.1.6.3.15.1.1.2.0" && attempt == 0 {
                            self.engine = Some(answer.engine);
                            continue;
                        }
                        return Err(NetworkDeviceError::Message(
                            usm_report_message(&report).into(),
                        ));
                    }
                    if answer.engine.id != engine.id {
                        return Err(NetworkDeviceError::Message(
                            "SNMPv3 answer from another engine".into(),
                        ));
                    }
                    let elapsed = u32::try_from(sent.elapsed().as_secs()).unwrap_or(u32::MAX);
                    if answer.engine.boots != engine.boots
                        || answer.engine.time.abs_diff(engine.time) > 150u32.saturating_add(elapsed)
                    {
                        return Err(NetworkDeviceError::Message(
                            "SNMPv3 answer outside the time window".into(),
                        ));
                    }
                    return Ok(answer.values);
                }
                Err(NetworkDeviceError::Message(
                    "SNMPv3 time window error".into(),
                ))
            }
        }
    }
}
impl Secret {
    fn as_str(&self) -> &str {
        &self.0
    }
}
fn salt() -> Result<[u8; 8]> {
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes)
        .map_err(|error| NetworkDeviceError::Message(format!("SNMP randomness failed: {error}")))?;
    Ok(bytes)
}
fn decode_v3_engine(data: &[u8], request_id: i32) -> Result<Engine> {
    let message = decode(data)?;
    if int(node(&message, 0)?)? != 3 {
        return Err(NetworkDeviceError::Message(
            "Unexpected SNMP version".into(),
        ));
    }
    if v3_message_id(&message)? != request_id {
        return Err(NetworkDeviceError::Message(
            "SNMP answer to another request".into(),
        ));
    }
    let usm = decode(&node(&message, 2)?.value)?;
    let engine = Engine {
        id: node(&usm, 0)?.value.clone(),
        boots: u32::try_from(uint(node(&usm, 1)?)?)
            .map_err(|_| NetworkDeviceError::Message("Invalid SNMP engine boots".into()))?,
        time: u32::try_from(uint(node(&usm, 2)?)?)
            .map_err(|_| NetworkDeviceError::Message("Invalid SNMP engine time".into()))?,
    };
    if engine.id.is_empty() {
        return Err(NetworkDeviceError::Message(
            "The device did not report its SNMPv3 engine".into(),
        ));
    }
    Ok(engine)
}
struct V3Answer {
    engine: Engine,
    values: BTreeMap<String, Option<String>>,
    report: Option<String>,
}
fn decode_v3(
    data: &[u8],
    credentials: Option<&Credentials>,
    auth_key: Option<&[u8]>,
    priv_key: Option<&[u8]>,
    request_id: i32,
) -> Result<V3Answer> {
    let message = decode(data)?;
    if int(node(&message, 0)?)? != 3 {
        return Err(NetworkDeviceError::Message(
            "Unexpected SNMP version".into(),
        ));
    }
    if v3_message_id(&message)? != request_id {
        return Err(NetworkDeviceError::Message(
            "SNMP answer to another request".into(),
        ));
    }
    let flags = node(node(&message, 1)?, 2)?
        .value
        .first()
        .copied()
        .unwrap_or(0);
    let security = node(&message, 2)?;
    let usm = decode(&security.value)?;
    let engine = Engine {
        id: node(&usm, 0)?.value.clone(),
        boots: u32::try_from(uint(node(&usm, 1)?)?)
            .map_err(|_| NetworkDeviceError::Message("Invalid SNMP engine boots".into()))?,
        time: u32::try_from(uint(node(&usm, 2)?)?)
            .map_err(|_| NetworkDeviceError::Message("Invalid SNMP engine time".into()))?,
    };
    let auth_params = node(&usm, 4)?;
    let requires_auth = credentials.is_some();
    let requires_priv = matches!(
        credentials,
        Some(Credentials::V3 {
            priv_protocol: PrivProtocol::Aes,
            ..
        })
    );
    if requires_auth && flags & 1 == 0 {
        return Err(NetworkDeviceError::Message(
            "SNMPv3 answer not authenticated".into(),
        ));
    }
    if requires_priv && flags & 2 == 0 {
        return Err(NetworkDeviceError::Message(
            "SNMPv3 answer is not private".into(),
        ));
    }
    if requires_auth {
        let (protocol, key) = match credentials {
            Some(Credentials::V3 { auth_protocol, .. }) => (*auth_protocol, auth_key),
            Some(Credentials::V2c { .. }) | None => {
                return Err(NetworkDeviceError::Message(
                    "Unexpected SNMP version".into(),
                ))
            }
        };
        let key = key
            .ok_or_else(|| NetworkDeviceError::Message("SNMPv3 answer not authenticated".into()))?;
        let expected_length = auth_info(protocol).1;
        if auth_params.value.len() != expected_length {
            return Err(NetworkDeviceError::Message(
                "SNMPv3 answer not authenticated".into(),
            ));
        }
        let mut copy = Zeroizing::new(data.to_vec());
        let offset = security.value_offset + usm.value_offset + auth_params.value_offset;
        let end = offset
            .checked_add(auth_params.value.len())
            .ok_or_else(|| NetworkDeviceError::Message("SNMPv3 answer not authenticated".into()))?;
        if end > copy.len() {
            return Err(NetworkDeviceError::Message(
                "SNMPv3 answer not authenticated".into(),
            ));
        }
        copy[offset..end].zeroize();
        let digest = hmac_digest(protocol, key, &copy);
        if !constant_time_eq(&digest[..expected_length], &auth_params.value) {
            return Err(NetworkDeviceError::Message(
                "SNMPv3 answer failed authentication".into(),
            ));
        }
    }
    let scoped = node(&message, 3)?;
    let scoped = if scoped.tag == Tag::OCTETS {
        if !requires_priv {
            return Err(NetworkDeviceError::Message(
                "Encrypted SNMPv3 answer cannot be read".into(),
            ));
        }
        let key = priv_key.ok_or_else(|| {
            NetworkDeviceError::Message("Encrypted SNMPv3 answer cannot be read".into())
        })?;
        decode(&aes_cfb(
            key,
            &aes_iv(engine.clone(), &node(&usm, 5)?.value)?,
            &scoped.value,
            true,
        )?)?
    } else {
        scoped.clone()
    };
    let pdu = node(&scoped, 2)?;
    if int(node(pdu, 0)?)? != i64::from(request_id) {
        return Err(NetworkDeviceError::Message(
            "SNMP answer to another request".into(),
        ));
    }
    if pdu.tag == Tag::REPORT {
        let report = pdu
            .children
            .get(3)
            .and_then(|bindings| bindings.children.first())
            .and_then(|item| item.children.first())
            .map(|oid| oid_value(&oid.value));
        return Ok(V3Answer {
            engine,
            values: BTreeMap::new(),
            report,
        });
    }
    Ok(V3Answer {
        engine,
        values: read_pdu(pdu, request_id)?,
        report: None,
    })
}

fn v3_message_id(message: &Node) -> Result<i32> {
    i32::try_from(int(node(node(message, 1)?, 0)?)?)
        .map_err(|_| NetworkDeviceError::Message("Invalid SNMPv3 message ID".into()))
}

fn under(oid: &str, prefix: &str) -> bool {
    oid == prefix
        || oid
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('.'))
}
fn contains_word_case_insensitive(text: &str, word: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    let word = word.to_ascii_lowercase();
    lower.match_indices(&word).any(|(index, _)| {
        let before = lower[..index].chars().next_back();
        let after = lower[index + word.len()..].chars().next();
        before.is_none_or(|ch| !ch.is_ascii_alphanumeric() && ch != '_')
            && after.is_none_or(|ch| !ch.is_ascii_alphanumeric() && ch != '_')
    })
}
fn contains_word(text: &str, word: &str) -> bool {
    text.match_indices(word).any(|(index, _)| {
        let before = text[..index].chars().next_back();
        let after = text[index + word.len()..].chars().next();
        before.is_none_or(|ch| !ch.is_ascii_alphanumeric() && ch != '_')
            && after.is_none_or(|ch| !ch.is_ascii_alphanumeric() && ch != '_')
    })
}
pub fn detect_vendor(sys_object_id: Option<&str>, sys_descr: Option<&str>) -> Vendor {
    let oid = sys_object_id.unwrap_or("");
    let descr = sys_descr.unwrap_or("");
    // Deno: /^RouterOS\b/i (anchored), /Adaptive Security Appliance/i and /IOS[- ]?XE/i
    // (substrings), the others with word boundaries.
    let lower = descr.to_ascii_lowercase();
    let routeros = lower.starts_with("routeros")
        && !lower
            .as_bytes()
            .get("routeros".len())
            .is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_');
    if under(oid, "1.3.6.1.4.1.14988") || routeros {
        Vendor::MikrotikRouteros
    } else if under(oid, "1.3.6.1.4.1.12356") || contains_word_case_insensitive(descr, "FortiGate")
    {
        Vendor::FortinetFortios
    } else if under(oid, "1.3.6.1.4.1.25461")
        || contains_word_case_insensitive(descr, "Palo Alto Networks")
    {
        Vendor::PaloaltoPanos
    } else if under(oid, "1.3.6.1.4.1.8741") || contains_word_case_insensitive(descr, "SonicWALL") {
        Vendor::SonicwallSonicos
    } else if under(oid, "1.3.6.1.4.1.2636") || contains_word(descr, "JUNOS") {
        Vendor::JuniperJunos
    } else if lower.contains("adaptive security appliance") {
        Vendor::CiscoAsa
    } else if lower.contains("ios-xe") || lower.contains("ios xe") || lower.contains("iosxe") {
        Vendor::CiscoIosxe
    } else {
        Vendor::Other
    }
}
fn token(text: &str, marker: &str, allowed: fn(char) -> bool) -> String {
    let lower = text.to_ascii_lowercase();
    let mut start = if marker.is_empty() {
        0
    } else {
        lower
            .find(&marker.to_ascii_lowercase())
            .map_or(text.len(), |at| at + marker.len())
    };
    while start < text.len()
        && !text[start..]
            .chars()
            .next()
            .is_some_and(|ch| ch.is_ascii_digit())
    {
        start += text[start..].chars().next().map_or(1, char::len_utf8);
    }
    let mut end = start;
    while end < text.len() && text[end..].chars().next().is_some_and(allowed) {
        end += text[end..].chars().next().map_or(1, char::len_utf8);
    }
    text[start..end].trim_end_matches(['.', '-']).to_owned()
}
/// Deno parity: prefix match of `/^\d+(\.\d+){2,3}(-\d+)?n?/i`
/// ("7.0.1-5145-R4321" -> "7.0.1-5145").
fn sonicwall_version(value: &str) -> String {
    let bytes = value.as_bytes();
    let digits = |from: usize| {
        bytes.get(from..).map_or(0, |rest| {
            rest.iter().take_while(|byte| byte.is_ascii_digit()).count()
        })
    };
    let mut at = digits(0);
    if at == 0 {
        return String::new();
    }
    let mut groups = 0;
    while groups < 3 && bytes.get(at) == Some(&b'.') && digits(at + 1) > 0 {
        at += 1 + digits(at + 1);
        groups += 1;
    }
    if groups < 2 {
        return String::new();
    }
    if bytes.get(at) == Some(&b'-') && digits(at + 1) > 0 {
        at += 1 + digits(at + 1);
    }
    if bytes
        .get(at)
        .is_some_and(|byte| byte.eq_ignore_ascii_case(&b'n'))
    {
        at += 1;
    }
    value[..at].to_string()
}
pub fn parse_version(vendor: Vendor, descr: Option<&str>, raw: Option<&str>) -> Option<String> {
    let descr = descr.unwrap_or("");
    let raw = raw.unwrap_or("").trim();
    let result = match vendor {
        Vendor::MikrotikRouteros => {
            let value = token(raw, "", |ch| {
                ch.is_ascii_alphanumeric() || ".-".contains(ch)
            });
            if value.is_empty() {
                token(descr, "RouterOS", |ch| {
                    ch.is_ascii_alphanumeric() || ".-".contains(ch)
                })
            } else {
                value
            }
        }
        Vendor::FortinetFortios => token(raw, "", |ch| ch.is_ascii_digit() || ch == '.'),
        Vendor::PaloaltoPanos => token(raw, "", |ch| {
            ch.is_ascii_alphanumeric() || ".-".contains(ch)
        }),
        Vendor::SonicwallSonicos => {
            let value = token(raw, "", |ch| {
                ch.is_ascii_alphanumeric() || ".-".contains(ch)
            });
            let value = if value.is_empty() {
                token(descr, "SonicOS", |ch| {
                    ch.is_ascii_alphanumeric() || ".-".contains(ch)
                })
            } else {
                value
            };
            sonicwall_version(&value)
        }
        Vendor::JuniperJunos => {
            let value = token(descr, "JUNOS", |ch| {
                ch.is_ascii_alphanumeric() || ".-".contains(ch)
            });
            junos_release(&value)
        }
        Vendor::CiscoIosxe => token(descr, "Version", |ch| {
            ch.is_ascii_alphanumeric() || ch == '.'
        }),
        Vendor::CiscoAsa => token(descr, "Version", |ch| {
            ch.is_ascii_digit() || ".()".contains(ch)
        })
        .replace(['(', ')'], "."),
        Vendor::Other => String::new(),
    }
    .to_ascii_lowercase()
    .trim_matches('.')
    .to_owned();
    let mut result = result;
    while result.contains("..") {
        result = result.replace("..", ".");
    }
    if result.is_empty()
        || result.len() > 80
        || !result
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        || !result
            .chars()
            .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ".()_+-".contains(ch))
    {
        None
    } else {
        Some(result)
    }
}
pub fn parse_model(vendor: Vendor, descr: Option<&str>, raw: Option<&str>) -> Option<String> {
    let descr = descr.unwrap_or("");
    let raw = raw.unwrap_or("").trim();
    let model = if !raw.is_empty() {
        raw.to_owned()
    } else {
        match vendor {
            Vendor::MikrotikRouteros => descr
                .get(..8)
                .filter(|prefix| prefix.eq_ignore_ascii_case("RouterOS"))
                .and_then(|_| descr.get(8..))
                .filter(|rest| rest.chars().next().is_some_and(char::is_whitespace))
                .and_then(|rest| rest.split_whitespace().next())
                .unwrap_or("")
                .to_owned(),
            Vendor::SonicwallSonicos => {
                let lower = descr.to_ascii_lowercase();
                lower.find("sonicwall").map_or_else(String::new, |at| {
                    descr[at + "sonicwall".len()..].split_once('(').map_or_else(
                        || descr[at + "sonicwall".len()..].trim().to_owned(),
                        |(left, _)| left.trim().to_owned(),
                    )
                })
            }
            Vendor::FortinetFortios => descr
                .split_whitespace()
                .next()
                .filter(|value| {
                    let lower = value.to_ascii_lowercase();
                    lower.starts_with("forti") || lower.starts_with("fg")
                })
                .map_or_else(String::new, str::to_owned),
            Vendor::JuniperJunos => descr
                .get(.."Juniper Networks, Inc.".len())
                .filter(|prefix| prefix.eq_ignore_ascii_case("Juniper Networks, Inc."))
                .and_then(|_| descr.get("Juniper Networks, Inc.".len()..))
                .filter(|rest| rest.chars().next().is_some_and(char::is_whitespace))
                .and_then(|value| value.split_whitespace().next())
                .unwrap_or("")
                .to_owned(),
            _ => String::new(),
        }
    };
    (!model.is_empty()).then(|| model.chars().take(120).collect())
}

fn take_secret(object: &mut Map<String, Value>, key: &str) -> Option<Zeroizing<String>> {
    match object.remove(key) {
        Some(Value::String(value)) if !value.is_empty() => Some(Zeroizing::new(value)),
        _ => None,
    }
}
fn zeroize_value(value: &mut Value) {
    match value {
        Value::String(value) => value.zeroize(),
        Value::Array(values) => values.iter_mut().for_each(zeroize_value),
        Value::Object(values) => values.values_mut().for_each(zeroize_value),
        _ => {}
    }
}

struct MaterialGuard(Value);
impl MaterialGuard {
    fn new(value: Value) -> Self {
        Self(value)
    }
}
impl Drop for MaterialGuard {
    fn drop(&mut self) {
        zeroize_value(&mut self.0);
    }
}
fn credentials(value: &mut Value, version: Option<&str>) -> Result<Credentials> {
    let object = value
        .as_object_mut()
        .ok_or_else(|| NetworkDeviceError::Message("The SNMP credential is incomplete".into()))?;
    match version {
        Some("v2c") => {
            let community = take_secret(object, "community").ok_or_else(|| {
                NetworkDeviceError::Message("The SNMP community is missing".into())
            })?;
            Ok(Credentials::V2c {
                community: Secret(community),
            })
        }
        Some("v3") => {
            let user = take_secret(object, "user").ok_or_else(|| {
                NetworkDeviceError::Message("The SNMPv3 credential is incomplete".into())
            })?;
            let auth_protocol = match object.get("authProtocol").and_then(Value::as_str) {
                Some("sha") => AuthProtocol::Sha,
                Some("sha256") => AuthProtocol::Sha256,
                _ => {
                    return Err(NetworkDeviceError::Message(
                        "The SNMPv3 credential is incomplete".into(),
                    ))
                }
            };
            let priv_protocol = match object.get("privProtocol").and_then(Value::as_str) {
                Some("aes") => PrivProtocol::Aes,
                Some("none") => PrivProtocol::None,
                _ => {
                    return Err(NetworkDeviceError::Message(
                        "The SNMPv3 credential is incomplete".into(),
                    ))
                }
            };
            let auth_password = take_secret(object, "authPassword").ok_or_else(|| {
                NetworkDeviceError::Message("The SNMPv3 credential is incomplete".into())
            })?;
            let priv_password = if priv_protocol == PrivProtocol::Aes {
                Some(Secret(take_secret(object, "privPassword").ok_or_else(
                    || NetworkDeviceError::Message("The SNMPv3 credential is incomplete".into()),
                )?))
            } else {
                None
            };
            Ok(Credentials::V3 {
                user,
                auth_protocol,
                auth_password: Secret(auth_password),
                priv_protocol,
                priv_password,
            })
        }
        _ => Err(NetworkDeviceError::Message("Invalid SNMP version".into())),
    }
}
pub fn parse_material(data: &mut Map<String, Value>) -> Result<DeviceTarget> {
    let address = data
        .get("address")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_owned();
    if !allowed_address(&address) {
        return Err(NetworkDeviceError::Message(
            "The device address is not a unicast IP address".into(),
        ));
    }
    let port = data.get("port").map_or(161, |value| {
        value
            .as_u64()
            .or_else(|| value.as_str().and_then(|text| text.parse::<u64>().ok()))
            .unwrap_or(0)
    });
    if !(1..=65535).contains(&port) {
        return Err(NetworkDeviceError::Message("Invalid SNMP port".into()));
    }
    let mut credential_value = data.remove("credentials").unwrap_or(Value::Null);
    let parsed_credentials = credentials(
        &mut credential_value,
        data.get("snmpVersion").and_then(Value::as_str),
    );
    let credentials = match parsed_credentials {
        Ok(credentials) => credentials,
        Err(error) => {
            zeroize_value(&mut credential_value);
            return Err(error);
        }
    };
    zeroize_value(&mut credential_value);
    let result = DeviceTarget {
        device_uuid: data
            .get("deviceUUID")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        address,
        port: u16::try_from(port)
            .map_err(|_| NetworkDeviceError::Message("Invalid SNMP port".into()))?,
        credentials,
    };
    Ok(result)
}

pub async fn collect_device(
    target: &DeviceTarget,
    transport: &dyn Transport,
    now: impl Fn() -> Instant,
) -> Result<DeviceResult> {
    let started = now();
    let mut session = Session::new(target, transport)?;
    let system_oids = [
        "1.3.6.1.2.1.1.1.0",
        "1.3.6.1.2.1.1.2.0",
        "1.3.6.1.2.1.1.3.0",
        "1.3.6.1.2.1.1.5.0",
    ]
    .map(str::to_owned);
    let system = session.get(&system_oids).await?;
    let get = |oid: &str| system.get(oid).cloned().flatten();
    let descr = get("1.3.6.1.2.1.1.1.0");
    let object_id = get("1.3.6.1.2.1.1.2.0");
    let vendor = detect_vendor(object_id.as_deref(), descr.as_deref());
    let extra = match vendor {
        Vendor::MikrotikRouteros => Some((
            "1.3.6.1.4.1.14988.1.1.4.4.0",
            Some("1.3.6.1.4.1.14988.1.1.7.8.0"),
        )),
        Vendor::FortinetFortios => Some(("1.3.6.1.4.1.12356.101.4.1.1.0", None)),
        Vendor::PaloaltoPanos => Some((
            "1.3.6.1.4.1.25461.2.1.2.1.1.0",
            Some("1.3.6.1.4.1.25461.2.1.2.2.1.0"),
        )),
        Vendor::SonicwallSonicos => Some((
            "1.3.6.1.4.1.8741.1.3.1.3.0",
            Some("1.3.6.1.4.1.8741.1.3.1.2.0"),
        )),
        _ => None,
    };
    let (vendor_version, vendor_model) = if let Some((version_oid, model_oid)) = extra {
        let oids = model_oid.map_or_else(
            || vec![version_oid.to_owned()],
            |model| vec![version_oid.to_owned(), model.to_owned()],
        );
        match session.get(&oids).await {
            Ok(values) => (
                values.get(version_oid).cloned().flatten(),
                model_oid.and_then(|oid| values.get(oid).cloned().flatten()),
            ),
            Err(_) => (None, None),
        }
    } else {
        (None, None)
    };
    let uptime_seconds = get("1.3.6.1.2.1.1.3.0")
        .and_then(|value| value.parse::<u64>().ok())
        .map(|ticks| ticks / 100);
    Ok(DeviceResult {
        network_device: 1,
        device_uuid: target.device_uuid.clone(),
        sys_name: get("1.3.6.1.2.1.1.5.0"),
        sys_descr: descr.clone(),
        sys_object_id: object_id,
        vendor,
        model: parse_model(vendor, descr.as_deref(), vendor_model.as_deref()),
        version: parse_version(vendor, descr.as_deref(), vendor_version.as_deref()),
        uptime_seconds,
        duration_ms: now().duration_since(started).as_millis(),
    })
}

pub struct NetworkDeviceHandler {
    client: ProtocolClient,
    identity: StoredIdentity,
}
impl NetworkDeviceHandler {
    pub fn new(client: ProtocolClient, identity: StoredIdentity) -> Self {
        Self { client, identity }
    }
}
impl CapabilityHandler for NetworkDeviceHandler {
    fn id(&self) -> &'static str {
        NETWORK_DEVICE_COMMAND
    }
    fn capability(&self) -> &'static str {
        NETWORK_DEVICE_CAPABILITY
    }
    fn execute(&self, job: HandlerJob, _progress: Arc<dyn ProgressReporter>) -> HandlerFuture {
        let client = self.client.clone();
        let identity = self.identity.clone();
        Box::pin(async move {
            let mut material = MaterialGuard::new(
                client
                    .network_device_material(&job.job_uuid, &identity)
                    .await
                    .map_err(|error| HandlerError::Coded {
                        code: NETWORK_DEVICE_FAILURE.into(),
                        message: cap_failure(&format!("Network device collection failed: {error}")),
                    })?,
            );
            let data = material
                .0
                .get_mut("data")
                .and_then(Value::as_object_mut)
                .ok_or_else(|| HandlerError::Coded {
                    code: NETWORK_DEVICE_FAILURE.into(),
                    message: cap_failure("Network device material is missing"),
                })?;
            let target = parse_material(data).map_err(|error| HandlerError::Coded {
                code: NETWORK_DEVICE_FAILURE.into(),
                message: cap_failure(&error.to_string()),
            })?;
            collect_device(&target, &UdpTransport, Instant::now)
                .await
                .map_err(|error| HandlerError::Coded {
                    code: NETWORK_DEVICE_FAILURE.into(),
                    message: cap_failure(&error.to_string()),
                })
                .and_then(|result| {
                    serde_json::to_value(result).map_err(|error| HandlerError::Coded {
                        code: NETWORK_DEVICE_FAILURE.into(),
                        message: cap_failure(&error.to_string()),
                    })
                })
        })
    }
}

fn cap_failure(message: &str) -> String {
    message.chars().take(500).collect()
}

/// Deno parity: `/^\d+\.\d+[RXFD]\d+(-S\d+)?/i` on the JUNOS token; the respin after the
/// service release ("21.4R3-S1.5" -> "21.4R3-S1") is not part of the advisories.
fn junos_release(value: &str) -> String {
    let bytes = value.as_bytes();
    let digits = |from: usize| {
        bytes[from..]
            .iter()
            .take_while(|byte| byte.is_ascii_digit())
            .count()
    };
    let mut at = digits(0);
    if at == 0 || bytes.get(at) != Some(&b'.') {
        return String::new();
    }
    at += 1;
    let minor = digits(at);
    if minor == 0 {
        return String::new();
    }
    at += minor;
    if !bytes
        .get(at)
        .is_some_and(|byte| matches!(byte.to_ascii_uppercase(), b'R' | b'X' | b'F' | b'D'))
    {
        return String::new();
    }
    at += 1;
    let release = digits(at);
    if release == 0 {
        return String::new();
    }
    at += release;
    if bytes.get(at) == Some(&b'-')
        && bytes
            .get(at + 1)
            .is_some_and(|byte| byte.eq_ignore_ascii_case(&b'S'))
    {
        let service = digits(at + 2);
        if service > 0 {
            at += 2 + service;
        }
    }
    value[..at].to_string()
}

/// Whether a v1/v2c message carries exactly `community` (constant-time compare).
fn v2c_community_matches(response: &[u8], community: &[u8]) -> bool {
    decode(response)
        .ok()
        .and_then(|message| {
            message.children.get(1).map(|node| {
                node.value.len() == community.len()
                    && node
                        .value
                        .iter()
                        .zip(community)
                        .fold(0u8, |acc, (left, right)| acc | (left ^ right))
                        == 0
            })
        })
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn key_vector() {
        assert_eq!(
            hex(&localize_key(
                AuthProtocol::Sha,
                "maplesyrup",
                &unhex("000000000000000000000002")
            )
            .unwrap()),
            "6695febc9288e36282235fc7151f128497b38f3f"
        );
    }
    #[test]
    fn ber_and_oid() {
        assert_eq!(
            hex(&encode_oid("1.3.6.1.4.1.12356.101.4.1.1.0").unwrap()),
            "060c2b06010401e0446504010100"
        );
        assert!(decode(&[0x30, 0x05, 0x02]).is_err());
    }
    #[test]
    fn material_rejects_non_unicast() {
        let mut value = Map::new();
        value.insert("address".into(), Value::String("127.0.0.1".into()));
        value.insert("snmpVersion".into(), Value::String("v2c".into()));
        value.insert("credentials".into(), serde_json::json!({"community":"x"}));
        assert!(parse_material(&mut value).is_err());
    }
    #[test]
    fn command_and_capability_names_are_fixed() {
        assert_eq!(
            NETWORK_DEVICE_COMMAND,
            "cyber.security.network-device.collect"
        );
        assert_eq!(
            NETWORK_DEVICE_CAPABILITY,
            "cyber.security.network-device.v1"
        );
    }
    #[test]
    fn credential_validation_matches_reference_matrix() {
        let valid = serde_json::json!({
            "deviceUUID": "D", "address": "10.0.0.1", "snmpVersion": "v3",
            "credentials": {"user": "mns", "authProtocol": "sha256",
            "authPassword": "authpass1", "privProtocol": "aes", "privPassword": "privpass1"}
        });
        let mut valid = valid;
        assert!(parse_material(valid.as_object_mut().unwrap()).is_ok());
        for (version, credentials) in [
            ("v1", serde_json::json!({})),
            ("v2c", serde_json::json!({})),
            (
                "v3",
                serde_json::json!({"user": "u", "authProtocol": "md5"}),
            ),
        ] {
            let mut value = serde_json::json!({
                "address": "10.0.0.1", "snmpVersion": version, "credentials": credentials
            });
            assert!(parse_material(value.as_object_mut().unwrap()).is_err());
        }
    }
    #[test]
    fn vendor_parsers_match_reference_examples() {
        assert_eq!(
            detect_vendor(Some("1.3.6.1.4.1.14988.1"), Some("RouterOS RB4011")),
            Vendor::MikrotikRouteros
        );
        assert_eq!(
            detect_vendor(Some("1.3.6.1.4.1.12356.101.1.10004"), Some("FGT60F")),
            Vendor::FortinetFortios
        );
        assert_eq!(
            detect_vendor(
                Some("1.3.6.1.4.1.9.1.2494"),
                Some("Cisco IOS Software (CAT9K_IOSXE), Version 17.9.4a")
            ),
            Vendor::CiscoIosxe
        );
        assert_eq!(
            detect_vendor(
                Some("1.3.6.1.4.1.9.1.2313"),
                Some("Cisco Adaptive Security Appliance Version 9.16(3)19")
            ),
            Vendor::CiscoAsa
        );
        assert_eq!(
            detect_vendor(
                Some("1.3.6.1.4.1.9.1.1208"),
                Some(
                    "Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), Version 15.2(7)E4"
                )
            ),
            Vendor::Other
        );
        assert_eq!(
            detect_vendor(
                Some("1.3.6.1.4.1.25461.2.3.38"),
                Some("Palo Alto Networks PA-3200 series firewall")
            ),
            Vendor::PaloaltoPanos
        );
        assert_eq!(
            detect_vendor(None, Some("Linux switch 5.10")),
            Vendor::Other
        );
        assert_eq!(
            parse_version(
                Vendor::FortinetFortios,
                Some("FGT60F"),
                Some("v7.2.5,build1517")
            ),
            Some("7.2.5".into())
        );
        assert_eq!(
            parse_version(
                Vendor::CiscoAsa,
                Some("Cisco Adaptive Security Appliance Version 9.16(3)19"),
                None
            ),
            Some("9.16.3.19".into())
        );
        assert_eq!(
            parse_version(
                Vendor::JuniperJunos,
                Some("Juniper Networks, Inc. mx480 internet router, kernel JUNOS 21.4R3-S1.5"),
                None
            ),
            Some("21.4r3-s1".into())
        );
        assert_eq!(
            parse_version(Vendor::PaloaltoPanos, Some("PA"), Some("10.2.4-h4")),
            Some("10.2.4-h4".into())
        );
        assert_eq!(
            parse_version(
                Vendor::SonicwallSonicos,
                None,
                Some("SonicOS 7.0.1-5145-R4321")
            ),
            Some("7.0.1-5145".into())
        );
        assert_eq!(
            parse_model(
                Vendor::SonicwallSonicos,
                Some("SonicWALL TZ 370 (SonicOS 7.0.1)"),
                None
            ),
            Some("TZ 370".into())
        );
        assert_eq!(
            parse_version(Vendor::Other, Some("anything 1.2.3"), Some("1.2.3")),
            None
        );
        assert_eq!(cap_failure(&"x".repeat(600)).chars().count(), 500);
    }
    struct TestTransport {
        answers: BTreeMap<String, Option<String>>,
    }
    impl Transport for TestTransport {
        fn send<'a>(
            &'a self,
            _address: &'a str,
            _port: u16,
            packet: &'a [u8],
            validator: &'a ResponseValidator,
        ) -> TransportFuture<'a> {
            let message = decode(packet).unwrap();
            let pdu = message.children.get(2).unwrap();
            let request_id = i32::try_from(int(node(pdu, 0).unwrap()).unwrap()).unwrap();
            let oids = node(pdu, 3)
                .unwrap()
                .children
                .iter()
                .map(|binding| oid_value(&node(binding, 0).unwrap().value))
                .collect::<Vec<_>>();
            let bindings = oids
                .iter()
                .map(|oid| {
                    let value = self.answers.get(oid).cloned().flatten();
                    let value = if oid == "1.3.6.1.2.1.1.2.0" {
                        value.map_or_else(
                            || tlv(0x81, &[]),
                            |value| encode_oid(&value).unwrap_or_else(|_| tlv(0x81, &[])),
                        )
                    } else {
                        value
                            .map_or_else(|| tlv(0x81, &[]), |value| encode_octets(value.as_bytes()))
                    };
                    sequence(&[encode_oid(oid).unwrap(), value])
                })
                .collect::<Vec<_>>();
            let response = sequence(&[
                encode_integer(1),
                encode_octets("public".as_bytes()),
                tlv(
                    Tag::RESPONSE,
                    &join(&[
                        encode_integer(request_id),
                        encode_integer(0),
                        encode_integer(0),
                        sequence(&bindings),
                    ]),
                ),
            ]);
            assert!(!validator(&[0xff]));
            assert!(validator(&response));
            Box::pin(async move { Ok(Zeroizing::new(response)) })
        }
    }
    #[tokio::test]
    async fn v2c_collection_uses_get_only_and_returns_reference_fields() {
        let mut answers = BTreeMap::new();
        answers.insert("1.3.6.1.2.1.1.1.0".into(), Some("FGT60F".into()));
        answers.insert(
            "1.3.6.1.2.1.1.2.0".into(),
            Some("1.3.6.1.4.1.12356.101.1.10004".into()),
        );
        answers.insert("1.3.6.1.2.1.1.3.0".into(), Some("8640000".into()));
        answers.insert("1.3.6.1.2.1.1.5.0".into(), Some("fw-edge".into()));
        answers.insert(
            "1.3.6.1.4.1.12356.101.4.1.1.0".into(),
            Some("v7.2.5,build1517".into()),
        );
        let transport = TestTransport { answers };
        let mut material = serde_json::json!({
            "deviceUUID": "D",
            "address": "10.0.0.1",
            "snmpVersion": "v2c",
            "credentials": {"community": "public"}
        });
        let target = parse_material(material.as_object_mut().unwrap()).unwrap();
        let now = Instant::now();
        let result = collect_device(&target, &transport, move || now)
            .await
            .unwrap();
        assert_eq!(result.device_uuid, "D");
        assert_eq!(result.vendor, Vendor::FortinetFortios);
        assert_eq!(result.model.as_deref(), Some("FGT60F"));
        assert_eq!(result.version.as_deref(), Some("7.2.5"));
        assert_eq!(result.uptime_seconds, Some(86400));
    }
    #[test]
    fn hostile_ber_is_err_and_never_panics() {
        let mut deep = vec![0x30, 0x00];
        for _ in 0..20 {
            deep = tlv(Tag::SEQUENCE, &deep);
        }
        for input in [
            vec![],
            vec![Tag::INTEGER, 0],
            vec![Tag::INTEGER, 9, 0, 0, 0, 0, 0, 0, 0, 0],
            vec![Tag::SEQUENCE, 0x84, 0xff, 0xff, 0xff, 0xff],
            deep,
        ] {
            assert!(std::panic::catch_unwind(|| decode(&input)).is_ok());
            // The decoder keeps INTEGER bodies like Deno; int() rejects empty or oversized ones.
            let decoded = decode(&input).and_then(|node| {
                if node.tag == Tag::INTEGER {
                    int(&node).map(|_| node)
                } else {
                    Ok(node)
                }
            });
            assert!(decoded.is_err());
        }
    }
    #[test]
    fn aes_cfb_round_trip_and_nist_vector() {
        let key = unhex("000102030405060708090a0b0c0d0e0f");
        let iv = unhex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
        let plain = b"scoped PDU of 37 bytes for the test!!";
        let cipher = aes_cfb(&key, &iv, plain, false).unwrap();
        assert_eq!(
            aes_cfb(&key, &iv, &cipher, true).unwrap().as_slice(),
            plain.as_slice()
        );
        assert_eq!(
            hex(&aes_cfb(
                &unhex("2b7e151628aed2a6abf7158809cf4f3c"),
                &unhex("000102030405060708090a0b0c0d0e0f"),
                &unhex("6bc1bee22e409f96e93d7e117393172a"),
                false,
            )
            .unwrap()),
            "3b3fd92eb72dad20333449f8e83cfb4a"
        );
    }
    #[test]
    fn address_matrix_matches_deno() {
        for address in [
            "127.0.0.1",
            "169.254.1.1",
            "224.0.0.5",
            "0.0.0.0",
            "255.255.255.255",
            "::1",
            "fe80::1",
            "ff02::1",
            "::ffff:127.0.0.1",
            "300.1.1.1",
            "router.local",
        ] {
            assert!(!allowed_address(address), "{address}");
        }
        for address in ["10.0.0.1", "2001:db8::1"] {
            assert!(allowed_address(address), "{address}");
        }
    }
    #[test]
    fn vendor_prefix_and_version_parity() {
        assert_eq!(
            parse_model(Vendor::MikrotikRouteros, Some("RouterOS RB4011"), None),
            Some("RB4011".into())
        );
        assert_eq!(
            parse_model(Vendor::MikrotikRouteros, Some("not RouterOS RB4011"), None),
            None
        );
        assert_eq!(
            parse_model(
                Vendor::JuniperJunos,
                Some("Juniper Networks, Inc. mx480"),
                None
            ),
            Some("mx480".into())
        );
        assert_eq!(
            parse_model(Vendor::JuniperJunos, Some("other Inc. mx480"), None),
            None
        );
        assert_eq!(
            parse_version(
                Vendor::SonicwallSonicos,
                None,
                Some("SonicOS 7.0.1-5145-R4321")
            ),
            Some("7.0.1-5145".into())
        );
        assert_eq!(
            parse_version(Vendor::FortinetFortios, None, Some("unknown")),
            None
        );
    }
    #[test]
    fn completion_json_has_exact_protocol_keys() {
        let result = DeviceResult {
            network_device: 1,
            device_uuid: "D".into(),
            sys_name: None,
            sys_descr: None,
            sys_object_id: None,
            vendor: Vendor::Other,
            model: None,
            version: None,
            uptime_seconds: Some(7),
            duration_ms: 3,
        };
        assert_eq!(
            serde_json::to_value(result).unwrap(),
            serde_json::json!({"networkDevice":1,"deviceUUID":"D","sysName":null,"sysDescr":null,"sysObjectId":null,"vendor":"other","model":null,"version":null,"durationMs":3,"uptimeSeconds":7})
        );
        assert_eq!(NETWORK_DEVICE_FAILURE, "CYBER_NETWORK_DEVICE_FAILED");
    }
    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }
    fn unhex(value: &str) -> Vec<u8> {
        value
            .as_bytes()
            .chunks(2)
            .map(|pair| {
                u8::from_str_radix(std::str::from_utf8(pair).unwrap_or("00"), 16).unwrap_or(0)
            })
            .collect()
    }
    #[test]
    fn v2c_validator_requires_matching_community() {
        let packet = encode_v2c("public", 7, &["1.3.6.1.2.1.1.5.0".to_string()]).unwrap();
        assert!(v2c_community_matches(&packet, b"public"));
        assert!(!v2c_community_matches(&packet, b"private"));
        assert!(!v2c_community_matches(&packet, b"publi"));
        assert!(!v2c_community_matches(b"garbage", b"public"));
    }
}
