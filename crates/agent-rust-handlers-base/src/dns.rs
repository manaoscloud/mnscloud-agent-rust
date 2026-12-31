use crate::{CapabilityHandler, HandlerError, HandlerFuture, HandlerJob, ProgressReporter};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    net::{lookup_host, TcpStream, UdpSocket},
    time,
};

pub const DNS_PROBE_CAPABILITY: &str = "mnscloud.dns.probe";
pub const DNS_PROBE_JOB_TYPE: &str = "dns.probe";
pub const DNS_MONITOR_CAPABILITY: &str = "mnscloud.dns.monitor";
pub const DNS_MONITOR_JOB_TYPE: &str = "dns.monitor";
pub const PUBLIC_RESOLVERS: [&str; 4] = ["1.1.1.1", "8.8.8.8", "9.9.9.9", "208.67.222.222"];

const RESOLVE_TIMEOUT: Duration = Duration::from_secs(3);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(4);
const HTTP_TIMEOUT: Duration = Duration::from_secs(8);
const MAX_ANSWERS: usize = 8;

pub type DnsTarget = (String, String, u16, Option<String>, String);
pub type DnsConnectResult = (u64, Option<(String, u64)>);
pub type DnsEgress = (Option<String>, Option<String>);
pub type DnsFuture<T> = Pin<Box<dyn std::future::Future<Output = Result<T, DnsError>> + Send>>;

#[derive(Debug, Clone)]
pub enum DnsError {
    Timeout,
    NxDomain,
    NoData,
    ServFail,
    Refused,
    Other(String),
}
impl DnsError {
    fn status(&self) -> &'static str {
        match self {
            Self::Timeout => "timeout",
            Self::NxDomain => "nxdomain",
            Self::NoData => "nodata",
            Self::ServFail => "servfail",
            Self::Refused => "refused",
            Self::Other(_) => "error",
        }
    }
}

pub trait DnsNetwork: Send + Sync {
    fn resolve(
        &self,
        name: String,
        typ: &'static str,
        server: Option<String>,
        timeout: Duration,
    ) -> DnsFuture<Vec<String>>;
    fn connect(
        &self,
        address: IpAddr,
        port: u16,
        tls_name: Option<String>,
        timeout: Duration,
    ) -> DnsFuture<DnsConnectResult>;
    fn http(&self, url: String, timeout: Duration) -> DnsFuture<u16>;
    fn egress(&self) -> DnsFuture<DnsEgress>;
}

pub struct RealDnsNetwork {
    client: reqwest::Client,
}
impl RealDnsNetwork {
    pub fn new() -> Result<Self, HandlerError> {
        reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map(|client| Self { client })
            .map_err(|e: reqwest::Error| HandlerError::Message(e.to_string()))
    }
}
impl DnsNetwork for RealDnsNetwork {
    fn resolve(
        &self,
        name: String,
        typ: &'static str,
        server: Option<String>,
        timeout: Duration,
    ) -> DnsFuture<Vec<String>> {
        Box::pin(async move {
            time::timeout(timeout, resolve_dns(&name, typ, server.as_deref()))
                .await
                .map_err(|_| DnsError::Timeout)?
        })
    }
    fn connect(
        &self,
        address: IpAddr,
        port: u16,
        tls_name: Option<String>,
        timeout: Duration,
    ) -> DnsFuture<DnsConnectResult> {
        Box::pin(async move {
            let started = Instant::now();
            let stream = time::timeout(timeout, TcpStream::connect(SocketAddr::new(address, port)))
                .await
                .map_err(|_| DnsError::Timeout)?
                .map_err(|e| DnsError::Other(e.to_string()))?;
            let tcp_ms = started.elapsed().as_millis() as u64;
            let Some(tls_name) = tls_name else {
                drop(stream);
                return Ok((tcp_ms, None));
            };
            drop(stream);
            let tls_started = Instant::now();
            let tls_client = reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .resolve(&tls_name, SocketAddr::new(address, port))
                .timeout(timeout)
                .build()
                .map_err(|e: reqwest::Error| DnsError::Other(e.to_string()))?;
            let tls_url = format!("https://{tls_name}:{port}/");
            let tls_status = match time::timeout(timeout, tls_client.head(tls_url).send()).await {
                Ok(Ok(_)) => "ok",
                Ok(Err(error)) => {
                    if error.is_timeout() {
                        "timeout"
                    } else {
                        "error"
                    }
                }
                Err(_) => "timeout",
            };
            Ok((
                tcp_ms,
                Some((tls_status.into(), tls_started.elapsed().as_millis() as u64)),
            ))
        })
    }
    fn http(&self, url: String, timeout: Duration) -> DnsFuture<u16> {
        let client = self.client.clone();
        Box::pin(async move {
            let response = time::timeout(timeout, client.get(url).send())
                .await
                .map_err(|_| DnsError::Timeout)?
                .map_err(|e: reqwest::Error| DnsError::Other(e.to_string()))?;
            Ok(response.status().as_u16())
        })
    }
    fn egress(&self) -> DnsFuture<DnsEgress> {
        Box::pin(async { Ok((None, None)) })
    }
}

fn hostname(value: &str) -> bool {
    let value = value.trim_end_matches('.');
    !value.is_empty()
        && value.len() <= 253
        && value.split('.').all(|part| {
            !part.is_empty()
                && part.len() <= 63
                && !part.starts_with('-')
                && !part.ends_with('-')
                && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}
pub fn parse_target(raw: &Value) -> Result<DnsTarget, HandlerError> {
    let value = raw.as_str().unwrap_or("").trim();
    if value.is_empty() || value.len() > 2048 {
        return Err(HandlerError::Message("invalid probe target".into()));
    }
    if value.to_ascii_lowercase().starts_with("http://")
        || value.to_ascii_lowercase().starts_with("https://")
    {
        let url = reqwest::Url::parse(value)
            .map_err(|_| HandlerError::Message("invalid probe target".into()))?;
        if !url.username().is_empty() || url.password().is_some() {
            return Err(HandlerError::Message("invalid probe target".into()));
        }
        let host = url
            .host_str()
            .ok_or_else(|| HandlerError::Message("invalid probe target".into()))?
            .to_ascii_lowercase();
        if host.parse::<IpAddr>().is_err() && !hostname(&host) {
            return Err(HandlerError::Message("invalid probe target".into()));
        }
        let port = url
            .port()
            .unwrap_or(if url.scheme() == "https" { 443 } else { 80 });
        return Ok((
            "url".into(),
            host,
            port,
            Some(url.to_string()),
            value.into(),
        ));
    }
    if value.parse::<IpAddr>().is_ok() {
        return Ok(("ip".into(), value.into(), 443, None, value.into()));
    }
    if hostname(value) {
        let host = value.trim_end_matches('.').to_ascii_lowercase();
        let url = format!("https://{host}/");
        return Ok(("name".into(), host, 443, Some(url), value.into()));
    }
    Err(HandlerError::Message("invalid probe target".into()))
}

fn v4_in(ip: Ipv4Addr, base: Ipv4Addr, bits: u32) -> bool {
    let mask = if bits == 0 {
        0
    } else {
        u32::MAX << (32 - bits)
    };
    (u32::from(ip) & mask) == (u32::from(base) & mask)
}
pub fn is_public_address(value: &str) -> bool {
    let Ok(ip) = value.parse::<IpAddr>() else {
        return false;
    };
    match ip {
        IpAddr::V4(ip) => [
            ("0.0.0.0", 8),
            ("10.0.0.0", 8),
            ("100.64.0.0", 10),
            ("127.0.0.0", 8),
            ("169.254.0.0", 16),
            ("172.16.0.0", 12),
            ("192.0.0.0", 24),
            ("192.0.2.0", 24),
            ("192.168.0.0", 16),
            ("198.18.0.0", 15),
            ("198.51.100.0", 24),
            ("203.0.113.0", 24),
            ("224.0.0.0", 3),
        ]
        .iter()
        .all(|(base, bits)| !v4_in(ip, base.parse().unwrap(), *bits)),
        IpAddr::V6(ip) => {
            if let Some(v4) = ip.to_ipv4_mapped() {
                return is_public_address(&v4.to_string());
            }
            let first = u16::from_be_bytes(ip.octets()[..2].try_into().unwrap());
            (0x2000..=0x3fff).contains(&first)
                && !ip.to_string().to_ascii_lowercase().starts_with("2001:db8:")
                && ip != Ipv6Addr::UNSPECIFIED
                && ip != Ipv6Addr::LOCALHOST
        }
    }
}

fn dns_status(error: &DnsError) -> String {
    error.status().into()
}
async fn resolve_one(
    net: &dyn DnsNetwork,
    name: &str,
    typ: &'static str,
    server: Option<&str>,
) -> (String, Vec<String>, u64) {
    let started = Instant::now();
    match net
        .resolve(name.into(), typ, server.map(str::to_owned), RESOLVE_TIMEOUT)
        .await
    {
        Ok(mut values) => {
            values.truncate(MAX_ANSWERS);
            let status = if values.is_empty() { "nodata" } else { "ok" };
            (status.into(), values, started.elapsed().as_millis() as u64)
        }
        Err(error) => (
            dns_status(&error),
            Vec::new(),
            started.elapsed().as_millis() as u64,
        ),
    }
}

pub async fn run_probe(target: &DnsTarget, net: &dyn DnsNetwork, public_resolvers: bool) -> Value {
    let egress = net.egress().await.unwrap_or((None, None));
    run_probe_with_egress(target, net, public_resolvers, &egress).await
}

async fn run_probe_with_egress(
    target: &DnsTarget,
    net: &dyn DnsNetwork,
    public_resolvers: bool,
    egress: &(Option<String>, Option<String>),
) -> Value {
    let started = Instant::now();
    let mut resolution = Vec::new();
    if target.0 != "ip" {
        let mut servers = vec![None];
        if public_resolvers {
            servers.extend(PUBLIC_RESOLVERS.iter().copied().map(Some));
        }
        for server in servers {
            for typ in ["A", "AAAA"] {
                let (status, answers, ms) = resolve_one(net, &target.1, typ, server).await;
                resolution.push(json!({"resolver":server.unwrap_or("system"),"type":typ,"status":status,"answers":answers,"ms":ms}));
            }
        }
    }
    let mut addresses = BTreeMap::new();
    if let Ok(ip) = target.1.parse::<IpAddr>() {
        addresses.insert(ip.to_string(), ip);
    } else {
        for item in &resolution {
            if item["resolver"] == "system" {
                if let Some(answers) = item["answers"].as_array() {
                    for answer in answers.iter().filter_map(Value::as_str) {
                        if let Ok(ip) = answer.parse::<IpAddr>() {
                            addresses.insert(answer.into(), ip);
                        }
                    }
                }
            }
        }
    }
    let mut connect = Vec::new();
    for (text, ip) in &addresses {
        let family = if ip.is_ipv4() { 4 } else { 6 };
        if !is_public_address(text) {
            connect.push(json!({"family":family,"address":text,"port":target.2,"tcp":{"status":"blocked","ms":0},"tls":null}));
            continue;
        }
        let tls_name = (target.2 == 443 && target.0 != "ip").then(|| target.1.clone());
        let started_connect = Instant::now();
        match net.connect(*ip, target.2, tls_name, CONNECT_TIMEOUT).await { Ok((tcp_ms,tls)) => connect.push(json!({"family":family,"address":text,"port":target.2,"tcp":{"status":"ok","ms":tcp_ms},"tls":tls.map(|(status,ms)|json!({"status":status,"ms":ms}))})), Err(error) => connect.push(json!({"family":family,"address":text,"port":target.2,"tcp":{"status":dns_status(&error),"ms":started_connect.elapsed().as_millis()},"tls":null})) }
    }
    let http = if let Some(url) = &target.3 {
        if addresses.is_empty() {
            None
        } else if !addresses.keys().all(|a| is_public_address(a)) {
            Some(json!({"status":"blocked","code":null,"ms":0}))
        } else {
            let started_http = Instant::now();
            match net.http(url.clone(), HTTP_TIMEOUT).await {
                Ok(code) => {
                    Some(json!({"status":"ok","code":code,"ms":started_http.elapsed().as_millis()}))
                }
                Err(error) => Some(
                    json!({"status":dns_status(&error),"code":null,"ms":started_http.elapsed().as_millis()}),
                ),
            }
        }
    } else {
        None
    };
    let egress_ok = egress.0.is_some() || egress.1.is_some();
    json!({"version":1,"target":{"kind":target.0,"host":target.1,"port":target.2,"url":target.3},"egress":{"address":egress.0.as_ref().or(egress.1.as_ref()),"ipv4":egress.0,"ipv6":egress.1,"status":if egress_ok {"ok"} else {"error"}},"resolution":resolution,"connect":connect,"http":http,"durationMs":started.elapsed().as_millis()})
}

pub struct DnsProbeHandler {
    net: Arc<dyn DnsNetwork>,
}
impl DnsProbeHandler {
    pub fn new(net: Arc<dyn DnsNetwork>) -> Self {
        Self { net }
    }
}
impl CapabilityHandler for DnsProbeHandler {
    fn id(&self) -> &'static str {
        DNS_PROBE_JOB_TYPE
    }
    fn capability(&self) -> &'static str {
        DNS_PROBE_CAPABILITY
    }
    fn execute(&self, job: HandlerJob, _progress: Arc<dyn ProgressReporter>) -> HandlerFuture {
        let net = self.net.clone();
        Box::pin(async move {
            let target = parse_target(job.payload.get("target").unwrap_or(&Value::Null))?;
            Ok(run_probe(&target, net.as_ref(), true).await)
        })
    }
}

pub struct DnsMonitorHandler {
    net: Arc<dyn DnsNetwork>,
}
impl DnsMonitorHandler {
    pub fn new(net: Arc<dyn DnsNetwork>) -> Self {
        Self { net }
    }
}
impl CapabilityHandler for DnsMonitorHandler {
    fn id(&self) -> &'static str {
        DNS_MONITOR_JOB_TYPE
    }
    fn capability(&self) -> &'static str {
        DNS_MONITOR_CAPABILITY
    }
    fn execute(&self, job: HandlerJob, _progress: Arc<dyn ProgressReporter>) -> HandlerFuture {
        let net = self.net.clone();
        Box::pin(async move {
            let egress = net.egress().await.unwrap_or((None, None));
            let mut results = Vec::new();
            let values = job
                .payload
                .get("targets")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            for item in values.into_iter().take(100) {
                let uuid = item
                    .get("targetUUID")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                if !(32..=36).contains(&uuid.len())
                    || !uuid.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
                {
                    continue;
                }
                if item.get("kind").and_then(Value::as_str) == Some("resolver") {
                    let server = item
                        .get("target")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_owned();
                    let name = item
                        .get("queryName")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_owned();
                    let typ = match item.get("queryType").and_then(Value::as_str) {
                        Some("A") => "A",
                        Some("AAAA") => "AAAA",
                        Some("NS") => "NS",
                        _ => "",
                    };
                    if !is_public_address(&server)
                        || name.is_empty()
                        || name.len() > 253
                        || typ.is_empty()
                    {
                        results.push(
                            json!({"targetUUID":uuid,"kind":"resolver","error":"invalid_target"}),
                        );
                        continue;
                    }
                    let started = Instant::now();
                    let outcome = net.resolve(name, typ, Some(server), RESOLVE_TIMEOUT).await;
                    let (status, answers) = match outcome {
                        Ok(a) if a.is_empty() => ("nodata", 0),
                        Ok(a) => ("ok", a.len()),
                        Err(e) => (e.status(), 0),
                    };
                    results.push(json!({"targetUUID":uuid,"kind":"resolver","resolver":{"status":status,"ms":started.elapsed().as_millis(),"answers":answers}}));
                } else {
                    match parse_target(item.get("target").unwrap_or(&Value::Null)) { Ok(target) => results.push(json!({"targetUUID":uuid,"kind":"service","service":run_probe_with_egress(&target, net.as_ref(), false, &egress).await})), Err(_) => results.push(json!({"targetUUID":uuid,"kind":"service","error":"invalid_target"})) }
                }
            }
            Ok(json!({"egress":{"ipv4":egress.0,"ipv6":egress.1},"results":results}))
        })
    }
}

async fn resolve_dns(name: &str, typ: &str, server: Option<&str>) -> Result<Vec<String>, DnsError> {
    if server.is_none() {
        let values = lookup_host((name, 53))
            .await
            .map_err(|e| DnsError::Other(e.to_string()))?
            .map(|a| a.ip())
            .filter(|ip| (typ == "A" && ip.is_ipv4()) || (typ == "AAAA" && ip.is_ipv6()))
            .map(|ip| ip.to_string())
            .collect();
        return Ok(values);
    }
    let server: IpAddr = server
        .unwrap()
        .parse()
        .map_err(|_| DnsError::Other("invalid resolver".into()))?;
    let socket = UdpSocket::bind(if server.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    })
    .await
    .map_err(|e| DnsError::Other(e.to_string()))?;
    let id = 0x4a31u16;
    let packet = build_dns_query(id, name, typ);
    socket
        .send_to(&packet, SocketAddr::new(server, 53))
        .await
        .map_err(|e| DnsError::Other(e.to_string()))?;
    let mut buf = [0u8; 4096];
    let (len, _) = socket
        .recv_from(&mut buf)
        .await
        .map_err(|e| DnsError::Other(e.to_string()))?;
    parse_dns_response(&buf[..len], id, typ)
}

fn build_dns_query(id: u16, name: &str, typ: &str) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend(id.to_be_bytes());
    p.extend([1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.trim_end_matches('.').split('.') {
        p.push(label.len() as u8);
        p.extend(label.as_bytes());
    }
    p.push(0);
    let qtype: u16 = if typ == "A" {
        1
    } else if typ == "AAAA" {
        28
    } else {
        2
    };
    p.extend(qtype.to_be_bytes());
    p.extend(1u16.to_be_bytes());
    p
}
fn parse_dns_response(buf: &[u8], id: u16, typ: &str) -> Result<Vec<String>, DnsError> {
    if buf.len() < 12 || u16::from_be_bytes([buf[0], buf[1]]) != id {
        return Err(DnsError::Other("invalid DNS response".into()));
    }
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    match flags & 0x000f {
        3 => return Err(DnsError::NxDomain),
        2 => return Err(DnsError::ServFail),
        5 => return Err(DnsError::Refused),
        _ => {}
    }
    let count = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    let mut pos = 12;
    for _ in 0..1 {
        while pos < buf.len() && buf[pos] != 0 {
            if buf[pos] & 0xc0 == 0xc0 {
                pos += 2;
                break;
            }
            pos += buf[pos] as usize + 1
        }
        pos += 1 + 4
    }
    let wanted = if typ == "A" {
        1
    } else if typ == "AAAA" {
        28
    } else {
        2
    };
    let mut out = Vec::new();
    for _ in 0..count {
        if pos + 12 > buf.len() {
            break;
        }
        if buf[pos] & 0xc0 == 0xc0 {
            pos += 2
        } else {
            while pos < buf.len() && buf[pos] != 0 {
                pos += buf[pos] as usize + 1
            }
            pos += 1
        }
        if pos + 10 > buf.len() {
            break;
        }
        let rt = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let rdlen = u16::from_be_bytes([buf[pos + 8], buf[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > buf.len() {
            break;
        }
        if rt == wanted {
            if typ == "A" && rdlen == 4 {
                out.push(
                    Ipv4Addr::new(buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]).to_string(),
                )
            } else if typ == "AAAA" && rdlen == 16 {
                let mut oct = [0; 16];
                oct.copy_from_slice(&buf[pos..pos + 16]);
                out.push(Ipv6Addr::from(oct).to_string())
            } else if typ == "NS" {
                out.push("ns".into())
            }
        }
        pos += rdlen
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssrf_guard_matches_special_ranges() {
        for address in [
            "10.0.0.1",
            "127.0.0.1",
            "169.254.1.1",
            "100.64.0.1",
            "224.0.0.1",
            "192.0.2.1",
            "fd00::1",
            "fe80::1",
            "ff02::1",
            "::1",
            "::ffff:10.0.0.1",
            "2001:db8::1",
        ] {
            assert!(!is_public_address(address), "{address}");
        }
        for address in ["8.8.8.8", "2001:4860:4860::8888"] {
            assert!(is_public_address(address), "{address}");
        }
    }

    #[test]
    fn target_parser_keeps_deno_shapes() {
        assert_eq!(parse_target(&json!(" Example.COM. ")).unwrap().0, "name");
        assert_eq!(
            parse_target(&json!("http://example.com:8080/x")).unwrap().2,
            8080
        );
        assert!(parse_target(&json!("https://user:pw@example.com/")).is_err());
        assert!(parse_target(&json!("ftp://example.com")).is_err());
    }
}
