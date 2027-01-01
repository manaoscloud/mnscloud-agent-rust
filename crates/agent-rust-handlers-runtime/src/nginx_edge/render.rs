use super::{normalize_location_path, validate_domain, NginxEdgeConfig, RootMode};
use std::collections::BTreeSet;

const CSP_BASE: &str = "default-src 'self'; base-uri 'self'; object-src 'none'; script-src 'self' 'unsafe-inline' 'wasm-unsafe-eval' https://www.gstatic.com; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com data:; img-src 'self' data: blob: https:; media-src 'self' data: blob: https:; connect-src 'self' https: wss:; form-action 'self'; upgrade-insecure-requests";
const CSP_SITE: &str = "default-src 'none'; base-uri 'none'; object-src 'none'; script-src 'none'; style-src 'self'; img-src 'self' data: https:; font-src 'self' data:; connect-src 'self'; manifest-src 'self'; form-action 'self'; frame-ancestors 'none'; upgrade-insecure-requests";
const CSP_SITE_FLOOR: &str =
    "base-uri 'none'; object-src 'none'; frame-ancestors 'none'; form-action 'self'";
const CSP_WEBSITE: &str = "default-src 'self'; base-uri 'self'; object-src 'none'; frame-ancestors 'none'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; font-src 'self' data:; img-src 'self' data: blob: https:; media-src 'self' data: blob: https:; connect-src 'self'; form-action 'self'; upgrade-insecure-requests";
const HSTS: &str = "max-age=31536000";

fn fnv1a(value: &str, mut hash: u32) -> String {
    for byte in value.bytes() {
        hash = (hash ^ u32::from(byte)).wrapping_mul(0x0100_0193);
    }
    format!("{hash:08x}")
}

pub fn site_csp_variable(key: &str) -> String {
    let value = key.to_ascii_lowercase();
    format!(
        "$mns_site_csp_{}{}",
        fnv1a(&value, 0x811c_9dc5),
        fnv1a(&value, 0x0100_0193)
    )
}

pub fn site_csp_map(variable: &str) -> String {
    format!(
        "# Site Content-Security-Policy of the snapshot, or the strict site policy without one.\nmap $upstream_http_x_mnscloud_site_csp {variable} {{\n  \"\" \"{CSP_SITE}\";\n  default $upstream_http_x_mnscloud_site_csp;\n}}\n"
    )
}

pub fn security_headers(surface: &str, indent: &str, site_csp: Option<&str>) -> String {
    if surface == "site" && site_csp.is_some() {
        return format!(
            "{indent}proxy_hide_header X-Mnscloud-Site-Csp;\n{indent}add_header Content-Security-Policy \"{}\" always;\n{indent}add_header Content-Security-Policy \"{CSP_SITE_FLOOR}\" always;\n{indent}add_header X-Content-Type-Options \"nosniff\" always;\n{indent}add_header Referrer-Policy \"strict-origin-when-cross-origin\" always;\n{indent}add_header Permissions-Policy \"geolocation=(), microphone=(), camera=()\" always;\n{indent}add_header Strict-Transport-Security \"{HSTS}\" always;",
            site_csp.unwrap_or_default()
        );
    }
    if surface == "site" || surface == "website" {
        let csp = if surface == "site" {
            CSP_SITE
        } else {
            CSP_WEBSITE
        };
        let hide = if surface == "site" {
            format!("{indent}proxy_hide_header X-Mnscloud-Site-Csp;\n")
        } else {
            String::new()
        };
        return format!(
            "{hide}{indent}add_header Content-Security-Policy \"{csp}\" always;\n{indent}add_header X-Content-Type-Options \"nosniff\" always;\n{indent}add_header Referrer-Policy \"strict-origin-when-cross-origin\" always;\n{indent}add_header Permissions-Policy \"geolocation=(), microphone=(), camera=()\" always;\n{indent}add_header Strict-Transport-Security \"{HSTS}\" always;"
        );
    }
    let frame = if surface == "softphone" {
        "'self'"
    } else {
        "'none'"
    };
    let microphone = if matches!(surface, "app" | "softphone") {
        "(self)"
    } else {
        "()"
    };
    let camera = if matches!(surface, "scanner" | "field" | "timeclock") {
        "(self)"
    } else {
        "()"
    };
    let geolocation = if matches!(surface, "field" | "timeclock") {
        "(self)"
    } else {
        "()"
    };
    let frame_src = if surface == "app" {
        "; frame-src 'self' https://www.youtube-nocookie.com"
    } else {
        ""
    };
    format!(
        "{indent}add_header Content-Security-Policy \"{CSP_BASE}{frame_src}; frame-ancestors {frame}\" always;\n{indent}add_header X-Content-Type-Options \"nosniff\" always;\n{indent}add_header Referrer-Policy \"strict-origin-when-cross-origin\" always;\n{indent}add_header Permissions-Policy \"geolocation={geolocation}, microphone={microphone}, camera={camera}\" always;\n{indent}add_header Strict-Transport-Security \"{HSTS}\" always;"
    )
}

fn upstream_origin(value: &str) -> String {
    // Port of Deno apiUpstreamOrigin (website-edge.ts).
    let upstream = value.trim();
    let lower = upstream.to_ascii_lowercase();
    let scheme_len = if lower.starts_with("http://") {
        Some(7)
    } else if lower.starts_with("https://") {
        Some(8)
    } else {
        None
    };
    if let Some(len) = scheme_len {
        let host = &upstream[len..];
        if host.is_empty() || host.starts_with('/') {
            return upstream.to_owned();
        }
        return match host.find('/') {
            Some(index) => upstream[..len + index].to_owned(),
            None => upstream.to_owned(),
        };
    }
    upstream.split('/').next().unwrap_or_default().to_owned()
}

fn storefront(api: &str) -> String {
    format!(
        "  location = /loja {{ return 301 /loja/; }}\n  location ^~ /loja/ {{\n    proxy_http_version 1.1;\n    proxy_set_header Host $host;\n    proxy_set_header X-Forwarded-Host $host;\n    proxy_set_header X-Real-IP $remote_addr;\n    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n    proxy_set_header X-Forwarded-Proto $scheme;\n    proxy_set_header X-Forwarded-Prefix /loja;\n    rewrite ^/loja/(.*)$ /api/v1/loja/$1 break;\n    proxy_pass {};\n  }}",
        upstream_origin(api)
    )
}

pub fn render_webapps_locations(config: &NginxEdgeConfig) -> Result<String, String> {
    if !config.webapps_enabled {
        return Ok(String::new());
    }
    let mut seen = BTreeSet::new();
    let mut rendered = Vec::new();
    for raw_path in &config.webapps_paths {
        let path = normalize_location_path(raw_path)?;
        if path.is_empty() || !seen.insert(path.clone()) {
            continue;
        }
        let no_slash = path.trim_end_matches('/');
        let surface = if config.softphone_paths.iter().any(|value| value == &path) {
            "softphone"
        } else if config.scanner_paths.iter().any(|value| value == &path) {
            "scanner"
        } else if config.timeclock_paths.iter().any(|value| value == &path) {
            "timeclock"
        } else if config.field_paths.iter().any(|value| value == &path) {
            "field"
        } else {
            "webapp"
        };
        rendered.push(format!(
            "location = {no_slash} {{\n    return 301 {path};\n  }}\n\n  location ^~ {path} {{\n{}\n    proxy_http_version 1.1;\n    proxy_set_header Host $host;\n    proxy_set_header X-Real-IP $remote_addr;\n    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n    proxy_set_header X-Forwarded-Proto $scheme;\n    proxy_set_header Upgrade $http_upgrade;\n    proxy_set_header Connection $connection_upgrade;\n    proxy_set_header X-Forwarded-Prefix {no_slash};\n    proxy_pass {};\n  }}",
            security_headers(surface, "    ", None),
            config.webapps_upstream
        ));
    }
    Ok(rendered.join("\n\n  "))
}

pub fn nginx_edge_defines_api_zone(config: &NginxEdgeConfig) -> bool {
    config.capabilities.get("mnscloud.nginx.update") == Some(&true)
}

fn public_api(upstream: &str, proto: &str, rate_limit: bool) -> String {
    let limit = if rate_limit {
        "    limit_req zone=mnscloud_api burst=60 nodelay;\n    limit_req_status 429;\n"
    } else {
        ""
    };
    format!(
        "  location ^~ /api/v1/public/ {{\n{limit}    proxy_http_version 1.1;\n    proxy_set_header Host $host;\n    proxy_set_header X-Real-IP $remote_addr;\n    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n    proxy_set_header X-Forwarded-Proto {proto};\n    proxy_pass {upstream};\n  }}"
    )
}

fn api_locations(upstream: &str, proto: &str, rate_limit: bool) -> String {
    let public = if rate_limit {
        format!("{}\n\n  ", public_api(upstream, proto, true).trim_start())
    } else {
        String::new()
    };
    format!(
        "    # Audio upload: 50 MiB file plus bounded multipart framing; other routes keep their limits.\n    location ~ \"^/api/v1/voip/pabx/media-files/[0-9a-fA-F-]{{32,36}}/upload$\" {{\n        client_max_body_size 51m;\n        client_body_timeout 180s;\n        proxy_request_buffering off;\n        proxy_next_upstream off;\n        proxy_http_version 1.1;\n        proxy_read_timeout 180s;\n        proxy_send_timeout 180s;\n        proxy_set_header Host $host;\n        proxy_set_header X-Real-IP $remote_addr;\n        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n        proxy_set_header X-Forwarded-Proto $scheme;\n        proxy_pass {upstream};\n    }}\n\n  location ^~ /api/v1/filesystem/transfers/ {{\n    include /etc/nginx/mnscloud/snippets/proxy-filesystem-transfer.conf;\n    proxy_pass $mnscloud_filesystem_upstream;\n  }}\n\n  location ^~ /api/v1/hosting/storage/transfers/ {{\n    include /etc/nginx/mnscloud/snippets/proxy-storage-transfer.conf;\n    proxy_pass {upstream};\n  }}\n\n  location ^~ /api/v1/hosting/vps/internal/ {{\n    proxy_http_version 1.1;\n    proxy_connect_timeout 3s;\n    proxy_send_timeout 510s;\n    proxy_read_timeout 510s;\n    proxy_set_header Host $host;\n    proxy_set_header X-Real-IP $remote_addr;\n    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n    proxy_set_header X-Forwarded-Proto {proto};\n    proxy_set_header Upgrade $http_upgrade;\n    proxy_set_header Connection $connection_upgrade;\n    proxy_pass {upstream};\n  }}\n\n  location ^~ /api/v1/hosting/vps-container/internal/ {{\n    proxy_http_version 1.1;\n    proxy_connect_timeout 3s;\n    proxy_send_timeout 510s;\n    proxy_read_timeout 510s;\n    proxy_set_header Host $host;\n    proxy_set_header X-Real-IP $remote_addr;\n    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n    proxy_set_header X-Forwarded-Proto {proto};\n    proxy_set_header Upgrade $http_upgrade;\n    proxy_set_header Connection $connection_upgrade;\n    proxy_pass {upstream};\n  }}\n\n  {public}location /api/ {{\n    proxy_http_version 1.1;\n    proxy_set_header Host $host;\n    proxy_set_header X-Real-IP $remote_addr;\n    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n    proxy_set_header X-Forwarded-Proto {proto};\n    proxy_set_header Upgrade $http_upgrade;\n    proxy_set_header Connection $connection_upgrade;\n    proxy_pass {upstream};\n  }}"
    )
}

fn root_location(upstream: &str, proto: &str, surface: &str, site_csp: Option<&str>) -> String {
    format!(
        "location / {{\n{}\n    proxy_http_version 1.1;\n    proxy_set_header Host $host;\n    proxy_set_header X-Real-IP $remote_addr;\n    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n    proxy_set_header X-Forwarded-Proto {proto};\n    proxy_set_header Upgrade $http_upgrade;\n    proxy_set_header Connection $connection_upgrade;\n    proxy_pass {upstream};\n  }}",
        security_headers(surface, "    ", site_csp)
    )
}

struct ServerBlock<'a> {
    domain: &'a str,
    listen: &'a str,
    acme_root: &'a str,
    env_js: &'a str,
    api: &'a str,
    storefront_location: &'a str,
    webapps: &'a str,
    root: &'a str,
    certificate: Option<&'a str>,
}

fn server_block(input: ServerBlock<'_>) -> String {
    let tls_config = if input.certificate.is_some() {
        "  http2 on;\n"
    } else {
        ""
    };
    let certificate = if let Some(certificate) = input.certificate {
        format!(
            "  ssl_certificate {certificate}/fullchain.pem;\n  ssl_certificate_key {certificate}/privkey.pem;\n\n  add_header Strict-Transport-Security \"max-age=31536000\" always;\n  ssl_session_cache shared:SSL:10m;\n  ssl_session_timeout 10m;\n  ssl_protocols TLSv1.2 TLSv1.3;\n\n"
        )
    } else {
        String::new()
    };
    format!(
        "server {{\n  listen {listen};\n  listen [::]:{listen};\n{tls_config}  server_name {domain};\n\n  if ($request_uri ~ \"^//\") {{\n    return 404;\n  }}\n\n{certificate}  location = /healthz {{\n    return 200 'ok';\n    add_header Content-Type text/plain;\n  }}\n\n  location ^~ /.well-known/acme-challenge/ {{\n    root {acme_root};\n    default_type \"text/plain\";\n    try_files $uri =404;\n    access_log off;\n  }}\n\n  location ~* ^/https?://[^/]+/favicon\\.ico$ {{\n    return 301 /favicon.ico;\n  }}\n\n  {env_js}\n\n  include /etc/nginx/mnscloud/access-gateways/*.conf;\n\n{api}\n\n  {storefront_location}\n\n  {webapps}\n\n  {root}\n}}\n",
        listen = input.listen,
        domain = input.domain,
        tls_config = tls_config,
        certificate = certificate,
        acme_root = input.acme_root,
        env_js = input.env_js,
        api = input.api,
        storefront_location = input.storefront_location,
        webapps = input.webapps,
        root = input.root,
    )
}

pub fn render_domain(
    config: &NginxEdgeConfig,
    domain: &str,
    ssl: bool,
    mode: RootMode,
) -> Result<String, String> {
    let domain = validate_domain(domain)?;
    let webapps = config.webapps_enabled && !config.webapps_upstream.is_empty();
    let served_mode = if !matches!(mode, RootMode::App) && webapps {
        mode
    } else {
        RootMode::App
    };
    let app_upstream = if matches!(served_mode, RootMode::App) {
        &config.app_upstream
    } else {
        &config.webapps_upstream
    };
    let surface = match served_mode {
        RootMode::App => "app",
        RootMode::Site => "site",
        RootMode::Website => "website",
    };
    let site_csp = if matches!(served_mode, RootMode::Site) {
        Some(site_csp_variable(&format!("d_{domain}")))
    } else {
        None
    };
    let site_map = site_csp
        .as_deref()
        .map(|value| format!("{}\n", site_csp_map(value)))
        .unwrap_or_default();
    let env_js = format!(
        "location = /env.js {{\n    default_type application/javascript;\n    add_header Cache-Control \"no-store\";\n{}\n    alias /etc/nginx/mnscloud/runtime/env.js;\n  }}",
        security_headers("app", "    ", None)
    );
    let webapps_locations = render_webapps_locations(config)?;
    let rate_limit = nginx_edge_defines_api_zone(config);
    let api_http = api_locations(&config.api_upstream, "$scheme", rate_limit);
    let api_https = api_locations(&config.api_upstream, "https", rate_limit);
    let storefront_location = storefront(&config.api_upstream);
    let http_root = if ssl {
        "location / { return 301 https://$host$request_uri; }".to_owned()
    } else {
        root_location(app_upstream, "$scheme", surface, site_csp.as_deref())
    };
    let http = server_block(ServerBlock {
        domain: &domain,
        listen: "80",
        acme_root: &config.acme_root,
        env_js: &env_js,
        api: &api_http,
        storefront_location: &storefront_location,
        webapps: &webapps_locations,
        root: &http_root,
        certificate: None,
    });
    if !ssl {
        return Ok(format!("{site_map}{http}"));
    }
    let cert = format!("{}/{}", config.ssl_live_dir.trim_end_matches('/'), domain);
    let https_root = root_location(app_upstream, "https", surface, site_csp.as_deref());
    let https = server_block(ServerBlock {
        domain: &domain,
        listen: "443 ssl",
        acme_root: &config.acme_root,
        env_js: &env_js,
        api: &api_https,
        storefront_location: &storefront_location,
        webapps: &webapps_locations,
        root: &https_root,
        certificate: Some(&cert),
    });
    Ok(format!("{site_map}{http}\n{https}"))
}

fn proxy_headers(proto: &str) -> String {
    format!(
        "    proxy_http_version 1.1;\n    proxy_set_header Host $host;\n    proxy_set_header X-Real-IP $remote_addr;\n    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n    proxy_set_header X-Forwarded-Proto {proto};"
    )
}

/// Port of Deno `renderWebsiteEdgeFor` + `renderWebsiteEdgeConfig` (website-edge.ts): the
/// `*.<base>` wildcard servers of `website.edge.ensure`.
pub fn render_website_edge(
    config: &NginxEdgeConfig,
    base: &str,
    ssl: bool,
) -> Result<String, String> {
    let base = super::website_base(base)?;
    let variable = site_csp_variable(&format!("w_{base}"));
    let security = security_headers("site", "    ", Some(&variable));
    let csp_map = site_csp_map(&variable);
    let mut app_config = config.clone();
    app_config.webapps_enabled = true;
    let app_locations = render_webapps_locations(&app_config)?;
    let storefront_location = storefront(&config.api_upstream);
    let webapps_upstream = &config.webapps_upstream;
    let site = format!(
        "{}\n    proxy_pass {webapps_upstream};",
        proxy_headers(if ssl { "https" } else { "$scheme" })
    );
    let http_root = if ssl {
        "  location / {\n    return 301 https://$host$request_uri;\n  }".to_owned()
    } else {
        format!("  location / {{\n{security}\n{site}\n  }}")
    };
    let common = format!(
        "  if ($request_uri ~ \"^//\") {{\n    return 404;\n  }}\n\n  location ^~ /.well-known/acme-challenge/ {{\n    root {};\n    default_type \"text/plain\";\n    try_files $uri =404;\n    access_log off;\n  }}",
        config.acme_root
    );
    let http = format!(
        "# Generated by mnscloud-agent (website.edge.ensure) for *.{base}. Do not edit.\n{csp_map}server {{\n  listen 80;\n  listen [::]:80;\n  server_name *.{base};\n\n{common}\n\n{storefront_location}\n\n{http_root}\n}}\n"
    );
    if !ssl {
        return Ok(http);
    }
    let cert = format!(
        "{}/{}",
        config.ssl_live_dir.trim_end_matches('/'),
        super::wildcard_cert_name(&base)?
    );
    let public = if nginx_edge_defines_api_zone(config) {
        format!("{}\n\n", public_api(&config.api_upstream, "https", true))
    } else {
        String::new()
    };
    let app = if app_locations.trim().is_empty() {
        String::new()
    } else {
        format!("\n  {}\n", app_locations.trim())
    };
    let api_upstream = &config.api_upstream;
    let https_headers = proxy_headers("https");
    Ok(format!(
        "{http}\nserver {{\n  listen 443 ssl;\n  listen [::]:443 ssl;\n  http2 on;\n  server_name *.{base};\n\n  ssl_certificate {cert}/fullchain.pem;\n  ssl_certificate_key {cert}/privkey.pem;\n  ssl_protocols TLSv1.2 TLSv1.3;\n  ssl_session_cache shared:SSL:10m;\n  ssl_session_timeout 10m;\n  add_header Strict-Transport-Security \"max-age=31536000\" always;\n\n{common}\n\n{public}{storefront_location}\n\n  location /api/ {{\n{https_headers}\n    proxy_pass {api_upstream};\n  }}\n{app}\n  location / {{\n{security}\n{https_headers}\n    proxy_pass {webapps_upstream};\n  }}\n}}\n"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn default_config(api_zone: bool) -> NginxEdgeConfig {
        let mut config = NginxEdgeConfig::default();
        if api_zone {
            config
                .capabilities
                .insert("mnscloud.nginx.update".into(), true);
        }
        config
    }

    fn webapps_config() -> NginxEdgeConfig {
        let mut config = default_config(false);
        config.webapps_enabled = true;
        config
    }

    fn golden(name: &str, config: &NginxEdgeConfig, ssl: bool, mode: RootMode) {
        let rendered = render_domain(config, "cliente.example.com", ssl, mode).unwrap();
        let expected = match name {
            "app-no-ssl" => include_str!("../../tests/fixtures/nginx-edge/app-no-ssl.conf"),
            "app-ssl" => include_str!("../../tests/fixtures/nginx-edge/app-ssl.conf"),
            "app-ssl-api-zone" => {
                include_str!("../../tests/fixtures/nginx-edge/app-ssl-api-zone.conf")
            }
            "site-ssl" => include_str!("../../tests/fixtures/nginx-edge/site-ssl.conf"),
            "website-ssl" => include_str!("../../tests/fixtures/nginx-edge/website-ssl.conf"),
            "webapps-disabled" => {
                include_str!("../../tests/fixtures/nginx-edge/webapps-disabled.conf")
            }
            _ => unreachable!(),
        };
        assert_eq!(rendered, expected, "golden {name}");
    }

    #[test]
    fn website_edge_goldens() {
        let cases = [
            (
                include_str!("../../tests/fixtures/nginx-edge/website-edge-no-ssl.conf"),
                default_config(false),
                false,
            ),
            (
                include_str!("../../tests/fixtures/nginx-edge/website-edge-ssl.conf"),
                default_config(false),
                true,
            ),
            (
                include_str!("../../tests/fixtures/nginx-edge/website-edge-ssl-api-zone.conf"),
                {
                    let mut config = default_config(true);
                    config.webapps_enabled = true;
                    config
                },
                true,
            ),
        ];
        for (expected, config, ssl) in cases {
            let rendered = render_website_edge(&config, "sites.example.com", ssl).unwrap();
            assert_eq!(rendered, expected);
        }
    }

    #[test]
    fn upstream_origin_matches_deno() {
        assert_eq!(upstream_origin("$api_upstream"), "$api_upstream");
        assert_eq!(upstream_origin("$api_upstream/x"), "$api_upstream");
        assert_eq!(upstream_origin("HTTP://api:8080/v1"), "HTTP://api:8080");
        assert_eq!(upstream_origin("https://api"), "https://api");
        assert_eq!(upstream_origin("api:8080/x"), "api:8080");
    }

    #[test]
    fn render_goldens() {
        golden("app-no-ssl", &default_config(false), false, RootMode::App);
        golden("app-ssl", &default_config(false), true, RootMode::App);
        golden(
            "app-ssl-api-zone",
            &default_config(true),
            true,
            RootMode::App,
        );
        golden("site-ssl", &webapps_config(), true, RootMode::Site);
        golden("website-ssl", &webapps_config(), true, RootMode::Website);
        golden(
            "webapps-disabled",
            &NginxEdgeConfig::default(),
            true,
            RootMode::Site,
        );
    }

    #[test]
    fn api_zone_controls_limit_req() {
        let without = render_domain(
            &default_config(false),
            "cliente.example.com",
            true,
            RootMode::App,
        )
        .unwrap();
        let without_ssl = render_domain(
            &default_config(false),
            "cliente.example.com",
            false,
            RootMode::App,
        )
        .unwrap();
        let with = render_domain(
            &default_config(true),
            "cliente.example.com",
            true,
            RootMode::App,
        )
        .unwrap();
        assert_eq!(
            with.matches("include /etc/nginx/mnscloud/access-gateways/*.conf;")
                .count(),
            2
        );
        assert_eq!(
            without
                .matches("include /etc/nginx/mnscloud/access-gateways/*.conf;")
                .count(),
            2
        );
        assert_eq!(
            without_ssl
                .matches("include /etc/nginx/mnscloud/access-gateways/*.conf;")
                .count(),
            1
        );
        assert!(!without.contains("limit_req zone=mnscloud_api"));
        assert!(with.contains("limit_req zone=mnscloud_api burst=60 nodelay;"));
        assert_eq!(with.matches("client_max_body_size 51m;").count(), 2);
        assert!(without.contains("proxy_next_upstream off;"));
        assert!(with.contains("location = /loja { return 301 /loja/; }"));
    }

    #[test]
    fn site_mode_uses_its_map_and_webapps_root() {
        let rendered =
            render_domain(&webapps_config(), "www.loja.test", true, RootMode::Site).unwrap();
        let variable = rendered
            .lines()
            .find_map(|line| line.strip_prefix("map $upstream_http_x_mnscloud_site_csp "))
            .and_then(|line| line.strip_suffix(" {"));
        assert!(variable.is_some());
        assert_eq!(
            rendered
                .matches("proxy_hide_header X-Mnscloud-Site-Csp;")
                .count(),
            1
        );
        assert_eq!(
            rendered
                .matches("add_header Content-Security-Policy \"$mns_site_csp_")
                .count(),
            1
        );

        for mode in [RootMode::App, RootMode::Site, RootMode::Website] {
            let rendered =
                render_domain(&webapps_config(), "store.example.test", true, mode).unwrap();
            let storefront = rendered.find("location ^~ /loja/").unwrap();
            let catch_all = rendered.rfind("  location / {").unwrap();
            assert!(rendered[storefront..].contains("proxy_pass $api_upstream;"));
            assert!(rendered[storefront..].contains("rewrite ^/loja/(.*)$ /api/v1/loja/$1 break;"));
            assert!(storefront < catch_all);
            assert!(rendered.contains("proxy_pass $webapps_upstream;"));
        }
    }

    #[test]
    fn security_headers_match_each_deno_surface() {
        let app = security_headers("app", "    ", None);
        assert!(app.contains("frame-src 'self' https://www.youtube-nocookie.com"));
        assert!(app.contains("microphone=(self), camera=()"));
        assert!(security_headers("softphone", "    ", None).contains("frame-ancestors 'self'"));
        assert!(security_headers("scanner", "    ", None).contains("camera=(self)"));
        assert!(security_headers("timeclock", "    ", None).contains("geolocation=(self)"));
        assert!(security_headers("field", "    ", None)
            .contains("geolocation=(self), microphone=(), camera=(self)"));
        assert!(security_headers("site", "    ", None)
            .contains("proxy_hide_header X-Mnscloud-Site-Csp;"));
        assert!(security_headers("website", "    ", None).contains("frame-ancestors 'none'"));
        assert!(security_headers("site", "    ", Some("$site_csp")).contains("$site_csp"));
    }
}
