use crate::modules::config::load_app_config;
use once_cell::sync::Lazy;
use rquest::{Client, Proxy};
use rquest_util::Emulation;
use std::collections::HashMap;
use std::sync::RwLock;

/// 共享客户端的身份：决定超时长度与是否启用 JA3/TLS 仿真。
///
/// 每个组合只构建一次并长期复用（`Client` 自带连接池，clone 很轻且共享同一个池）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct ClientKey {
    timeout_secs: u64,
    emulated: bool,
}

impl ClientKey {
    const fn new(timeout_secs: u64, emulated: bool) -> Self {
        Self {
            timeout_secs,
            emulated,
        }
    }
}

struct SharedClients {
    built: HashMap<ClientKey, Client>,
}

impl SharedClients {
    fn new() -> Self {
        Self {
            built: HashMap::new(),
        }
    }

    fn get(&mut self, key: ClientKey) -> Client {
        if let Some(client) = self.built.get(&key) {
            return client.clone();
        }
        let client = if key.emulated {
            create_base_client(key.timeout_secs)
        } else {
            create_standard_client(key.timeout_secs)
        };
        self.built.insert(key, client.clone());
        client
    }
}

static SHARED_CLIENTS: Lazy<RwLock<SharedClients>> =
    Lazy::new(|| RwLock::new(SharedClients::new()));

fn acquire(key: ClientKey) -> Client {
    let mut guard = SHARED_CLIENTS
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    guard.get(key)
}

/// 丢弃所有已构建的共享客户端，令其在下次访问时按当前配置重建。
///
/// **为什么必须存在**：`create_base_client` / `create_standard_client` 只在**构建时**
/// 读取一次 `load_app_config().proxy.upstream_proxy`。这些客户端此前是 `Lazy` 静态值 ——
/// 首次使用即定型、永不重建，于是用户在运行期间改动上游代理后，
/// 主请求路径已热更新（`UpstreamClient::rebuild_default_client`），
/// 但这些共享客户端仍带着**旧代理**继续跑：表现为「改完代理，聊天正常，
/// 但 token 刷新 / 配额刷新 / 项目解析（loadCodeAssist）一直失败」，
/// 必须重启应用才能恢复。
///
/// 调用点：`AxumServer::update_proxy`（上游代理热更新）。
/// 采用惰性重建 —— 若之后无人使用，不付出任何构建成本。
pub fn invalidate_shared_clients() {
    let mut guard = SHARED_CLIENTS
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let dropped = guard.built.len();
    guard.built.clear();
    if dropped > 0 {
        tracing::info!(
            dropped,
            "Discarded shared HTTP clients after upstream proxy change; rebuild on next use"
        );
    }
}

/// 测试用：列出当前已构建的客户端 key。
#[cfg(test)]
fn shared_client_keys() -> Vec<ClientKey> {
    let guard = SHARED_CLIENTS
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    guard.built.keys().copied().collect()
}

/// 统一的 HTTP 客户端（15s 超时，带 JA3 仿真）
pub fn get_client() -> Client {
    acquire(ClientKey::new(15, true))
}

/// 标准 HTTP 客户端（15s 超时，**不带** JA3 仿真）
pub fn get_standard_client() -> Client {
    acquire(ClientKey::new(15, false))
}

/// 长超时的标准客户端（60s，**不带** JA3 仿真）
pub fn get_long_standard_client() -> Client {
    acquire(ClientKey::new(60, false))
}

/// 应用当前上游代理配置到 builder 上。
fn apply_upstream_proxy(builder: rquest::ClientBuilder, label: &str) -> rquest::ClientBuilder {
    if let Ok(config) = load_app_config() {
        let proxy_config = config.proxy.upstream_proxy;
        if proxy_config.enabled && !proxy_config.url.is_empty() {
            let redacted =
                crate::proxy::proxy_pool::ProxyPoolManager::redact_proxy_url(&proxy_config.url);
            match Proxy::all(&proxy_config.url) {
                Ok(proxy) => {
                    tracing::info!("{} enabled upstream proxy: {}", label, redacted);
                    return builder.proxy(proxy);
                }
                Err(e) => {
                    tracing::error!("invalid_proxy_url: {}, error: {}", redacted, e);
                }
            }
        }
    }
    builder
}

/// Google 上游出站的统一 TLS/HTTP2 仿真入口（所有 cloudcode-pa 调用必须共用）。
///
/// 行为契约（实测 rquest-util 2.2.1）：
/// - `.emulation(Emulation::Chrome123)` 默认会把**浏览器导航头**写入 client 默认头：
///   `sec-ch-ua*`、`upgrade-insecure-requests: 1`、`sec-fetch-dest: document`、
///   `sec-fetch-mode: navigate`、`sec-fetch-site: none`、`accept: text/html,...`、
///   `accept-language: en-US,...`。官方 Antigravity CLI / Hub 调用 `v1internal` 时
///   **从不**携带这些头，带上它们等于在每个请求上声明「我是浏览器仿真网关」。
/// - 因此必须 `skip_headers(true)`：仅保留 TLS / HTTP2 指纹仿真，不注入任何默认头。
/// - `accept-encoding` 显式对齐官方实抓值 `gzip, deflate, br`（rquest 自动值为
///   `gzip, br, zstd, deflate`，与官方不一致）。
///
/// 禁止在其它位置直接调用 `.emulation(Emulation::ChromeXXX)` 构建 Google 出站客户端。
pub fn apply_google_egress_emulation(builder: rquest::ClientBuilder) -> rquest::ClientBuilder {
    let option = rquest_util::EmulationOption::builder()
        .emulation(Emulation::Chrome123)
        .skip_headers(true)
        .build();
    let mut headers = rquest::header::HeaderMap::new();
    headers.insert(
        rquest::header::ACCEPT_ENCODING,
        rquest::header::HeaderValue::from_static(GOOGLE_EGRESS_ACCEPT_ENCODING),
    );
    builder.emulation(option).default_headers(headers)
}

/// 官方 Antigravity CLI 实抓的 `Accept-Encoding` 值
pub const GOOGLE_EGRESS_ACCEPT_ENCODING: &str = "gzip, deflate, br";

/// Base client creation logic with JA3 Emulation
fn create_base_client(timeout_secs: u64) -> Client {
    let builder = apply_google_egress_emulation(Client::builder())
        .connect_timeout(std::time::Duration::from_secs(5))
        .pool_idle_timeout(std::time::Duration::from_secs(45))
        .timeout(std::time::Duration::from_secs(timeout_secs));
    let builder = apply_upstream_proxy(builder, "HTTP shared client");

    tracing::info!("Initialized JA3/TLS Impersonation (Chrome123)");
    builder.build().unwrap_or_else(|_| Client::new())
}

/// Base client creation logic strictly WITHOUT JA3 Emulation (Pure Native)
fn create_standard_client(timeout_secs: u64) -> Client {
    // No .emulation(Emulation::Chrome123) here!
    let builder = Client::builder()
        .connect_timeout(std::time::Duration::from_secs(5))
        .pool_idle_timeout(std::time::Duration::from_secs(45))
        .timeout(std::time::Duration::from_secs(timeout_secs));
    let builder = apply_upstream_proxy(builder, "HTTP standard client");

    tracing::info!("Initialized Pure Native Standard Client");
    builder.build().unwrap_or_else(|_| Client::new())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 回归门禁：Google 出站客户端不得携带任何浏览器导航默认头，
    /// Accept-Encoding 必须与官方 CLI 实抓一致。
    #[tokio::test]
    async fn google_egress_client_sends_no_browser_navigation_headers() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 8192];
            let n = sock.read(&mut buf).await.unwrap();
            sock.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n")
                .await
                .unwrap();
            String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase()
        });
        let client = apply_google_egress_emulation(Client::builder())
            .build()
            .unwrap();
        let _ = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            client
                .post(format!("http://{addr}/v1internal:streamGenerateContent"))
                .header("content-type", "application/json")
                .body("{}")
                .send(),
        )
        .await;
        let raw = tokio::time::timeout(std::time::Duration::from_secs(10), server)
            .await
            .expect("server timeout")
            .unwrap();
        for leaked in [
            "sec-ch-ua",
            "sec-fetch-",
            "upgrade-insecure-requests",
            "accept-language",
            "accept: text/html",
        ] {
            assert!(
                !raw.contains(leaked),
                "leaked browser header `{leaked}`:\n{raw}"
            );
        }
        assert!(
            raw.contains("accept-encoding: gzip, deflate, br\r\n"),
            "accept-encoding must match official CLI:\n{raw}"
        );
    }

    fn emulated_15_key() -> ClientKey {
        ClientKey::new(15, true)
    }

    #[test]
    fn shared_client_is_cached_until_invalidated() {
        let _guard = crate::proxy::config::TEST_CONFIG_LOCK
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        invalidate_shared_clients();

        let _ = get_client();
        assert!(
            shared_client_keys().contains(&emulated_15_key()),
            "get_client 应产出对应 key 的客户端"
        );

        // 同一 key 只应存在一份（HashMap 语义），重复获取不得新建实例。
        let _ = get_client();
        let count = shared_client_keys()
            .iter()
            .filter(|k| **k == emulated_15_key())
            .count();
        assert_eq!(count, 1, "重复获取同一 key 不应产生第二个实例");
    }

    /// 这是本次修复的核心语义：上游代理热更新后，已构建的共享客户端必须被丢弃，
    /// 否则它们会带着**旧代理**继续跑（token 刷新 / 配额刷新 / 项目解析）。
    #[test]
    fn invalidate_drops_clients_so_they_rebuild_with_current_proxy() {
        let _guard = crate::proxy::config::TEST_CONFIG_LOCK
            .lock()
            .unwrap_or_else(|p| p.into_inner());

        let _ = get_client();
        assert!(shared_client_keys().contains(&emulated_15_key()));

        invalidate_shared_clients();
        assert!(
            !shared_client_keys().contains(&emulated_15_key()),
            "invalidate 必须丢弃已构建的客户端，否则改代理后仍走旧代理直到重启"
        );

        // 下次访问按当前配置重建
        let _ = get_client();
        assert!(
            shared_client_keys().contains(&emulated_15_key()),
            "失效后应重新构建"
        );

        invalidate_shared_clients();
    }
}
