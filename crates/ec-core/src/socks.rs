use crate::endpoint::{ConnectTarget, TargetHost};
use crate::error::{EcError, EcResult};
use crate::output::{self, RouteKind, Scope};
use crate::socks_proxy::FallbackProxy;
use crate::socks_wire::{
    MethodNegotiation, SOCKS_REP_CMD_NOT_SUPPORTED, SOCKS_REP_GENERAL_FAILURE, SOCKS_REP_SUCCEEDED,
    SocksCommand, negotiate_method, read_socks_request, write_reply,
};
use std::fmt::Display;
use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;

const RELAY_BUFFER_SIZE: usize = 4096;
const TUNNEL_UPLOAD_BUFFER_SIZE: usize = 8 * 1024;

pub(crate) fn serve(bind_addr: &str, fallback_proxy: Option<FallbackProxy>) -> EcResult<()> {
    let normalized = normalize_bind_addr(bind_addr);
    let listener = TcpListener::bind(&normalized)
        .map_err(|e| EcError::Runtime(format!("socks bind failed on {bind_addr}: {e}")))?;
    log_socks_startup(&listener, fallback_proxy.as_ref());
    spawn_accept_loop(listener, fallback_proxy);

    let _reason = crate::runtime_state::wait_fatal_reason();
    Err(EcError::Runtime("runtime closed".to_string()))
}

fn normalize_bind_addr(bind_addr: &str) -> String {
    if bind_addr.starts_with(':') {
        format!("0.0.0.0{bind_addr}")
    } else {
        bind_addr.to_string()
    }
}

fn log_socks_startup(listener: &TcpListener, fallback_proxy: Option<&FallbackProxy>) {
    if let Some(proxy) = fallback_proxy {
        output::info(
            Scope::App,
            format_args!("fallback: proxy to {}", output::value(proxy.url.as_str())),
        );
    } else {
        output::info(Scope::App, "fallback: direct");
    }
    match listener.local_addr() {
        Ok(addr) => output::info(
            Scope::App,
            format_args!("listening on {}", output::value(addr)),
        ),
        Err(err) => output::warn(
            Scope::App,
            format_args!("listener bound, local address unavailable: {err}"),
        ),
    }
}

fn spawn_accept_loop(listener: TcpListener, fallback_proxy: Option<FallbackProxy>) {
    let fallback_proxy = fallback_proxy.map(Arc::new);
    thread::spawn(move || {
        loop {
            let (stream, _peer) = match listener.accept() {
                Ok(v) => v,
                Err(err) if is_retryable_accept_error(&err) => continue,
                Err(err) => {
                    let detail = format!("listener closed: {err}");
                    output::error(Scope::App, &detail);
                    crate::runtime_state::record_fatal(detail);
                    return;
                }
            };
            let fallback_proxy = fallback_proxy.clone();
            thread::spawn(move || {
                if let Err(failure) = handle_client(stream, fallback_proxy.as_deref()) {
                    let (scope, err) = failure.into_log_parts();
                    output::error(scope, crate::error::concise_error(err));
                }
            });
        }
    });
}

fn is_retryable_accept_error(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        ErrorKind::Interrupted | ErrorKind::ConnectionAborted | ErrorKind::ConnectionReset
    )
}

fn handle_client(
    mut client: TcpStream,
    fallback_proxy: Option<&FallbackProxy>,
) -> Result<(), ClientFailure> {
    match negotiate_method(&mut client).map_err(ClientFailure::Request)? {
        MethodNegotiation::Accepted => {}
        MethodNegotiation::ClientClosed => {
            #[cfg(debug_assertions)]
            output::debug(Scope::Req, "client closed before SOCKS handshake");
            return Ok(());
        }
        MethodNegotiation::Incomplete => {
            output::warn(Scope::Req, "client closed during SOCKS method negotiation");
            return Ok(());
        }
    }
    let request = read_socks_request(&mut client).map_err(ClientFailure::Request)?;
    match request.command {
        SocksCommand::Connect => {
            handle_connect(client, request.target, fallback_proxy).map_err(ClientFailure::Upstream)
        }
        SocksCommand::UdpAssociate => {
            reject_udp_associate(&mut client).map_err(ClientFailure::Request)
        }
        SocksCommand::Other(_) => {
            let _ = write_reply(&mut client, SOCKS_REP_CMD_NOT_SUPPORTED);
            Err(ClientFailure::Request(EcError::Runtime(format!(
                "unsupported socks command: {}",
                request.command
            ))))
        }
    }
}

fn handle_connect(
    client: TcpStream,
    target: ConnectTarget,
    fallback_proxy: Option<&FallbackProxy>,
) -> EcResult<()> {
    let route = decide_route(&target, fallback_proxy);
    output::info(Scope::Req, RouteLine(&target, &route));
    execute_route(client, &target, route)
}

fn reject_udp_associate(client: &mut TcpStream) -> EcResult<()> {
    write_reply(client, SOCKS_REP_CMD_NOT_SUPPORTED)?;
    output::warn(
        Scope::Req,
        "UDP ASSOCIATE rejected: listener supports TCP CONNECT only",
    );
    Ok(())
}

fn log_resolved_route_source(
    host: &TargetHost,
    resolved_ip: &TargetHost,
    source: crate::routing::RouteSource,
    dns_lookup: Option<crate::dns_resolver::ResolveSource>,
) {
    let arrow = output::weak(" -> ");
    if let Some(dns_lookup) = dns_lookup {
        match dns_lookup {
            crate::dns_resolver::ResolveSource::Cache => output::info(
                Scope::Upstream,
                format_args!(
                    "route DNS cache hit {}{}{}",
                    output::value(host),
                    arrow,
                    output::value(resolved_ip)
                ),
            ),
            crate::dns_resolver::ResolveSource::Server(server) => output::info(
                Scope::Upstream,
                format_args!(
                    "route DNS resolved {}{}{} via {}",
                    output::value(host),
                    arrow,
                    output::value(resolved_ip),
                    output::value(server)
                ),
            ),
        }
        return;
    }

    if source == crate::routing::RouteSource::DnsDataIpRule {
        output::info(
            Scope::Upstream,
            format_args!(
                "route dns.data resolved {}{}{}",
                output::value(host),
                arrow,
                output::value(resolved_ip)
            ),
        );
    }
}

fn decide_route<'a>(
    target: &ConnectTarget,
    fallback_proxy: Option<&'a FallbackProxy>,
) -> RouteDecision<'a> {
    match crate::routing::plan_target(target) {
        Ok(crate::routing::RoutePlan::Remote {
            dial,
            rc_id: _,
            rc_name,
            source,
            dns_lookup,
        }) => {
            log_resolved_route_source(target.host(), dial.host(), source, dns_lookup);
            RouteDecision::Remote {
                dial,
                rc_name: if rc_name.trim().is_empty() {
                    "unknown"
                } else {
                    rc_name
                },
                source,
                dns_lookup,
            }
        }
        Ok(crate::routing::RoutePlan::Fallback { reason }) => RouteDecision::Fallback {
            proxy: fallback_proxy,
            reason,
        },
        Err(err) => RouteDecision::Unavailable(crate::error::concise_error(err)),
    }
}

enum RouteDecision<'a> {
    Remote {
        dial: ConnectTarget,
        rc_name: &'a str,
        source: crate::routing::RouteSource,
        dns_lookup: Option<crate::dns_resolver::ResolveSource>,
    },
    Fallback {
        proxy: Option<&'a FallbackProxy>,
        reason: std::borrow::Cow<'static, str>,
    },
    Unavailable(String),
}

struct RouteLine<'a>(&'a ConnectTarget, &'a RouteDecision<'a>);

impl Display for RouteLine<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let target = self.0;
        let arrow = output::weak(" -> ");
        write!(f, "{target}{arrow}")?;
        match self.1 {
            RouteDecision::Remote { dial, rc_name, .. } => {
                write!(
                    f,
                    "{}{arrow}{rc_name}",
                    output::route_label(RouteKind::Remote)
                )?;
                if matches!(target.host(), TargetHost::Domain(_)) {
                    write!(f, "{}{dial}{}", output::weak("("), output::weak(")"))?;
                }
                Ok(())
            }
            RouteDecision::Fallback { proxy, .. } => {
                write!(f, "{}{arrow}", output::route_label(RouteKind::Fallback))?;
                match proxy {
                    Some(proxy) => write!(f, "{}", output::value(&proxy.url)),
                    None => write!(f, "{}", output::route_label(RouteKind::Direct)),
                }
            }
            RouteDecision::Unavailable(_) => write!(
                f,
                "{}{arrow}route planner unavailable",
                output::route_label(RouteKind::Fallback)
            ),
        }
    }
}

struct RoutePath<'a>(&'a ConnectTarget, &'a RouteDecision<'a>);

impl Display for RoutePath<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.1 {
            RouteDecision::Remote {
                dial,
                rc_name,
                source,
                dns_lookup,
            } => write!(
                f,
                "remote -> {rc_name}({dial}); source: {}",
                describe_route_source(*source, *dns_lookup)
            ),
            RouteDecision::Fallback {
                proxy: Some(proxy),
                reason,
            } => write!(f, "fallback -> {}; reason: {reason}", proxy.url),
            RouteDecision::Fallback {
                proxy: None,
                reason,
            } => write!(f, "fallback -> direct; dial: {}; reason: {reason}", self.0),
            RouteDecision::Unavailable(reason) => {
                write!(f, "fallback -> unavailable; reason: {reason}")
            }
        }
    }
}

struct RouteSourceDisplay {
    source: crate::routing::RouteSource,
    dns_lookup: Option<crate::dns_resolver::ResolveSource>,
}

fn describe_route_source(
    source: crate::routing::RouteSource,
    dns_lookup: Option<crate::dns_resolver::ResolveSource>,
) -> RouteSourceDisplay {
    RouteSourceDisplay { source, dns_lookup }
}

impl Display for RouteSourceDisplay {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use crate::dns_resolver::ResolveSource;
        use crate::routing::RouteSource;
        match (self.source, self.dns_lookup) {
            (RouteSource::DnsServer, Some(ResolveSource::Cache)) => f.write_str("dns-cache"),
            (RouteSource::CnameDnsServer, Some(ResolveSource::Cache)) => {
                f.write_str("cname-dns-cache")
            }
            (RouteSource::DnsServerIpRule, Some(ResolveSource::Cache)) => {
                f.write_str("dns-server-ip-rule-cache")
            }
            (
                RouteSource::DnsServer | RouteSource::CnameDnsServer | RouteSource::DnsServerIpRule,
                Some(ResolveSource::Server(server)),
            ) => write!(f, "{}({server})", self.source.label()),
            (source, Some(ResolveSource::Cache)) => write!(f, "{} via dns-cache", source.label()),
            (source, Some(ResolveSource::Server(server))) => {
                write!(f, "{} via dns-server({server})", source.label())
            }
            (source, None) => f.write_str(source.label()),
        }
    }
}

fn execute_route(
    mut client: TcpStream,
    target: &ConnectTarget,
    route: RouteDecision<'_>,
) -> EcResult<()> {
    let path = RoutePath(target, &route);
    match &route {
        RouteDecision::Remote { dial, .. } => {
            let conn = crate::netstack::open_tcp_connection(dial)
                .map_err(|e| reply_connect_error(&mut client, target, &path, e))?;
            write_connect_ok_reply(&mut client, target, &path)?;
            relay_tunnel(client, conn).map_err(|e| route_runtime_error(target, &path, e))
        }
        RouteDecision::Fallback { proxy, .. } => {
            let result = match proxy {
                Some(proxy) => proxy.connect(target),
                None => target
                    .connect()
                    .map_err(|err| EcError::Runtime(err.to_string())),
            };
            let conn = result.map_err(|e| reply_connect_error(&mut client, target, &path, e))?;
            write_connect_ok_reply(&mut client, target, &path)?;
            relay_direct(client, conn).map_err(|e| route_runtime_error(target, &path, e))
        }
        RouteDecision::Unavailable(_) => Err(reply_connect_error(
            &mut client,
            target,
            &path,
            "no route transport available",
        )),
    }
}

fn reply_connect_error(
    client: &mut TcpStream,
    target_display: &(impl Display + ?Sized),
    route_path: &(impl Display + ?Sized),
    err: impl std::fmt::Display,
) -> EcError {
    // Preserve the upstream cause even if the client has already disconnected.
    let _ = write_reply(client, SOCKS_REP_GENERAL_FAILURE);
    route_runtime_error(target_display, route_path, err)
}

fn route_runtime_error(
    target_display: &(impl Display + ?Sized),
    route_path: &(impl Display + ?Sized),
    err: impl std::fmt::Display,
) -> EcError {
    let cause = crate::error::concise_error(err);
    EcError::Runtime(format!("{target_display} -> {route_path}; error: {cause}"))
}

fn write_connect_ok_reply(
    client: &mut TcpStream,
    target_display: &(impl Display + ?Sized),
    route_path: &(impl Display + ?Sized),
) -> EcResult<()> {
    write_reply(client, SOCKS_REP_SUCCEEDED)
        .map_err(|e| route_runtime_error(target_display, route_path, e))
}

pub(crate) fn relay_tunnel(
    client: TcpStream,
    conn: crate::netstack::TunnelTcpConnection,
) -> EcResult<()> {
    let (sender, rx) = conn.into_parts();
    thread::scope(|scope| {
        let uplink = scope.spawn(|| relay_client_to_tunnel(&client, sender));
        let downlink = relay_tunnel_to_client(&client, rx);
        relay_worker_result(uplink.join(), "uplink").and(downlink)
    })
}

fn relay_direct(client: TcpStream, upstream: TcpStream) -> EcResult<()> {
    thread::scope(|scope| {
        let uplink = scope.spawn(|| pump_stream(&client, &upstream, "client to upstream"));
        let downlink = pump_stream(&upstream, &client, "upstream to client");
        relay_worker_result(uplink.join(), "uplink").and(downlink)
    })
}

fn relay_client_to_tunnel(
    mut client: &TcpStream,
    sender: crate::netstack::TunnelTcpSender,
) -> EcResult<()> {
    let mut buf = [0u8; TUNNEL_UPLOAD_BUFFER_SIZE];
    loop {
        match read_relay(&mut client, &mut buf) {
            Ok(0) => return sender.close(),
            Ok(n) => {
                if let Err(err) = sender.send(buf[..n].to_vec()) {
                    abort_stream(client);
                    return Err(err);
                }
            }
            Err(err) => {
                abort_stream(client);
                return relay_io_result(err, "client to tunnel read");
            }
        }
    }
}

fn relay_tunnel_to_client(
    mut client: &TcpStream,
    mut rx: crate::netstack::TunnelTcpReceiver,
) -> EcResult<()> {
    loop {
        let chunk = match rx.recv() {
            Ok(crate::netstack::TunnelTcpRead::Data(chunk)) => chunk,
            Ok(crate::netstack::TunnelTcpRead::Eof) => {
                shutdown_write(client, "client")?;
                continue;
            }
            Ok(crate::netstack::TunnelTcpRead::Closed) => return Ok(()),
            Err(err) => {
                abort_stream(client);
                return Err(err);
            }
        };
        if let Err(err) = client.write_all(&chunk) {
            abort_stream(client);
            return relay_io_result(err, "tunnel to client write");
        }
    }
}

fn pump_stream(mut src: &TcpStream, mut dst: &TcpStream, direction: &'static str) -> EcResult<()> {
    let mut buf = [0u8; RELAY_BUFFER_SIZE];
    let result = loop {
        match read_relay(&mut src, &mut buf) {
            Ok(0) => break Ok(()),
            Ok(n) => {
                if let Err(err) = dst.write_all(&buf[..n]) {
                    abort_stream(src);
                    abort_stream(dst);
                    break relay_io_result(err, &format!("{direction} write"));
                }
            }
            Err(err) => {
                abort_stream(src);
                abort_stream(dst);
                break relay_io_result(err, &format!("{direction} read"));
            }
        }
    };
    let shutdown_result = shutdown_write(dst, direction);
    result.and(shutdown_result)
}

fn relay_io_result(err: std::io::Error, context: &str) -> EcResult<()> {
    if is_expected_relay_io_error(&err) {
        Ok(())
    } else {
        Err(EcError::Runtime(format!("{context} failed: {err}")))
    }
}

fn read_relay(reader: &mut impl Read, buf: &mut [u8]) -> std::io::Result<usize> {
    loop {
        match reader.read(buf) {
            // Winsock cancellation must still terminate the relay, even if a
            // future std version maps WSAEINTR to Interrupted.
            Err(err)
                if err.kind() == ErrorKind::Interrupted && !is_expected_relay_io_error(&err) =>
            {
                continue;
            }
            result => return result,
        }
    }
}

fn shutdown_write(stream: &TcpStream, peer: &str) -> EcResult<()> {
    match stream.shutdown(Shutdown::Write) {
        Ok(()) => Ok(()),
        Err(err) if is_expected_relay_io_error(&err) => Ok(()),
        Err(err) => Err(EcError::Runtime(format!(
            "{peer} write shutdown failed: {err}"
        ))),
    }
}

fn abort_stream(stream: &TcpStream) {
    // Both relay directions borrow this same handle so cancellation reaches
    // the opposite worker even on Windows, where shutdown alone cannot wake it.
    // Prevent new I/O before canceling operations already waiting on this handle.
    let _ = stream.shutdown(Shutdown::Both);
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        use windows_sys::Win32::{Foundation::HANDLE, System::IO::CancelIoEx};

        // SAFETY: the borrowed stream keeps this socket handle alive. A null
        // OVERLAPPED cancels all pending I/O; it does not close the socket.
        unsafe {
            let _ = CancelIoEx(stream.as_raw_socket() as HANDLE, std::ptr::null());
        }
    }
}

fn relay_worker_result(
    result: thread::Result<EcResult<()>>,
    direction: &'static str,
) -> EcResult<()> {
    result.map_err(|_| EcError::Runtime(format!("{direction} relay worker panicked")))?
}

fn is_expected_relay_io_error(err: &std::io::Error) -> bool {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Networking::WinSock::{WSA_OPERATION_ABORTED, WSAEINTR};

        // Cancellation can surface through either blocking Winsock or overlapped I/O.
        if matches!(err.raw_os_error(), Some(WSAEINTR | WSA_OPERATION_ABORTED)) {
            return true;
        }
    }
    matches!(
        err.kind(),
        ErrorKind::BrokenPipe
            | ErrorKind::ConnectionAborted
            | ErrorKind::ConnectionReset
            | ErrorKind::NotConnected
            | ErrorKind::UnexpectedEof
    )
}

enum ClientFailure {
    Request(EcError),
    Upstream(EcError),
}

impl ClientFailure {
    fn into_log_parts(self) -> (Scope, EcError) {
        match self {
            Self::Request(err) => (Scope::Req, err),
            Self::Upstream(err) => (Scope::Upstream, err),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ClientFailure, ConnectTarget, RouteDecision, RouteLine, RoutePath,
        SOCKS_REP_GENERAL_FAILURE, SOCKS_REP_SUCCEEDED, describe_route_source, execute_route,
        handle_client, is_expected_relay_io_error, is_retryable_accept_error, normalize_bind_addr,
        relay_direct, relay_worker_result,
    };
    use crate::route_table::RouteTable;
    use crate::routing::RouteSource;
    use crate::socks_proxy::parse_fallback_proxy;
    use std::io::{Read, Write};
    use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
    use std::sync::Once;
    use std::thread;
    use std::time::Duration;

    static TEST_ROUTER_INIT: Once = Once::new();

    fn install_empty_test_router() {
        TEST_ROUTER_INIT.call_once(|| {
            crate::routing::install_route_table(RouteTable {
                rules: vec![],
                dns_servers: vec![],
                dns_records: vec![],
            })
            .unwrap();
        });
    }

    #[derive(Clone, Copy)]
    enum TestProxyKind {
        Socks5,
        Http,
    }

    impl TestProxyKind {
        fn scheme(self) -> &'static str {
            match self {
                Self::Socks5 => "socks5h",
                Self::Http => "http",
            }
        }
    }

    fn spawn_echo_server() -> (SocketAddr, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let worker = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 256];
            loop {
                let n = stream.read(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                stream.write_all(&buf[..n]).unwrap();
            }
            stream.shutdown(Shutdown::Write).unwrap();
        });
        (addr, worker)
    }

    fn relay_test_proxy(client: TcpStream, upstream: TcpStream) {
        let mut client_reader = client.try_clone().unwrap();
        let mut upstream_writer = upstream.try_clone().unwrap();
        let mut upstream_reader = upstream;
        let mut client_writer = client;

        let uplink = thread::spawn(move || {
            std::io::copy(&mut client_reader, &mut upstream_writer).unwrap();
            upstream_writer.shutdown(Shutdown::Write).unwrap();
        });
        std::io::copy(&mut upstream_reader, &mut client_writer).unwrap();
        client_writer.shutdown(Shutdown::Write).unwrap();
        uplink.join().unwrap();
    }

    fn read_http_connect_head(stream: &mut TcpStream) -> String {
        let mut head = Vec::new();
        loop {
            let mut byte = [0u8; 1];
            stream.read_exact(&mut byte).unwrap();
            head.push(byte[0]);
            assert!(head.len() <= 4096, "HTTP CONNECT head is too large");
            if head.ends_with(b"\r\n\r\n") {
                return String::from_utf8(head).unwrap();
            }
        }
    }

    fn negotiate_test_socks5_proxy(stream: &mut TcpStream, host: &str, port: u16) {
        let mut greeting = [0u8; 3];
        stream.read_exact(&mut greeting).unwrap();
        assert_eq!(greeting, [0x05, 0x01, 0x00]);
        stream.write_all(&[0x05, 0x00]).unwrap();

        let mut request_head = [0u8; 4];
        stream.read_exact(&mut request_head).unwrap();
        assert_eq!(request_head, [0x05, 0x01, 0x00, 0x03]);
        let mut host_len = [0u8; 1];
        stream.read_exact(&mut host_len).unwrap();
        let mut encoded_host = vec![0u8; host_len[0] as usize];
        stream.read_exact(&mut encoded_host).unwrap();
        let mut encoded_port = [0u8; 2];
        stream.read_exact(&mut encoded_port).unwrap();
        assert_eq!(encoded_host, host.as_bytes());
        assert_eq!(u16::from_be_bytes(encoded_port), port);

        stream
            .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
            .unwrap();
    }

    fn negotiate_test_http_proxy(stream: &mut TcpStream, host: &str, port: u16) {
        let head = read_http_connect_head(stream);
        let authority = format!("{host}:{port}");
        assert!(head.starts_with(&format!("CONNECT {authority} HTTP/1.1\r\n")));
        assert!(head.contains(&format!("\r\nHost: {authority}\r\n")));
        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .unwrap();
    }

    fn spawn_test_proxy(
        kind: TestProxyKind,
        target_addr: SocketAddr,
        expected_host: &'static str,
        expected_port: u16,
    ) -> (SocketAddr, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let worker = thread::spawn(move || {
            let (mut client, _) = listener.accept().unwrap();
            client
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            client
                .set_write_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            match kind {
                TestProxyKind::Socks5 => {
                    negotiate_test_socks5_proxy(&mut client, expected_host, expected_port)
                }
                TestProxyKind::Http => {
                    negotiate_test_http_proxy(&mut client, expected_host, expected_port)
                }
            }

            let target = TcpStream::connect(target_addr).unwrap();
            relay_test_proxy(client, target);
        });
        (addr, worker)
    }

    fn connect_test_socks_client(
        socks_addr: SocketAddr,
        target_host: &str,
        target_port: u16,
    ) -> TcpStream {
        let mut client = request_test_socks_client(socks_addr, target_host, target_port);
        let mut connect_reply = [0u8; 10];
        client.read_exact(&mut connect_reply).unwrap();
        assert_eq!(connect_reply[1], SOCKS_REP_SUCCEEDED);
        client
    }

    fn request_test_socks_client(
        socks_addr: SocketAddr,
        target_host: &str,
        target_port: u16,
    ) -> TcpStream {
        let mut client = TcpStream::connect(socks_addr).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        client
            .set_write_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        client.write_all(&[0x05, 0x01, 0x00]).unwrap();
        let mut method_reply = [0u8; 2];
        client.read_exact(&mut method_reply).unwrap();
        assert_eq!(method_reply, [0x05, 0x00]);

        let host = target_host.as_bytes();
        let mut request = vec![0x05, 0x01, 0x00, 0x03, host.len() as u8];
        request.extend_from_slice(host);
        request.extend_from_slice(&target_port.to_be_bytes());
        client.write_all(&request).unwrap();
        client
    }

    fn assert_connect_failure_reply(mut client: TcpStream) {
        let mut response = Vec::new();
        client.read_to_end(&mut response).unwrap();
        assert_eq!(
            response,
            [0x05, SOCKS_REP_GENERAL_FAILURE, 0, 1, 0, 0, 0, 0, 0, 0]
        );
    }

    #[test]
    fn invalid_domain_is_rejected_before_connecting_to_http_fallback() {
        let proxy_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", proxy_listener.local_addr().unwrap());
        let proxy = parse_fallback_proxy(Some(&url)).unwrap().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            handle_client(stream, Some(&proxy))
        });
        assert_connect_failure_reply(request_test_socks_client(
            addr,
            "good.test\r\nX-Injected: yes",
            443,
        ));
        let Err(ClientFailure::Request(error)) = server.join().unwrap() else {
            panic!("expected request rejection before route selection");
        };
        assert!(crate::error::concise_error(error).starts_with("invalid socks domain"));
        proxy_listener.set_nonblocking(true).unwrap();
        assert_eq!(
            proxy_listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn failed_direct_connection_sends_failure_reply_before_closing() {
        install_empty_test_router();
        // No listener can own port zero. A bound, non-listening socket instead
        // drops SYNs on macOS, so it cannot reliably produce a connect failure.
        let target: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            handle_client(stream, None)
        });
        assert_connect_failure_reply(request_test_socks_client(addr, "127.0.0.1", target.port()));
        let Err(ClientFailure::Upstream(error)) = server.join().unwrap() else {
            panic!("expected upstream failure");
        };
        assert!(error.to_string().contains(&format!("dial: {target}")));
    }

    #[test]
    fn rejected_proxy_connection_sends_failure_reply_and_keeps_upstream_cause() {
        install_empty_test_router();
        for kind in [TestProxyKind::Socks5, TestProxyKind::Http] {
            let proxy_listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let url = format!(
                "{}://{}",
                kind.scheme(),
                proxy_listener.local_addr().unwrap()
            );
            let proxy = parse_fallback_proxy(Some(&url)).unwrap().unwrap();
            let proxy_worker = thread::spawn(move || {
                let (mut stream, _) = proxy_listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                stream
                    .set_write_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                match kind {
                    TestProxyKind::Socks5 => {
                        assert_eq!(
                            crate::socks_wire::negotiate_method(&mut stream).unwrap(),
                            crate::socks_wire::MethodNegotiation::Accepted
                        );
                        crate::socks_wire::read_socks_request(&mut stream).unwrap();
                        crate::socks_wire::write_reply(&mut stream, 0x05).unwrap();
                    }
                    TestProxyKind::Http => {
                        read_http_connect_head(&mut stream);
                        stream
                            .write_all(b"HTTP/1.1 503 Service Unavailable\r\n\r\n")
                            .unwrap();
                    }
                }
            });
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let server = thread::spawn(move || {
                let (stream, _) = listener.accept().unwrap();
                handle_client(stream, Some(&proxy))
            });
            assert_connect_failure_reply(request_test_socks_client(
                addr,
                "upstream.example.test",
                443,
            ));
            let Err(ClientFailure::Upstream(error)) = server.join().unwrap() else {
                panic!("expected upstream failure");
            };
            let expected: &[&str] = match kind {
                TestProxyKind::Socks5 => &["0x05", "(connection refused)"],
                TestProxyKind::Http => &["503 Service Unavailable"],
            };
            let error = crate::error::concise_error(error);
            assert!(
                expected.iter().all(|part| error.contains(part)),
                "{error:?}"
            );
            proxy_worker.join().unwrap();
        }
    }

    #[test]
    fn unavailable_tunnel_or_route_sends_failure_reply() {
        for route in [
            RouteDecision::Remote {
                dial: ConnectTarget::new("::1", 443),
                rc_name: "unavailable",
                source: RouteSource::RuleIp,
                dns_lookup: None,
            },
            RouteDecision::Unavailable("no route transport available".to_string()),
        ] {
            let (client, relay) = tcp_pair();
            let server = thread::spawn(move || {
                execute_route(relay, &ConnectTarget::new("example.test", 443), route)
            });
            assert_connect_failure_reply(client);
            assert!(server.join().unwrap().is_err());
        }
    }

    #[test]
    fn failed_reply_write_preserves_the_original_error() {
        let (client, mut relay) = tcp_pair();
        relay.shutdown(Shutdown::Write).unwrap();
        let error = super::reply_connect_error(
            &mut relay,
            "example.test:443",
            "remote",
            "original failure",
        );
        assert_eq!(
            crate::error::concise_error(error),
            "example.test:443 -> remote; error: original failure"
        );
        let mut response = Vec::new();
        (&client).read_to_end(&mut response).unwrap();
        assert!(response.is_empty());
    }

    fn assert_proxy_fallback_relays_bidirectionally(kind: TestProxyKind) {
        const TARGET_HOST: &str = "fallback.test";
        const TARGET_PORT: u16 = 443;

        install_empty_test_router();
        let (target_addr, target_server) = spawn_echo_server();
        let (proxy_addr, proxy_server) =
            spawn_test_proxy(kind, target_addr, TARGET_HOST, TARGET_PORT);
        let proxy_url = format!("{}://{proxy_addr}", kind.scheme());
        let proxy = parse_fallback_proxy(Some(proxy_url.as_str()))
            .unwrap()
            .unwrap();

        let socks_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let socks_addr = socks_listener.local_addr().unwrap();
        let socks_server = thread::spawn(move || {
            let (stream, _) = socks_listener.accept().unwrap();
            handle_client(stream, Some(&proxy))
        });

        let mut client = connect_test_socks_client(socks_addr, TARGET_HOST, TARGET_PORT);
        let payload = b"fallback proxy relay test";
        client.write_all(payload).unwrap();
        let mut echoed = vec![0u8; payload.len()];
        client.read_exact(&mut echoed).unwrap();
        assert_eq!(echoed, payload);

        client.shutdown(Shutdown::Write).unwrap();
        let mut trailing = Vec::new();
        client.read_to_end(&mut trailing).unwrap();
        assert!(trailing.is_empty());
        assert!(socks_server.join().unwrap().is_ok());
        proxy_server.join().unwrap();
        target_server.join().unwrap();
    }

    #[test]
    fn normalize_bind_addr_expands_port_only() {
        assert_eq!(normalize_bind_addr(":1080"), "0.0.0.0:1080");
    }

    #[test]
    fn normalize_bind_addr_keeps_explicit_host() {
        assert_eq!(normalize_bind_addr("127.0.0.1:1080"), "127.0.0.1:1080");
    }

    #[test]
    fn listener_retries_only_transient_accept_errors() {
        assert!(is_retryable_accept_error(&std::io::Error::from(
            std::io::ErrorKind::Interrupted
        )));
        assert!(is_retryable_accept_error(&std::io::Error::from(
            std::io::ErrorKind::ConnectionAborted
        )));
        assert!(!is_retryable_accept_error(&std::io::Error::from(
            std::io::ErrorKind::Other
        )));
    }

    #[test]
    fn relay_treats_connection_teardown_as_expected() {
        assert!(is_expected_relay_io_error(&std::io::Error::from(
            std::io::ErrorKind::ConnectionReset
        )));
        assert!(is_expected_relay_io_error(&std::io::Error::from(
            std::io::ErrorKind::BrokenPipe
        )));
        assert!(!is_expected_relay_io_error(&std::io::Error::from(
            std::io::ErrorKind::Other
        )));
    }

    #[test]
    fn relay_worker_panics_are_reported() {
        let worker = thread::spawn(|| -> crate::error::EcResult<()> {
            panic!("relay test panic");
        });

        let err = relay_worker_result(worker.join(), "uplink").unwrap_err();
        assert_eq!(
            crate::error::concise_error(err),
            "uplink relay worker panicked"
        );
    }

    fn tcp_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (relay, _) = listener.accept().unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        peer.set_write_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        (peer, relay)
    }

    #[test]
    fn relay_preserves_half_close_in_both_directions() {
        for server_closes_first in [false, true] {
            let (client, relay_client) = tcp_pair();
            let (server, relay_upstream) = tcp_pair();
            let relay = thread::spawn(move || relay_direct(relay_client, relay_upstream));
            let (mut first, mut second) = if server_closes_first {
                (server, client)
            } else {
                (client, server)
            };
            first.write_all(b"before FIN").unwrap();
            first.shutdown(Shutdown::Write).unwrap();
            let mut data = Vec::new();
            second.read_to_end(&mut data).unwrap();
            assert_eq!(data, b"before FIN");
            second.write_all(b"after FIN").unwrap();
            second.shutdown(Shutdown::Write).unwrap();
            data.clear();
            first.read_to_end(&mut data).unwrap();
            assert_eq!(data, b"after FIN");
            assert!(relay.join().unwrap().is_ok());
        }
    }

    #[test]
    fn relay_reset_wakes_the_opposite_direction() {
        for (reset_client, after_transfer) in
            [(false, false), (true, false), (false, true), (true, true)]
        {
            let (mut client, relay_client) = tcp_pair();
            let (mut server, relay_upstream) = tcp_pair();
            let (done_tx, done_rx) = std::sync::mpsc::channel();
            let relay = thread::spawn(move || {
                let _ = done_tx.send(relay_direct(relay_client, relay_upstream));
            });
            if after_transfer {
                // Exercise teardown after both relay directions have handled I/O.
                client.write_all(b"request").unwrap();
                let mut request = [0u8; 7];
                server.read_exact(&mut request).unwrap();
                assert_eq!(&request, b"request");
                server.write_all(b"reply").unwrap();
                let mut reply = [0u8; 5];
                client.read_exact(&mut reply).unwrap();
                assert_eq!(&reply, b"reply");
            }
            let (reset_peer, mut remaining_peer) = if reset_client {
                (client, server)
            } else {
                (server, client)
            };
            socket2::SockRef::from(&reset_peer)
                .set_linger(Some(Duration::ZERO))
                .unwrap();
            drop(reset_peer);
            let mut data = Vec::new();
            remaining_peer.read_to_end(&mut data).unwrap();
            assert!(data.is_empty());
            let result = done_rx.recv_timeout(Duration::from_secs(2));
            assert!(
                matches!(result, Ok(Ok(()))),
                "relay teardown failed: reset_client={reset_client}, after_transfer={after_transfer}, result={result:?}"
            );
            relay.join().unwrap();
        }
    }

    #[test]
    fn abort_stream_disallows_further_io() {
        let (_peer, mut stream) = tcp_pair();
        super::abort_stream(&stream);
        assert_eq!(stream.read(&mut [0u8; 1]).unwrap(), 0);
        let err = stream.write(b"after abort").unwrap_err();
        assert!(is_expected_relay_io_error(&err), "{err:?}");
    }

    #[cfg(windows)]
    #[test]
    fn canceled_socket_io_is_expected_relay_teardown() {
        use windows_sys::Win32::Networking::WinSock::{
            WSA_OPERATION_ABORTED, WSAEACCES, WSAEINTR, WSAETIMEDOUT,
        };

        for code in [WSAEINTR, WSA_OPERATION_ABORTED] {
            let err = std::io::Error::from_raw_os_error(code);
            assert!(super::relay_io_result(err, "relay read").is_ok(), "{code}");
            assert_read_error_is_not_retried(std::io::Error::from_raw_os_error(code));
        }
        for code in [WSAETIMEDOUT, WSAEACCES] {
            let err = std::io::Error::from_raw_os_error(code);
            assert!(super::relay_io_result(err, "relay read").is_err(), "{code}");
        }
        assert!(!is_expected_relay_io_error(&std::io::Error::from(
            std::io::ErrorKind::TimedOut
        )));
    }

    struct InterruptedReader {
        input: std::io::Cursor<Vec<u8>>,
        error: Option<std::io::Error>,
    }

    impl Read for InterruptedReader {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            if let Some(error) = self.error.take() {
                return Err(error);
            }
            self.input.read(out)
        }
    }

    #[test]
    fn interrupted_relay_read_retries_without_losing_data_or_eof() {
        let mut reader = InterruptedReader {
            input: std::io::Cursor::new(b"payload".to_vec()),
            error: Some(std::io::ErrorKind::Interrupted.into()),
        };
        let mut out = [0; 7];
        assert_eq!(super::read_relay(&mut reader, &mut out).unwrap(), 7);
        assert_eq!(&out, b"payload");
        reader.error = Some(std::io::ErrorKind::Interrupted.into());
        assert_eq!(super::read_relay(&mut reader, &mut out).unwrap(), 0);
    }

    fn assert_read_error_is_not_retried(error: std::io::Error) {
        let kind = error.kind();
        let code = error.raw_os_error();
        let mut reader = InterruptedReader {
            input: std::io::Cursor::new(b"unread".to_vec()),
            error: Some(error),
        };
        let error = super::read_relay(&mut reader, &mut [0; 6]).unwrap_err();
        assert_eq!(error.kind(), kind);
        assert_eq!(error.raw_os_error(), code);
        assert_eq!(reader.input.position(), 0);
    }

    #[test]
    fn relay_read_preserves_failures_and_timeouts() {
        for kind in [
            std::io::ErrorKind::TimedOut,
            std::io::ErrorKind::WouldBlock,
            std::io::ErrorKind::ConnectionReset,
            std::io::ErrorKind::PermissionDenied,
        ] {
            assert_read_error_is_not_retried(kind.into());
        }
    }

    #[test]
    fn direct_fallback_keeps_ipv6_target_bracketed() {
        let target = ConnectTarget::new("2001:db8::1", 443);
        let route = RouteDecision::Fallback {
            proxy: None,
            reason: "IPv6 targets are fallback-only".into(),
        };
        assert_eq!(
            RoutePath(&target, &route).to_string(),
            "fallback -> direct; dial: [2001:db8::1]:443; reason: IPv6 targets are fallback-only"
        );
    }

    #[test]
    fn remote_error_path_uses_consistent_key_separator() {
        let target = ConnectTarget::new("example.com", 443);
        let route = RouteDecision::Remote {
            dial: ConnectTarget::new("192.0.2.1", 443),
            rc_name: "Example",
            source: RouteSource::DnsMap,
            dns_lookup: None,
        };

        assert_eq!(
            RoutePath(&target, &route).to_string(),
            "remote -> Example(192.0.2.1:443); source: dns-map"
        );
    }

    #[test]
    fn route_lines_preserve_layout_and_styles_for_domain_ip_and_fallback() {
        use crate::output::{self, RouteKind};
        let target = ConnectTarget::new("example.com", 443);
        let route = RouteDecision::Remote {
            dial: ConnectTarget::new("192.0.2.1", 443),
            rc_name: "Example",
            source: RouteSource::DnsMap,
            dns_lookup: None,
        };
        let arrow = output::weak(" -> ");
        assert_eq!(
            RouteLine(&target, &route).to_string(),
            format!(
                "example.com:443{arrow}{}{arrow}Example{}192.0.2.1:443{}",
                output::route_label(RouteKind::Remote),
                output::weak("("),
                output::weak(")")
            )
        );
        let target = ConnectTarget::new("192.0.2.1", 443);
        assert_eq!(
            RouteLine(&target, &route).to_string(),
            format!(
                "192.0.2.1:443{arrow}{}{arrow}Example",
                output::route_label(RouteKind::Remote)
            )
        );
        let target = ConnectTarget::new("2001:db8::1", 443);
        let proxy = parse_fallback_proxy(Some("socks5h://127.0.0.1:1080"))
            .unwrap()
            .unwrap();
        for proxy in [None, Some(&proxy)] {
            let route = RouteDecision::Fallback {
                proxy,
                reason: "IPv6 targets are fallback-only".into(),
            };
            let suffix = match proxy {
                Some(proxy) => output::value(&proxy.url).to_string(),
                None => output::route_label(RouteKind::Direct).to_string(),
            };
            assert_eq!(
                RouteLine(&target, &route).to_string(),
                format!(
                    "[2001:db8::1]:443{arrow}{}{arrow}{suffix}",
                    output::route_label(RouteKind::Fallback)
                )
            );
        }
    }

    #[test]
    fn cname_dns_map_source_keeps_lookup_provenance() {
        let server = "192.0.2.53:53".parse().unwrap();

        assert_eq!(
            describe_route_source(
                RouteSource::CnameDnsMap,
                Some(crate::dns_resolver::ResolveSource::Server(server))
            )
            .to_string(),
            "cname-dns-map via dns-server(192.0.2.53:53)"
        );
    }

    #[test]
    fn planner_error_path_does_not_repeat_planner_unavailable() {
        let target = ConnectTarget::new("example.com", 443);
        let route = RouteDecision::Unavailable("route matcher is not initialized".to_string());

        assert_eq!(
            RoutePath(&target, &route).to_string(),
            "fallback -> unavailable; reason: route matcher is not initialized"
        );
    }

    #[test]
    fn udp_associate_is_rejected_at_the_socks_boundary() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            handle_client(stream, None)
        });

        let mut client = TcpStream::connect(addr).unwrap();
        client.write_all(&[0x05, 0x01, 0x00]).unwrap();
        let mut method_reply = [0u8; 2];
        client.read_exact(&mut method_reply).unwrap();
        assert_eq!(method_reply, [0x05, 0x00]);

        client
            .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .unwrap();
        let mut command_reply = [0u8; 10];
        client.read_exact(&mut command_reply).unwrap();
        assert_eq!(command_reply[1], 0x07);
        assert!(server.join().unwrap().is_ok());
    }

    #[test]
    fn closed_socks_greetings_end_before_request_handling() {
        for hello in [&[][..], &[5][..], &[5, 2][..], &[5, 2, 0][..]] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            client
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            client
                .set_write_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let (server, _) = listener.accept().unwrap();
            server
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            client.write_all(hello).unwrap();
            client.shutdown(Shutdown::Write).unwrap();

            assert!(handle_client(server, None).is_ok());
            let mut reply = Vec::new();
            client.read_to_end(&mut reply).unwrap();
            assert!(reply.is_empty());
        }
    }

    #[test]
    fn invalid_socks_handshake_is_a_request_failure() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            handle_client(stream, None)
        });

        let mut client = TcpStream::connect(addr).unwrap();
        client.write_all(&[0x04, 0x00]).unwrap();

        assert!(matches!(
            server.join().unwrap(),
            Err(ClientFailure::Request(_))
        ));
    }

    #[test]
    fn socks_connect_direct_fallback_relays_bidirectionally() {
        install_empty_test_router();

        let echo_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let echo_addr = match echo_listener.local_addr().unwrap() {
            SocketAddr::V4(addr) => addr,
            SocketAddr::V6(_) => panic!("expected ipv4 echo listener"),
        };
        let echo_server = thread::spawn(move || {
            let (mut stream, _) = echo_listener.accept().unwrap();
            let mut buf = [0u8; 256];
            loop {
                let n = stream.read(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                stream.write_all(&buf[..n]).unwrap();
            }
            stream.shutdown(Shutdown::Write).unwrap();
        });

        let socks_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let socks_addr = socks_listener.local_addr().unwrap();
        let socks_server = thread::spawn(move || {
            let (stream, _) = socks_listener.accept().unwrap();
            handle_client(stream, None)
        });

        let mut client = TcpStream::connect(socks_addr).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        client
            .set_write_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        client.write_all(&[0x05, 0x01, 0x00]).unwrap();
        let mut method_reply = [0u8; 2];
        client.read_exact(&mut method_reply).unwrap();
        assert_eq!(method_reply, [0x05, 0x00]);

        let mut connect_request = vec![0x05, 0x01, 0x00, 0x01];
        connect_request.extend_from_slice(&echo_addr.ip().octets());
        connect_request.extend_from_slice(&echo_addr.port().to_be_bytes());
        client.write_all(&connect_request).unwrap();
        let mut connect_reply = [0u8; 10];
        client.read_exact(&mut connect_reply).unwrap();
        assert_eq!(connect_reply[1], SOCKS_REP_SUCCEEDED);

        let payload = b"SHIEP-Pipeline relay test";
        client.write_all(payload).unwrap();
        let mut echoed = vec![0u8; payload.len()];
        client.read_exact(&mut echoed).unwrap();
        assert_eq!(echoed, payload);

        client.shutdown(Shutdown::Write).unwrap();
        let mut trailing = Vec::new();
        client.read_to_end(&mut trailing).unwrap();
        assert!(trailing.is_empty());
        assert!(socks_server.join().unwrap().is_ok());
        echo_server.join().unwrap();
    }

    #[test]
    fn socks_connect_socks5_fallback_relays_bidirectionally() {
        assert_proxy_fallback_relays_bidirectionally(TestProxyKind::Socks5);
    }

    #[test]
    fn socks_connect_http_fallback_relays_bidirectionally() {
        assert_proxy_fallback_relays_bidirectionally(TestProxyKind::Http);
    }
}
