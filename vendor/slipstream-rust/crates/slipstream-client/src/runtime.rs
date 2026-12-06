mod path;
mod setup;

use self::path::{
    apply_path_mode, drain_path_events, fetch_path_quality, find_resolver_by_addr_mut,
    loop_burst_total, path_poll_burst_max,
};
use self::setup::{bind_tcp_listener, bind_udp_socket, effective_mtu, map_io};

// Android-specific imports for state signaling
#[cfg(target_os = "android")]
use crate::android::{
    exceeded_max_failures, record_connection_failure, reset_quic_ready, signal_listener_ready,
    signal_quic_ready,
};

/// Cooperative shutdown requested by the embedding application through
/// `ClientConfig::shutdown`.
fn config_shutdown_requested(config: &ClientConfig<'_>) -> bool {
    config
        .shutdown
        .map(|flag| flag.load(std::sync::atomic::Ordering::Relaxed))
        .unwrap_or(false)
}

#[cfg(target_os = "android")]
fn should_shutdown(config: &ClientConfig<'_>) -> bool {
    config_shutdown_requested(config) || crate::android::should_shutdown()
}

#[cfg(not(target_os = "android"))]
fn should_shutdown(config: &ClientConfig<'_>) -> bool {
    config_shutdown_requested(config)
}
#[cfg(not(target_os = "android"))]
fn signal_listener_ready() {}
#[cfg(not(target_os = "android"))]
fn signal_quic_ready() {}
#[cfg(not(target_os = "android"))]
fn reset_quic_ready() {}
#[cfg(not(target_os = "android"))]
fn record_connection_failure() {}
#[cfg(not(target_os = "android"))]
fn exceeded_max_failures() -> bool {
    false
}
use crate::dns::{
    add_paths, expire_inflight_polls, handle_dns_response, maybe_report_debug, probe_resolvers,
    refresh_resolver_path, resolve_resolvers, resolver_mode_to_c, send_poll_queries,
    sockaddr_storage_to_socket_addr, DnsResponseContext, SocketFamily, CLIENT_PACKET_LOOP_RECV_MAX,
    CLIENT_PACKET_LOOP_SEND_MAX, PROBE_TIMEOUT_MS,
};
use crate::error::ClientError;
use crate::pacing::{cwnd_target_polls, inflight_packet_estimate};
use crate::pinning::configure_pinned_certificate;
use crate::streams::{
    acceptor::ClientAcceptor, client_callback, drain_commands, drain_stream_data, handle_command,
    ClientState, Command,
};
use slipstream_core::net::is_transient_udp_error;
use slipstream_dns::{build_qname, encode_query, QueryParams, CLASS_IN, RR_TXT};
use slipstream_ffi::{
    configure_quic, configure_quic_with_custom,
    picoquic::{
        picoquic_close, picoquic_cnx_t, picoquic_connection_id_t, picoquic_create,
        picoquic_create_client_cnx, picoquic_current_time, picoquic_disable_keep_alive,
        picoquic_enable_keep_alive, picoquic_enable_path_callbacks,
        picoquic_enable_path_callbacks_default, picoquic_get_next_wake_delay,
        picoquic_prepare_next_packet_ex, picoquic_set_callback, picoquic_set_default_idle_timeout,
        picoquic_set_default_multipath_option, slipstream_has_ready_stream,
        slipstream_is_flow_blocked, slipstream_mixed_cc_algorithm, slipstream_set_cc_override,
        slipstream_set_default_path_mode, PICOQUIC_CONNECTION_ID_MAX_SIZE,
        PICOQUIC_MAX_PACKET_SIZE,
    },
    socket_addr_to_storage, take_crypto_errors, ClientConfig, QuicGuard, ResolverMode,
};
use std::ffi::CString;
use std::net::Ipv6Addr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, Notify};
use tokio::time::sleep;
use tracing::{debug, error, info, warn};

// Protocol defaults; see docs/config.md for details.
const SLIPSTREAM_ALPN: &str = "picoquic_sample";
const SLIPSTREAM_SNI: &str = "test.example.com";
const DNS_WAKE_DELAY_MAX_US: i64 = 10_000_000;
// Active transfers wake at least every 15 ms so a slow resolver response
// cannot leave the demand window idle.
const DNS_POLL_SLICE_US: u64 = 15_000;
const RECONNECT_SLEEP_MIN_MS: u64 = 250;
const RECONNECT_SLEEP_MAX_MS: u64 = 5_000;
const FLOW_BLOCKED_LOG_INTERVAL_US: u64 = 1_000_000;
const IDLE_THRESHOLD_US: u64 = 2_000_000; // 2s without streams → idle

fn is_ipv6_unspecified(host: &str) -> bool {
    host.parse::<Ipv6Addr>()
        .map(|addr| addr.is_unspecified())
        .unwrap_or(false)
}

fn drain_disconnected_commands(command_rx: &mut mpsc::UnboundedReceiver<Command>) -> usize {
    let mut dropped = 0usize;
    while let Ok(command) = command_rx.try_recv() {
        dropped += 1;
        if let Command::NewStream { stream, .. } = command {
            drop(stream);
        }
    }
    dropped
}

pub async fn run_client(config: &ClientConfig<'_>) -> Result<i32, ClientError> {
    let domain_len = config.domain.len();
    // Every QUIC datagram becomes one DNS query, so the framing budget for the
    // domain is a hard ceiling: a larger MTU would make `build_qname` reject
    // every packet. The requested MTU can only stay at or below that ceiling.
    let mtu = effective_mtu(config.mtu, domain_len)?;
    let udp = bind_udp_socket(config.physical_bind_ipv4).await?;

    let (command_tx, mut command_rx) = mpsc::unbounded_channel();
    let data_notify = Arc::new(Notify::new());
    let acceptor = ClientAcceptor::new();
    let debug_streams = config.debug_streams;
    let tcp_host = config.tcp_listen_host;
    let tcp_port = config.tcp_listen_port;
    let mut bound_host = tcp_host.to_string();
    let listener = match bind_tcp_listener(tcp_host, tcp_port).await {
        Ok(listener) => listener,
        Err(err) => {
            if is_ipv6_unspecified(tcp_host) {
                warn!(
                    "Failed to bind TCP listener on {}:{} ({}); falling back to 0.0.0.0",
                    tcp_host, tcp_port, err
                );
                match bind_tcp_listener("0.0.0.0", tcp_port).await {
                    Ok(listener) => {
                        bound_host = "0.0.0.0".to_string();
                        listener
                    }
                    Err(fallback_err) => {
                        return Err(ClientError::new(format!(
                            "Failed to bind TCP listener on {}:{} ({}) or 0.0.0.0:{} ({})",
                            tcp_host, tcp_port, err, tcp_port, fallback_err
                        )));
                    }
                }
            } else {
                return Err(err);
            }
        }
    };
    acceptor.spawn(listener, command_tx.clone());
    info!("Listening on TCP port {} (host {})", tcp_port, bound_host);

    // Signal to Android that the TCP listener is ready
    signal_listener_ready();

    let alpn = CString::new(SLIPSTREAM_ALPN)
        .map_err(|_| ClientError::new("ALPN contains an unexpected null byte"))?;
    let sni = CString::new(SLIPSTREAM_SNI)
        .map_err(|_| ClientError::new("SNI contains an unexpected null byte"))?;
    let cc_override = match config.congestion_control {
        Some(value) => Some(CString::new(value).map_err(|_| {
            ClientError::new("Congestion control contains an unexpected null byte")
        })?),
        None => None,
    };

    let mut state = Box::new(ClientState::new(
        command_tx,
        data_notify.clone(),
        debug_streams,
        acceptor,
    ));
    let state_ptr: *mut ClientState = &mut *state;
    let _state = state;

    let mut reconnect_delay = Duration::from_millis(RECONNECT_SLEEP_MIN_MS);
    let resolver_count = config.resolvers.len();
    let mut primary_idx: usize = 0;

    loop {
        // Check for shutdown before QUIC setup (picoquic_create etc. can be slow)
        if should_shutdown(config) {
            info!("Shutdown signal received before QUIC setup, exiting");
            return Ok(0);
        }

        let mut resolvers = resolve_resolvers(
            config.resolvers,
            mtu,
            config.debug_poll,
            primary_idx,
            config.physical_bind_ipv4,
        )?;
        if resolvers.is_empty() {
            return Err(ClientError::new("At least one resolver is required"));
        }

        // Probe all resolvers to find the fastest responding one
        if resolvers.len() > 1 {
            if let Some(best) =
                probe_resolvers(&udp, &resolvers, config.domain, PROBE_TIMEOUT_MS).await
            {
                if best != primary_idx {
                    info!(
                        "Probe selected resolver {} (index {}) over current primary (index {})",
                        resolvers[best].addr, best, primary_idx
                    );
                    primary_idx = best;
                    resolvers = resolve_resolvers(
                        config.resolvers,
                        mtu,
                        config.debug_poll,
                        primary_idx,
                        config.physical_bind_ipv4,
                    )?;
                }
            } else {
                warn!(
                    "No resolver responded to probe within timeout, using index {}",
                    primary_idx
                );
            }
        }

        let mut local_addr_storage = socket_addr_to_storage(udp.local_addr().map_err(map_io)?);

        let current_time = unsafe { picoquic_current_time() };
        let quic = unsafe {
            picoquic_create(
                8,
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                alpn.as_ptr(),
                Some(client_callback),
                state_ptr as *mut _,
                None,
                std::ptr::null_mut(),
                std::ptr::null(),
                current_time,
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
                0,
            )
        };
        if quic.is_null() {
            let crypto_errors = take_crypto_errors();
            if crypto_errors.is_empty() {
                return Err(ClientError::new("Could not create QUIC context"));
            }
            return Err(ClientError::new(format!(
                "Could not create QUIC context (TLS errors: {})",
                crypto_errors.join("; ")
            )));
        }
        let _quic_guard = QuicGuard::new(quic);
        let mixed_cc = unsafe { slipstream_mixed_cc_algorithm };
        if mixed_cc.is_null() {
            return Err(ClientError::new("Could not load mixed congestion control"));
        }
        unsafe {
            // Apply the profile's congestion control directly as picoquic's
            // default algorithm. Previously the name only fed the mixed-CC
            // global override, so the advertised bbr/cubic choice could be
            // silently ignored. The mixed algorithm remains the default when
            // no explicit profile choice was made.
            match cc_override.as_ref() {
                Some(name) => configure_quic(quic, name.as_ptr(), mtu),
                None => configure_quic_with_custom(quic, mixed_cc, mtu),
            }
            // Keep multipath negotiation explicitly enabled even if a future
            // common-config change drops it: secondary resolver paths must be
            // eligible for packet scheduling, not just probed.
            picoquic_set_default_multipath_option(quic, 1);
            if config.idle_timeout_ms > 0 {
                picoquic_set_default_idle_timeout(quic, config.idle_timeout_ms);
                info!("QUIC idle timeout set to {}ms", config.idle_timeout_ms);
            }
            picoquic_enable_path_callbacks_default(quic, 1);
            // The direct default algorithm above is authoritative; clear any
            // stale override from a previous connection.
            slipstream_set_cc_override(std::ptr::null());
        }
        unsafe {
            slipstream_set_default_path_mode(resolver_mode_to_c(resolvers[primary_idx].mode));
        }
        if let Some(cert) = config.cert {
            configure_pinned_certificate(quic, cert).map_err(ClientError::new)?;
        }
        let mut server_storage = resolvers[primary_idx].storage;
        info!(
            "Using resolver {} as primary (index {})",
            resolvers[primary_idx].addr, primary_idx
        );
        // picoquic_create_client_cnx calls picoquic_start_client_cnx internally (see picoquic/quicctx.c).
        let cnx = unsafe {
            picoquic_create_client_cnx(
                quic,
                &mut server_storage as *mut _ as *mut slipstream_ffi::sockaddr,
                current_time,
                0,
                sni.as_ptr(),
                alpn.as_ptr(),
                Some(client_callback),
                state_ptr as *mut _,
            )
        };
        if cnx.is_null() {
            return Err(ClientError::new("Could not create QUIC connection"));
        }

        apply_path_mode(cnx, &mut resolvers[primary_idx])?;

        unsafe {
            picoquic_set_callback(cnx, Some(client_callback), state_ptr as *mut _);
            picoquic_enable_path_callbacks(cnx, 1);
            if config.keep_alive_interval > 0 {
                picoquic_enable_keep_alive(cnx, config.keep_alive_interval as u64 * 1000);
            } else {
                picoquic_disable_keep_alive(cnx);
            }
        }

        if config.gso {
            warn!("GSO is not implemented in the Rust client loop yet.");
        }

        let mut dns_id = 1u16;
        let mut recv_buf = vec![0u8; 4096];
        let mut send_buf = vec![0u8; PICOQUIC_MAX_PACKET_SIZE];
        let packet_loop_send_max = loop_burst_total(&resolvers, CLIENT_PACKET_LOOP_SEND_MAX);
        let packet_loop_recv_max = loop_burst_total(&resolvers, CLIENT_PACKET_LOOP_RECV_MAX);
        let mut zero_send_loops = 0u64;
        let mut zero_send_with_streams = 0u64;
        let mut last_flow_block_log_at = 0u64;
        let mut quic_ready_signaled = false;
        // Once the downlink goes quiet, fall back to the configured keep-alive
        // cadence so a server push is still discovered promptly. When keep-alive
        // is disabled, the explicit idle poll interval remains authoritative.
        let configured_keep_alive_us = (config.keep_alive_interval as u64).saturating_mul(1000);
        let idle_poll_interval_us = if configured_keep_alive_us > 0 {
            config
                .idle_poll_interval_ms
                .saturating_mul(1000)
                .min(configured_keep_alive_us)
                .max(1)
        } else {
            config.idle_poll_interval_ms.saturating_mul(1000)
        };
        let mut last_active_at: u64 = 0;
        let mut last_idle_poll_at: u64 = 0;

        loop {
            // Check for shutdown signals: Android JNI, or the embedding
            // application through `ClientConfig::shutdown`.
            if should_shutdown(config) {
                info!("Shutdown signal received, exiting");
                return Ok(0);
            }

            let current_time = unsafe { picoquic_current_time() };
            drain_commands(cnx, state_ptr, &mut command_rx);
            drain_stream_data(cnx, state_ptr);
            let closing = unsafe { (*state_ptr).is_closing() };
            if closing {
                break;
            }

            let ready = unsafe { (*state_ptr).is_ready() };
            if ready {
                // Signal QUIC ready to Android (only once per connection)
                if !quic_ready_signaled {
                    signal_quic_ready();
                    quic_ready_signaled = true;
                }

                unsafe {
                    (*state_ptr).update_acceptor_limit(cnx);
                }
                if reconnect_delay != Duration::from_millis(RECONNECT_SLEEP_MIN_MS) {
                    reconnect_delay = Duration::from_millis(RECONNECT_SLEEP_MIN_MS);
                }
                add_paths(cnx, &mut resolvers)?;
                for resolver in resolvers.iter_mut() {
                    if resolver.added {
                        apply_path_mode(cnx, resolver)?;
                    }
                }
            }
            drain_path_events(cnx, &mut resolvers, state_ptr);

            for resolver in resolvers.iter_mut() {
                let expired = expire_inflight_polls(&mut resolver.inflight_poll_ids, current_time);
                if expired > 0 {
                    resolver.dns_window.on_loss();
                    if resolver.debug.enabled {
                        debug!(
                            "dns AIMD loss: {} queries timed out; window={}",
                            expired,
                            resolver.dns_window.window()
                        );
                    }
                }
            }

            let delay_us =
                unsafe { picoquic_get_next_wake_delay(quic, current_time, DNS_WAKE_DELAY_MAX_US) };
            let delay_us = if delay_us < 0 { 0 } else { delay_us as u64 };
            let streams_len_for_sleep = unsafe { (*state_ptr).streams_len() };
            let current_time_for_idle = unsafe { picoquic_current_time() };
            if streams_len_for_sleep > 0 {
                last_active_at = current_time_for_idle;
            }
            let is_idle = idle_poll_interval_us > 0
                && current_time_for_idle.saturating_sub(last_active_at) >= IDLE_THRESHOLD_US;

            let mut has_work = streams_len_for_sleep > 0;
            for resolver in resolvers.iter_mut() {
                if !refresh_resolver_path(cnx, resolver) {
                    continue;
                }
                let pending_for_sleep = match resolver.mode {
                    ResolverMode::Authoritative => {
                        let quality = fetch_path_quality(cnx, resolver);
                        let snapshot = resolver
                            .pacing_budget
                            .as_mut()
                            .map(|budget| budget.target_inflight(&quality, delay_us.max(1)));
                        resolver.last_pacing_snapshot = snapshot;
                        let target = snapshot
                            .map(|snapshot| snapshot.target_inflight)
                            .unwrap_or_else(|| cwnd_target_polls(quality.cwin, mtu));
                        let inflight_packets =
                            inflight_packet_estimate(quality.bytes_in_transit, mtu);
                        let pacing = target.saturating_sub(inflight_packets);
                        // Include demand-driven pending_polls so we wake up to
                        // send response-triggered polls even when pacing is zero.
                        pacing.max(resolver.pending_polls)
                    }
                    ResolverMode::Recursive => resolver.pending_polls,
                };
                if pending_for_sleep > 0 {
                    if is_idle {
                        // When idle, only wake for the next idle poll interval
                        // (applies to both authoritative and recursive resolvers)
                        if current_time_for_idle.saturating_sub(last_idle_poll_at)
                            >= idle_poll_interval_us
                        {
                            has_work = true;
                        }
                    } else {
                        has_work = true;
                    }
                }
                if resolver.mode == ResolverMode::Authoritative
                    && !resolver.inflight_poll_ids.is_empty()
                {
                    // Don't let lingering inflight_poll_ids force the tight loop when idle
                    if !is_idle {
                        has_work = true;
                    }
                }
            }
            // Avoid a tight poll loop when idle, but keep the short slice during active transfers.
            // Cap at 2 seconds so shutdown checks (should_shutdown()) happen within the
            // native stop timeout (3s). Without this cap, idle QUIC delays up to 10s
            // can cause the JNI stop to abandon the thread while it still holds the port.
            const MAX_SLEEP_US: u64 = 2_000_000;
            let timeout_us = if has_work {
                delay_us.clamp(1, DNS_POLL_SLICE_US)
            } else {
                delay_us.max(1).min(MAX_SLEEP_US)
            };
            let timeout = Duration::from_micros(timeout_us);

            tokio::select! {
                command = command_rx.recv() => {
                    if let Some(command) = command {
                        handle_command(cnx, state_ptr, command);
                    }
                }
                _ = data_notify.notified() => {}
                recv = udp.recv_from(&mut recv_buf) => {
                    match recv {
                        Ok((size, peer)) => {
                            let mut response_ctx = DnsResponseContext {
                                quic,
                                local_addr_storage: &local_addr_storage,
                                resolvers: &mut resolvers,
                            };
                            handle_dns_response(&recv_buf[..size], peer, &mut response_ctx)?;
                            for _ in 1..packet_loop_recv_max {
                                match udp.try_recv_from(&mut recv_buf) {
                                    Ok((size, peer)) => {
                                        handle_dns_response(&recv_buf[..size], peer, &mut response_ctx)?;
                                    }
                                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => break,
                                    Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                                    Err(err) => {
                                        if is_transient_udp_error(&err) {
                                            break;
                                        }
                                        return Err(map_io(err));
                                    }
                                }
                            }
                        }
                        Err(err) => {
                            if !is_transient_udp_error(&err) {
                                return Err(map_io(err));
                            }
                        }
                    }
                }
                _ = sleep(timeout) => {}
            }

            drain_commands(cnx, state_ptr, &mut command_rx);
            drain_stream_data(cnx, state_ptr);
            drain_path_events(cnx, &mut resolvers, state_ptr);

            for _ in 0..packet_loop_send_max {
                let current_time = unsafe { picoquic_current_time() };
                let mut send_length: libc::size_t = 0;
                let mut addr_to: slipstream_ffi::sockaddr_storage = unsafe { std::mem::zeroed() };
                let mut addr_from: slipstream_ffi::sockaddr_storage = unsafe { std::mem::zeroed() };
                let mut if_index: libc::c_int = 0;
                let mut log_cid = picoquic_connection_id_t {
                    id: [0; PICOQUIC_CONNECTION_ID_MAX_SIZE],
                    id_len: 0,
                };
                let mut last_cnx: *mut picoquic_cnx_t = std::ptr::null_mut();

                let ret = unsafe {
                    picoquic_prepare_next_packet_ex(
                        quic,
                        current_time,
                        send_buf.as_mut_ptr(),
                        send_buf.len(),
                        &mut send_length,
                        &mut addr_to,
                        &mut addr_from,
                        &mut if_index,
                        &mut log_cid,
                        &mut last_cnx,
                        std::ptr::null_mut(),
                    )
                };
                if ret < 0 {
                    // A connection that is closing, or a path that just went
                    // away, makes the prepare call fail. That is a per-packet
                    // condition, not a reason to tear down the listener: stop
                    // sending for this iteration and let the connection state
                    // machine decide whether to reconnect.
                    warn!(
                        "Failed preparing outbound QUIC packet ret={}; pausing sends",
                        ret
                    );
                    break;
                }
                if send_length == 0 {
                    zero_send_loops = zero_send_loops.saturating_add(1);
                    let streams_len = unsafe { (*state_ptr).streams_len() };
                    if streams_len > 0 {
                        zero_send_with_streams = zero_send_with_streams.saturating_add(1);
                        let flow_blocked = unsafe { slipstream_is_flow_blocked(cnx) } != 0;
                        if flow_blocked {
                            for resolver in resolvers.iter_mut() {
                                if resolver.mode == ResolverMode::Recursive && resolver.added {
                                    resolver.pending_polls = resolver.pending_polls.max(1);
                                }
                            }
                        }
                    }
                    break;
                }

                if addr_to.ss_family == 0 {
                    break;
                }
                if let Ok(dest) = sockaddr_storage_to_socket_addr(&addr_to) {
                    if let Some(resolver) = find_resolver_by_addr_mut(&mut resolvers, dest) {
                        resolver.local_addr_storage = Some(unsafe { std::ptr::read(&addr_from) });
                        resolver.debug.send_packets = resolver.debug.send_packets.saturating_add(1);
                        resolver.debug.send_bytes =
                            resolver.debug.send_bytes.saturating_add(send_length as u64);
                    }
                }

                let qname = build_qname(&send_buf[..send_length], config.domain)
                    .map_err(|err| ClientError::new(err.to_string()))?;
                let params = QueryParams {
                    id: dns_id,
                    qname: &qname,
                    qtype: RR_TXT,
                    qclass: CLASS_IN,
                    rd: true,
                    cd: false,
                    qdcount: 1,
                    is_query: true,
                };
                dns_id = dns_id.wrapping_add(1);
                let packet =
                    encode_query(&params).map_err(|err| ClientError::new(err.to_string()))?;

                let Ok(dest) = sockaddr_storage_to_socket_addr(&addr_to) else {
                    warn!("Failed decoding the QUIC destination address; pausing sends");
                    break;
                };
                let dest =
                    SocketFamily::for_bind_address(config.physical_bind_ipv4).sender_address(dest);
                local_addr_storage = addr_from;
                if let Err(err) = udp.send_to(&packet, dest).await {
                    if !is_transient_udp_error(&err) {
                        return Err(map_io(err));
                    }
                }
            }

            let has_ready_stream = unsafe { slipstream_has_ready_stream(cnx) != 0 };
            let flow_blocked = unsafe { slipstream_is_flow_blocked(cnx) != 0 };
            let streams_len = unsafe { (*state_ptr).streams_len() };
            if streams_len > 0 && has_ready_stream && flow_blocked {
                let now = unsafe { picoquic_current_time() };
                if now.saturating_sub(last_flow_block_log_at) >= FLOW_BLOCKED_LOG_INTERVAL_US {
                    let metrics = unsafe { (*state_ptr).stream_debug_metrics() };
                    let backlog = unsafe { (*state_ptr).stream_backlog_summaries(8) };
                    let (enqueued_bytes, last_enqueue_at) =
                        unsafe { (*state_ptr).debug_snapshot() };
                    let last_enqueue_ms = if last_enqueue_at == 0 {
                        0
                    } else {
                        now.saturating_sub(last_enqueue_at) / 1_000
                    };
                    error!(
                        "connection flow blocked: streams={} streams_with_rx_queued={} queued_bytes_total={} streams_with_recv_fin={} streams_with_send_fin={} streams_discarding={} streams_with_unconsumed_rx={} enqueued_bytes={} last_enqueue_ms={} zero_send_with_streams={} zero_send_loops={} flow_blocked={} has_ready_stream={} backlog={:?}",
                        streams_len,
                        metrics.streams_with_rx_queued,
                        metrics.queued_bytes_total,
                        metrics.streams_with_recv_fin,
                        metrics.streams_with_send_fin,
                        metrics.streams_discarding,
                        metrics.streams_with_unconsumed_rx,
                        enqueued_bytes,
                        last_enqueue_ms,
                        zero_send_with_streams,
                        zero_send_loops,
                        flow_blocked,
                        has_ready_stream,
                        backlog
                    );
                    last_flow_block_log_at = now;
                }
            }
            for resolver in resolvers.iter_mut() {
                if !refresh_resolver_path(cnx, resolver) {
                    continue;
                }
                match resolver.mode {
                    ResolverMode::Authoritative => {
                        let quality = fetch_path_quality(cnx, resolver);
                        let snapshot = resolver.last_pacing_snapshot;
                        let pacing_target = snapshot
                            .map(|snapshot| snapshot.target_inflight)
                            .unwrap_or_else(|| cwnd_target_polls(quality.cwin, mtu));
                        let inflight_packets =
                            inflight_packet_estimate(quality.bytes_in_transit, mtu);
                        let mut pacing_deficit = pacing_target.saturating_sub(inflight_packets);
                        if has_ready_stream && !flow_blocked {
                            pacing_deficit = 0;
                        }
                        // Demand-driven floor: use pending_polls from DNS responses
                        // so the poll rate never drops below the actual response rate,
                        // even when BBR's pacing estimate is conservative.
                        let demand_polls = resolver.pending_polls;
                        resolver.pending_polls = 0;
                        let capacity = resolver
                            .dns_window
                            .available(resolver.inflight_poll_ids.len());
                        let mut poll_deficit = pacing_deficit.max(demand_polls).min(capacity);
                        // Idle throttling: suppress polls until interval elapses, then allow 1
                        if is_idle && poll_deficit > 0 {
                            let now_for_idle = unsafe { picoquic_current_time() };
                            if now_for_idle.saturating_sub(last_idle_poll_at)
                                < idle_poll_interval_us
                            {
                                poll_deficit = 0;
                            } else {
                                poll_deficit = 1;
                            }
                        }
                        poll_deficit = poll_deficit.min(capacity);
                        // Keep the demand that the window could not carry this
                        // loop; the response that queued it is already counted.
                        resolver.pending_polls = demand_polls.saturating_sub(poll_deficit);
                        if poll_deficit > 0 && resolver.debug.enabled {
                            debug!(
                                "cc_state: {} cwnd={} in_transit={} rtt_us={} flow_blocked={} deficit={} idle={}",
                                resolver.label(),
                                quality.cwin,
                                quality.bytes_in_transit,
                                quality.rtt,
                                flow_blocked,
                                poll_deficit,
                                is_idle
                            );
                        }
                        if poll_deficit > 0 {
                            let burst_max = path_poll_burst_max(resolver);
                            let mut to_send = poll_deficit.min(burst_max);
                            send_poll_queries(
                                cnx,
                                &udp,
                                config,
                                &mut local_addr_storage,
                                &mut dns_id,
                                resolver,
                                &mut to_send,
                                &mut send_buf,
                            )
                            .await?;
                            // Unsent polls stay queued for the next loop instead
                            // of being discarded when the AIMD window is full.
                            resolver.pending_polls = resolver
                                .pending_polls
                                .saturating_add(to_send)
                                .min(resolver.dns_window.window());
                            if is_idle {
                                last_idle_poll_at = unsafe { picoquic_current_time() };
                            }
                        }
                    }
                    ResolverMode::Recursive => {
                        resolver.last_pacing_snapshot = None;
                        if resolver.pending_polls > 0 {
                            let capacity = resolver
                                .dns_window
                                .available(resolver.inflight_poll_ids.len());
                            let mut effective_polls = resolver
                                .pending_polls
                                .min(capacity)
                                .min(path_poll_burst_max(resolver));
                            // Idle throttling: suppress polls until interval elapses, then allow 1
                            if is_idle && effective_polls > 0 {
                                let now_for_idle = unsafe { picoquic_current_time() };
                                if now_for_idle.saturating_sub(last_idle_poll_at)
                                    < idle_poll_interval_us
                                {
                                    effective_polls = 0;
                                } else {
                                    effective_polls = 1.min(capacity);
                                }
                            }
                            if effective_polls > 0 {
                                resolver.pending_polls =
                                    resolver.pending_polls.saturating_sub(effective_polls);
                                let mut to_send = effective_polls;
                                send_poll_queries(
                                    cnx,
                                    &udp,
                                    config,
                                    &mut local_addr_storage,
                                    &mut dns_id,
                                    resolver,
                                    &mut to_send,
                                    &mut send_buf,
                                )
                                .await?;
                                // `send_poll_queries` leaves the unsent budget in
                                // `to_send`; keep it as demand for the next loop.
                                resolver.pending_polls =
                                    resolver.pending_polls.saturating_add(to_send);
                                if is_idle {
                                    last_idle_poll_at = unsafe { picoquic_current_time() };
                                }
                            }
                        }
                    }
                }
            }

            let report_time = unsafe { picoquic_current_time() };
            let (enqueued_bytes, last_enqueue_at) = unsafe { (*state_ptr).debug_snapshot() };
            let streams_len = unsafe { (*state_ptr).streams_len() };
            for resolver in resolvers.iter_mut() {
                resolver.debug.enqueued_bytes = enqueued_bytes;
                resolver.debug.last_enqueue_at = last_enqueue_at;
                resolver.debug.zero_send_loops = zero_send_loops;
                resolver.debug.zero_send_with_streams = zero_send_with_streams;
                if !refresh_resolver_path(cnx, resolver) {
                    continue;
                }
                let inflight_polls = resolver.inflight_poll_ids.len();
                let pending_for_debug = match resolver.mode {
                    ResolverMode::Authoritative => {
                        let quality = fetch_path_quality(cnx, resolver);
                        let inflight_packets =
                            inflight_packet_estimate(quality.bytes_in_transit, mtu);
                        resolver
                            .last_pacing_snapshot
                            .map(|snapshot| {
                                snapshot.target_inflight.saturating_sub(inflight_packets)
                            })
                            .unwrap_or(0)
                    }
                    ResolverMode::Recursive => resolver.pending_polls,
                };
                maybe_report_debug(
                    resolver,
                    report_time,
                    streams_len,
                    pending_for_debug,
                    inflight_polls,
                    resolver.last_pacing_snapshot,
                    is_idle,
                );
            }
        }

        unsafe {
            picoquic_close(cnx, 0);
        }

        // Track connection failures - if we never became ready, count as failure
        // and rotate to the next resolver for the next attempt.
        if !quic_ready_signaled {
            record_connection_failure();
            if resolver_count > 1 {
                primary_idx = (primary_idx + 1) % resolver_count;
                info!(
                    "Rotating primary resolver to index {} for next attempt",
                    primary_idx
                );
            }
            if exceeded_max_failures() {
                error!("Exceeded max consecutive connection failures, giving up");
                return Err(ClientError::new(
                    "Connection failed repeatedly - check network and server availability",
                ));
            }
        }

        // Reset QUIC ready state for reconnection
        reset_quic_ready();

        unsafe {
            (*state_ptr).reset_for_reconnect();
        }
        let dropped = drain_disconnected_commands(&mut command_rx);
        if dropped > 0 {
            warn!("Dropped {} queued commands while reconnecting", dropped);
        }

        // Check for shutdown before reconnecting
        if should_shutdown(config) {
            info!("Shutdown signal received during reconnect, exiting");
            return Ok(0);
        }

        warn!(
            "Connection closed; reconnecting in {}ms",
            reconnect_delay.as_millis()
        );
        // Sleep in small chunks and drop commands that arrive while disconnected.
        let mut remaining_sleep = reconnect_delay;
        while remaining_sleep > Duration::ZERO {
            // Check shutdown during sleep
            if should_shutdown(config) {
                info!("Shutdown signal received during reconnect sleep, exiting");
                return Ok(0);
            }
            let chunk = remaining_sleep.min(Duration::from_millis(100));
            sleep(chunk).await;
            remaining_sleep -= chunk;
            let _ = drain_disconnected_commands(&mut command_rx);
        }
        reconnect_delay = (reconnect_delay * 2).min(Duration::from_millis(RECONNECT_SLEEP_MAX_MS));
    }
}
