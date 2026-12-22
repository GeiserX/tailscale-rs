//! Lane 5: TLS / Serve marshaling (`get_certificate`, `listen_tls`).
//!
//! The binding is built with the `acme` feature, so both NIFs obtain a certificate from Let's
//! Encrypt or use the one that is cached. They are **fail-closed**: a failure is
//! `{:error, reason}` with the text of the [`tailscale::CertError`]. We never self-sign and never
//! downgrade to plaintext.

use rustler::{Encoder, ResourceArc, Term};

use crate::{Device, Fits, atoms, funnel::FunnelListener, tcp::TcpListener, wait::Call};

mod atoms_serve {
    rustler::atoms! {
        accept,
        proxy,

        tcp,
        http,
    }
}

/// Decode an Elixir serve-config term into a native [`tailscale::ServeConfig`].
///
/// The term is a `{name, port, target}` tuple where `target` is either the atom `:accept` or a
/// `{:proxy, "host:port"}` tuple.
fn serve_config_from_erl(term: Term) -> Option<tailscale::ServeConfig> {
    let tuple = rustler::types::tuple::get_tuple(term).ok()?;
    if tuple.len() != 3 {
        return None;
    }

    let name: String = tuple[0].decode().ok()?;
    let Fits(port) = tuple[1].decode().ok()?;
    let target = serve_target_from_erl(tuple[2])?;

    Some(tailscale::ServeConfig { name, port, target })
}

fn serve_target_from_erl(term: Term) -> Option<tailscale::ServeTarget> {
    if let Ok(atom) = term.decode::<rustler::Atom>()
        && atom == atoms_serve::accept()
    {
        return Some(tailscale::ServeTarget::Accept);
    }

    if let Ok(tuple) = rustler::types::tuple::get_tuple(term)
        && tuple.len() == 2
        && tuple[0].decode::<rustler::Atom>().ok()? == atoms_serve::proxy()
    {
        let to: String = tuple[1].decode().ok()?;
        return Some(tailscale::ServeTarget::Proxy { to });
    }

    None
}

#[rustler::nif]
fn get_certificate_start(
    env: rustler::Env<'_>,
    dev: ResourceArc<Device>,
    name: String,
    reference: Term<'_>,
) -> ResourceArc<Call> {
    let certificate = async move { Ok(dev.inner.get_certificate(&name).await?) };
    Call::start(env, reference, certificate, |env, _| {
        atoms::ok().encode(env)
    })
}

#[rustler::nif]
fn listen_tls_start(
    env: rustler::Env<'_>,
    dev: ResourceArc<Device>,
    config: Term<'_>,
    reference: Term<'_>,
) -> ResourceArc<Call> {
    let cfg = serve_config_from_erl(config);
    let acceptor = async move {
        let cfg = cfg.ok_or("invalid serve config")?;
        Ok(dev.inner.listen_tls(&cfg).await?)
    };
    Call::start(env, reference, acceptor, |env, _| atoms::ok().encode(env))
}

/// Expose a tailnet TLS service to the public internet via Tailscale Funnel (mirrors `listen_tls`).
///
/// `funnel_only` maps to [`tailscale::FunnelOptions::funnel_only`]. Like [`listen_tls`], this is
/// **fail-closed**: the node-attribute/port gate is enforced first, then the node's `*.ts.net` cert
/// is obtained via the ACME-aware path (`Cert` error if unavailable — never a self-signed cert or
/// plaintext downgrade). On success the result is a [`FunnelListener`]
/// that yields the connections. The public ingress relay that feeds it is Tailscale infrastructure,
/// present only against real Tailscale SaaS.
#[rustler::nif]
fn listen_funnel_start(
    env: rustler::Env<'_>,
    dev: ResourceArc<Device>,
    config: Term<'_>,
    funnel_only: bool,
    reference: Term<'_>,
) -> ResourceArc<Call> {
    let cfg = serve_config_from_erl(config);
    let listener = async move {
        let cfg = cfg.ok_or("invalid serve config")?;
        let opts = ts_control::FunnelOptions { funnel_only };
        let incoming = dev.inner.listen_funnel(&cfg, opts).await?;
        Ok(FunnelListener::new(incoming, dev))
    };
    Call::start(env, reference, listener, |env, listener| {
        ResourceArc::new(listener).encode(env)
    })
}

/// Host a Tailscale VIP service (`svc:<label>`) on its control-assigned VIP (mirrors `listen_tls`).
///
/// `mode` is a `{:tcp, port}` or `{:http, port}` tuple. **Fail-closed**: an invalid name, an
/// untagged host, or a missing control-assigned VIP all return a typed
/// [`tailscale::ServiceError`] before any listener is bound. On success the result is the bound
/// [`TcpListener`]; the service is advertised until Erlang collects it.
#[rustler::nif]
fn listen_service_start(
    env: rustler::Env<'_>,
    dev: ResourceArc<Device>,
    name: String,
    mode: Term<'_>,
    reference: Term<'_>,
) -> ResourceArc<Call> {
    let mode = service_mode_from_erl(mode);
    let listener = async move {
        let mode = mode.ok_or("invalid service mode")?;
        let listener = dev.inner.listen_service(&name, mode).await?;
        Ok(TcpListener::new(listener, dev))
    };
    Call::start(env, reference, listener, |env, listener| {
        ResourceArc::new(listener).encode(env)
    })
}

/// Decode a `{:tcp, port}` / `{:http, port}` tuple into a [`tailscale::ServiceMode`].
fn service_mode_from_erl(term: Term) -> Option<tailscale::ServiceMode> {
    let tuple = rustler::types::tuple::get_tuple(term).ok()?;
    if tuple.len() != 2 {
        return None;
    }
    let tag = tuple[0].decode::<rustler::Atom>().ok()?;
    let Fits(port) = tuple[1].decode().ok()?;

    if tag == atoms_serve::tcp() {
        Some(tailscale::ServiceMode::Tcp { port })
    } else if tag == atoms_serve::http() {
        Some(tailscale::ServiceMode::Http { port })
    } else {
        None
    }
}
