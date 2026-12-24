use core::net::IpAddr;

use crate::{Error, HasChannel, Netstack, Response, command::stack_control};

/// Extension methods for control channels ([`HasChannel`]) supporting ergonomic operations
/// around [`stack_control::Command`]s.
pub trait NetstackControl: HasChannel {
    /// Set the IPs for the netstack interface.
    ///
    /// The netstack must have space to store all the provided IPs -- this is controlled
    /// by `smoltcp`'s `iface-max-addr-count-*` features. You must configure this as the end
    /// user because it is global to all usages of this version of `smoltcp`.
    fn set_ips_blocking(&self, ips: impl IntoIterator<Item = IpAddr>) -> Result<(), Error> {
        self.request_blocking(
            None,
            stack_control::Command::SetIps {
                new_ips: ips.into_iter().collect(),
            },
        )?
        .to_ok()
    }

    /// Set the IPs for the netstack interface.
    ///
    /// The netstack must have space to store all the provided IPs -- this is controlled
    /// by `smoltcp`'s `iface-max-addr-count-*` features. You must configure this as the end
    /// user because it is global to all usages of this version of `smoltcp`.
    fn set_ips(
        &self,
        ips: impl IntoIterator<Item = IpAddr>,
    ) -> impl Future<Output = Result<(), Error>> + Send {
        let channel = self.command_channel();
        let new_ips = ips.into_iter().collect();

        async move {
            crate::request(channel, None, stack_control::Command::SetIps { new_ips })
                .await?
                .to_ok()
        }
    }

    /// Set the interface IPs and the subset of node-owned addresses eligible as automatic outbound
    /// dial sources.
    fn set_ips_with_dial_sources_blocking(
        &self,
        ips: impl IntoIterator<Item = IpAddr>,
        dial_sources: impl IntoIterator<Item = IpAddr>,
    ) -> Result<(), Error> {
        self.request_blocking(
            None,
            stack_control::Command::SetIpsWithDialSources {
                new_ips: ips.into_iter().collect(),
                dial_sources: dial_sources.into_iter().collect(),
            },
        )?
        .to_ok()
    }

    /// Set the interface IPs and the subset of node-owned addresses eligible as automatic outbound
    /// dial sources.
    fn set_ips_with_dial_sources(
        &self,
        ips: impl IntoIterator<Item = IpAddr>,
        dial_sources: impl IntoIterator<Item = IpAddr>,
    ) -> impl Future<Output = Result<(), Error>> + Send {
        let channel = self.command_channel();
        let new_ips = ips.into_iter().collect();
        let dial_sources = dial_sources.into_iter().collect();

        async move {
            crate::request(
                channel,
                None,
                stack_control::Command::SetIpsWithDialSources {
                    new_ips,
                    dial_sources,
                },
            )
            .await?
            .to_ok()
        }
    }

    /// Enable or disable "any-IP" acceptance on the netstack interface.
    ///
    /// See [`stack_control::Command::SetAnyIp`] for the safety constraints: this must only be
    /// used on a dedicated forwarder netstack.
    fn set_any_ip_blocking(&self, enabled: bool) -> Result<(), Error> {
        self.request_blocking(None, stack_control::Command::SetAnyIp { enabled })?
            .to_ok()
    }

    /// Enable or disable "any-IP" acceptance on the netstack interface.
    ///
    /// See [`stack_control::Command::SetAnyIp`] for the safety constraints: this must only be
    /// used on a dedicated forwarder netstack.
    fn set_any_ip(&self, enabled: bool) -> impl Future<Output = Result<(), Error>> + Send {
        let channel = self.command_channel();

        async move {
            crate::request(channel, None, stack_control::Command::SetAnyIp { enabled })
                .await?
                .to_ok()
        }
    }

    /// Abort every TCP connection between `local_port` and one of `remotes`, and drop what is still in
    /// their buffers. See [`stack_control::Command::AbortTcp`].
    fn abort_tcp(
        &self,
        remotes: impl IntoIterator<Item = IpAddr>,
        local_port: u16,
    ) -> impl Future<Output = Result<(), Error>> + Send {
        let channel = self.command_channel();
        let command = stack_control::Command::AbortTcp {
            remotes: remotes.into_iter().collect(),
            local_port,
        };

        async move { crate::request(channel, None, command).await?.to_ok() }
    }
}

impl<T> NetstackControl for T where T: HasChannel {}

impl Netstack {
    #[tracing::instrument(skip(self), level = "debug")]
    pub(crate) fn process_stack_control(&mut self, command: stack_control::Command) -> Response {
        match command {
            stack_control::Command::SetIps { new_ips } => {
                let all_fit = self.direct_set_ips(new_ips.iter().copied());
                // A connect may have waited for the first address.
                self.pump_waiters();
                if !all_fit {
                    tracing::error!(
                        ?new_ips,
                        "not enough address storage space configured in smoltcp"
                    );

                    return Error::buffer_full().into();
                }

                Response::Ok
            }
            stack_control::Command::SetIpsWithDialSources {
                new_ips,
                dial_sources,
            } => {
                let all_fit = self.direct_set_ips_with_dial_sources(
                    new_ips.iter().copied(),
                    dial_sources.iter().copied(),
                );
                // A connect may have waited for the first address.
                self.pump_waiters();
                if !all_fit {
                    tracing::error!(
                        ?new_ips,
                        "not enough address storage space configured in smoltcp"
                    );

                    return Error::buffer_full().into();
                }

                Response::Ok
            }
            stack_control::Command::SetAnyIp { enabled } => {
                self.iface.set_any_ip(enabled);
                tracing::debug!(enabled, "set any-IP acceptance");
                Response::Ok
            }
            stack_control::Command::AbortTcp {
                remotes,
                local_port,
            } => {
                for (handle, socket) in self.socket_set.iter_mut() {
                    if let smoltcp::socket::Socket::Tcp(socket) = socket
                        && socket
                            .local_endpoint()
                            .is_some_and(|e| e.port == local_port)
                        && socket
                            .remote_endpoint()
                            .is_some_and(|e| remotes.contains(&e.addr.into()))
                    {
                        socket.abort();
                        // The buffer is a ring, so this can take two reads.
                        while let Ok(1..) = socket.recv(|data| (data.len(), data.len())) {}
                        // No stream has a dial yet. The stack frees it itself, once the reset is out.
                        if self.connecting_tcp_sockets.contains(&handle) {
                            self.pending_tcp_closes.insert(handle);
                        }
                        if let Some(entry) = self.socket_registry.get_mut(&handle) {
                            entry.aborted = true;
                        }
                    }
                }
                // The remote can still have packets on the way in. It must not be able to complete a
                // handshake with them, so it must not know the sequence numbers from here on.
                self.reseed();
                // Their streams may wait for data or for space.
                self.pump_waiters();
                Response::Ok
            }
        }
    }
}
