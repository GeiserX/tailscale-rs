* **runtime:** Set `Config::linux_netfilter` for Linux TUN mode or update
  it live with `Device::set_linux_netfilter`. Add `linux_netfilter: Default::default()`
  to exhaustive config literals to keep firewall management off.
