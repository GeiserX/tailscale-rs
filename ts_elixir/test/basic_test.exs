defmodule Tailscale.Test do
  use ExUnit.Case, async: true

  import Tailscale.Test.Helpers,
    only: [check_net: 1, auth_key: 1, state_file: 1, connected_client: 1]

  @net_skip !Tailscale.Test.Helpers.enable_net_tests()

  describe "keys" do
    test "are binaries, and byte lists are still taken" do
      dir = Path.join(System.tmp_dir!(), "tsrs_ex_keys_#{System.unique_integer([:positive])}")
      on_exit(fn -> File.rm_rf!(dir) end)

      {:ok, keys} = Tailscale.Native.load_key_file(Path.join(dir, "keys.json"))
      assert <<_::256>> = keys.machine
      assert <<_::256>> = keys.node
      assert <<_::256>> = keys.network_lock

      {:ok, rotated} = Tailscale.Native.rotate_node_key(keys)
      assert rotated.machine == keys.machine
      assert <<_::256>> = rotated.node
      refute rotated.node == keys.node

      as_list = %{keys | machine: :binary.bin_to_list(keys.machine)}
      assert {:ok, %{machine: machine}} = Tailscale.Native.rotate_node_key(as_list)
      assert machine == keys.machine
    end
  end

  # A device whose control server never answers.
  defp offline_device do
    {:ok, silent} = :gen_tcp.listen(0, ip: {127, 0, 0, 1})
    {:ok, port} = :inet.port(silent)
    Tailscale.connect(control_url: "http://127.0.0.1:#{port}")
  end

  test "a listener keeps its device running" do
    # The process that made the device is gone, so only the listener still refers to it.
    listener =
      Task.await(
        Task.async(fn ->
          {:ok, dev} = offline_device()
          {:ok, listener} = Tailscale.Tcp.listen(dev, {0, 0, 0, 0}, 8080)
          listener
        end)
      )

    accepting = Task.async(fn -> Tailscale.Tcp.Listener.accept(listener) end)
    # A stopped device ends the call at once.
    assert Task.yield(accepting, 2_000) == nil
    assert {{0, 0, 0, 0}, 8080} = Tailscale.Tcp.Listener.local_addr(listener)
    Task.shutdown(accepting, :brutal_kill)
  end

  # Without the ACME client in the binding, every certificate and so every Funnel listener is refused
  # as unimplemented. With it, the node looks at its certificate domains, and before the first netmap
  # it has none.
  test "the binding has the client that obtains certificates" do
    {:ok, dev} = offline_device()

    assert {:error, reason} = Tailscale.get_certificate(dev, "node.example.ts.net")
    assert reason =~ "is not one of this node's certificate domains"
  end

  # A Funnel or Service listener needs a tailnet: before the first netmap these calls wait for one,
  # so only what they refuse at once can be checked here.
  test "a malformed listener request is refused with a reason" do
    {:ok, dev} = offline_device()

    assert {:error, "invalid serve config"} = Tailscale.listen_funnel(dev, {"no port"})
    assert {:error, "invalid service mode"} = Tailscale.listen_service(dev, "svc:a", :tcp)
  end

  describe "client connect" do
    setup [:check_net, :auth_key, :state_file]

    @tag skip: @net_skip
    test "connect", %{state_file: state_file, auth_key: auth_key} do
      {:ok, dev} = Tailscale.connect(state_file, auth_key: auth_key)
      IO.puts("connected!")

      {:ok, ip} = Tailscale.ipv4_addr(dev)
      IO.puts("tailnet ip: #{ip |> :inet.ntoa()}")
    end
  end

  describe "connected client" do
    setup [:connected_client]

    @tag skip: @net_skip
    test "ip4", %{ipv4: ip} do
      assert :inet.is_ipv4_address(ip)
    end

    @tag skip: @net_skip
    test "ip6", %{ipv6: ip} do
      assert :inet.is_ipv6_address(ip)
    end

    @tag skip: @net_skip
    test "udp bind", %{ts: dev, ipv4: ip} do
      {:ok, _sock} = Tailscale.Udp.bind(dev, ip, 1234)
    end

    @tag skip: @net_skip
    test "tcp listen", %{ts: dev, ipv4: ip} do
      {:ok, _sock} = Tailscale.Tcp.listen(dev, ip, 1234)
    end
  end
end
