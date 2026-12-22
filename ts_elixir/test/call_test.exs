defmodule Tailscale.CallTest do
  use ExUnit.Case, async: true

  alias Tailscale.{Native, Tcp, Udp, Wait}

  # A call that hangs fails its test after this many milliseconds.
  @limit 20_000

  # A device whose control server accepts its connection and never answers, and the control server.
  defp offline_device do
    {:ok, control} = :gen_tcp.listen(0, [:binary, ip: {127, 0, 0, 1}, active: false])
    {:ok, port} = :inet.port(control)
    {:ok, dev} = Tailscale.connect(control_url: "http://127.0.0.1:#{port}")
    {dev, control}
  end

  # The calls that wait until control sends the first network map.
  defp calls(dev) do
    ip = {100, 64, 0, 2}

    [
      ipv4_addr: fn -> Tailscale.ipv4_addr(dev) end,
      ipv6_addr: fn -> Tailscale.ipv6_addr(dev) end,
      self_node: fn -> Tailscale.self_node(dev) end,
      peer_by_name: fn -> Tailscale.peer_by_name(dev, "a") end,
      peer_by_tailnet_ip: fn -> Tailscale.peer_by_tailnet_ip(dev, ip) end,
      peers_with_route: fn -> Tailscale.peers_with_route(dev, ip) end,
      resolve: fn -> Tailscale.resolve(dev, "a") end,
      whois: fn -> Tailscale.whois(dev, {ip, 80}) end,
      self_key_expiry_unix: fn -> Native.self_key_expiry_unix(dev) end,
      self_key_expired: fn -> Native.self_key_expired(dev) end,
      tcp_connect: fn -> Tcp.connect(dev, ip, 80) end,
      tcp_connect_by_name: fn -> Tcp.connect_by_name(dev, "a", 80) end,
      tcp_listen: fn -> Tcp.listen(dev, :ip4, 81) end,
      udp_bind: fn -> Udp.bind(dev, :ip6, 82) end,
      listen_funnel: fn -> Tailscale.listen_funnel(dev, {"a.b.ts.net", 443, :accept}) end,
      listen_service: fn -> Tailscale.listen_service(dev, "svc:a", {:tcp, 80}) end,
      taildrop_send_file: fn -> Native.taildrop_send_file(dev, "a", "b", __ENV__.file) end
    ]
  end

  # Return once `pid` waits without a native call.
  defp in_await(name, pid, tries \\ 5_000) do
    if Process.info(pid, :current_function) != {:current_function, {Wait, :await, 2}} do
      assert tries > 0, "#{name} does not wait in Elixir"
      Process.sleep(1)
      in_await(name, pid, tries - 1)
    end
  end

  defp closes?(connection, timeout) do
    case :gen_tcp.recv(connection, 0, timeout) do
      {:ok, _} -> closes?(connection, timeout)
      {:error, :timeout} -> false
      {:error, _} -> true
    end
  end

  test "calls that wait for the network map leave the VM its threads" do
    {dev, _} = offline_device()

    waiters =
      for {name, call} <- calls(dev),
          _ <- 0..div(:erlang.system_info(:dirty_io_schedulers), 10),
          do: {name, spawn(call)}

    assert length(waiters) > :erlang.system_info(:dirty_io_schedulers)
    for {name, pid} <- waiters, do: in_await(name, pid)

    others = [
      Task.async(fn -> File.read(__ENV__.file) end),
      Task.async(fn -> Udp.bind(dev, {0, 0, 0, 0}, 5354) end)
    ]

    assert [{:ok, _}, {:ok, _}] = Task.await_many(others, @limit)
    for {name, pid} <- waiters, do: assert(Process.alive?(pid), "#{name} ended")
    for {_, pid} <- waiters, do: Process.exit(pid, :kill)
  end

  test "a wrong argument is an error at once, and no message stays" do
    {dev, _} = offline_device()
    bad = {:bad}

    assert Tailscale.peer_by_tailnet_ip(dev, bad) == {:error, "invalid ip"}
    assert Tailscale.peers_with_route(dev, bad) == {:error, "invalid ip"}
    assert Tailscale.whois(dev, bad) == {:error, "invalid sockaddr"}
    assert Tcp.connect(dev, bad, 80) == {:error, "invalid ip addr"}
    assert Tcp.listen(dev, bad, 80) == {:error, "invalid ip addr"}
    assert Udp.bind(dev, bad, 80) == {:error, "invalid ip addr"}
    assert Tailscale.listen_tls(dev, bad) == {:error, "invalid serve config"}
    assert Tailscale.listen_funnel(dev, bad) == {:error, "invalid serve config"}
    assert Tailscale.listen_service(dev, "svc:a", bad) == {:error, "invalid service mode"}
    assert_raise ArgumentError, fn -> Tailscale.resolve(dev, 1) end

    # Without a network map no certificate can be ordered.
    assert {:error, "the node is not up yet" <> _} = Tailscale.get_certificate(dev, "a.b.ts.net")

    assert Process.info(self(), :messages) == {:messages, []}
  end

  test "a killed caller ends its call and lets go of the device" do
    test = self()

    # Only this process and its call have the device.
    caller =
      spawn(fn ->
        {dev, control} = offline_device()
        :ok = :gen_tcp.controlling_process(control, test)
        send(test, control)
        Tcp.connect(dev, {100, 64, 0, 2}, 80)
      end)

    assert_receive control, @limit
    {:ok, connection} = :gen_tcp.accept(control, @limit)
    in_await(:tcp_connect, caller)
    refute closes?(connection, 500)

    Process.exit(caller, :kill)
    assert closes?(connection, 5_000)
  end
end
