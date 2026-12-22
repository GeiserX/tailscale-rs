defmodule Tailscale.NumberTest do
  use ExUnit.Case, async: true

  alias Tailscale.{Tcp, Udp}

  # The low 16 bits of the first one are 443.
  @bad_ports [65_979, 65_536, 4_294_967_739, -1]

  # A device whose control server accepts its connection and never answers.
  defp offline_device do
    {:ok, control} = :gen_tcp.listen(0, [:binary, ip: {127, 0, 0, 1}, active: false])
    {:ok, port} = :inet.port(control)
    {:ok, dev} = Tailscale.connect(control_url: "http://127.0.0.1:#{port}")
    dev
  end

  # The result of `call`, or `:waits` when it goes on with its argument and waits for control.
  defp result(call) do
    task =
      Task.async(fn ->
        try do
          call.()
        rescue
          e in ArgumentError -> e.__struct__
        end
      end)

    case Task.yield(task, 2_000) || Task.shutdown(task, :brutal_kill) do
      {:ok, result} -> result
      nil -> :waits
    end
  end

  defp results(calls) do
    calls
    |> Enum.map(fn {name, call} -> {name, Task.async(fn -> result(call) end)} end)
    |> Map.new(fn {name, task} -> {name, Task.await(task, 20_000)} end)
  end

  test "a port that does not fit is refused, not cut" do
    dev = offline_device()
    ip = {100, 64, 0, 2}
    any = {0, 0, 0, 0}
    {:ok, sock} = Udp.bind(dev, any, 5353)

    for port <- @bad_ports do
      got =
        results(
          tcp_listen: fn -> Tcp.listen(dev, any, port) end,
          tcp_connect: fn -> Tcp.connect(dev, ip, port) end,
          tcp_connect_by_name: fn -> Tcp.connect_by_name(dev, "a", port) end,
          udp_bind: fn -> Udp.bind(dev, any, port) end,
          udp_send: fn -> Udp.send(sock, ip, port, "x") end,
          forward_tcp_ports: fn -> Tailscale.connect(forward_tcp_ports: [80, port]) end,
          forward_udp_ports: fn -> Tailscale.connect(forward_udp_ports: [80, port]) end,
          listen_tls: fn -> Tailscale.listen_tls(dev, {"a.b.ts.net", port, :accept}) end,
          listen_funnel: fn -> Tailscale.listen_funnel(dev, {"a.b.ts.net", port, :accept}) end,
          listen_service_tcp: fn -> Tailscale.listen_service(dev, "svc:a", {:tcp, port}) end,
          listen_service_http: fn -> Tailscale.listen_service(dev, "svc:a", {:http, port}) end,
          whois: fn -> Tailscale.whois(dev, {ip, port}) end
        )

      assert {port, got} ==
               {port,
                %{
                  tcp_listen: ArgumentError,
                  tcp_connect: ArgumentError,
                  tcp_connect_by_name: ArgumentError,
                  udp_bind: ArgumentError,
                  udp_send: ArgumentError,
                  forward_tcp_ports: ArgumentError,
                  forward_udp_ports: ArgumentError,
                  listen_tls: {:error, "invalid serve config"},
                  listen_funnel: {:error, "invalid serve config"},
                  listen_service_tcp: {:error, "invalid service mode"},
                  listen_service_http: {:error, "invalid service mode"},
                  whois: {:error, "invalid sockaddr"}
                }}
    end
  end

  test "an address with a number that does not fit is refused, not cut" do
    dev = offline_device()
    {:ok, sock} = Udp.bind(dev, {0, 0, 0, 0}, 5353)

    for ip <- [{356, 64, 0, 2}, {100, 64, 0, 256}, {-1, 64, 0, 2}, {65_536, 0, 0, 0, 0, 0, 0, 1}] do
      got =
        results(
          tcp_connect: fn -> Tcp.connect(dev, ip, 80) end,
          udp_bind: fn -> Udp.bind(dev, ip, 80) end,
          udp_send: fn -> Udp.send(sock, ip, 80, "x") end,
          peer_by_tailnet_ip: fn -> Tailscale.peer_by_tailnet_ip(dev, ip) end,
          ping: fn -> Tailscale.ping(dev, ip, 10) end,
          whois: fn -> Tailscale.whois(dev, {ip, 80}) end
        )

      assert {ip, got} ==
               {ip,
                %{
                  tcp_connect: {:error, "invalid ip addr"},
                  udp_bind: {:error, "invalid ip addr"},
                  udp_send: {:error, "invalid ip addr"},
                  peer_by_tailnet_ip: {:error, "invalid ip"},
                  ping: {:error, "invalid ip"},
                  whois: {:error, "invalid sockaddr"}
                }}
    end
  end

  test "the largest numbers that fit are taken as they are" do
    dev = offline_device()

    for ip <- [{255, 255, 255, 255}, {65_535, 0, 0, 0, 0, 0, 0, 65_535}] do
      assert {:ok, sock} = Udp.bind(dev, ip, 65_535)
      assert Udp.local_addr(sock) == {ip, 65_535}
    end

    assert {:ok, listener} = Tcp.listen(dev, {0, 0, 0, 0}, 65_535)
    assert {_, 65_535} = Tcp.Listener.local_addr(listener)

    opts = [control_url: "http://127.0.0.1:1", forward_tcp_ports: [0, 65_535]]
    assert {:ok, _} = Tailscale.connect([forward_udp_ports: [65_535]] ++ opts)
  end
end
