defmodule Tailscale.SocketTest do
  use ExUnit.Case, async: true

  alias Tailscale.{Tcp, Udp, Wait}

  # A call that hangs fails its test after this many milliseconds.
  @limit 20_000

  # A device whose control server accepts its connection and never answers, and the control server.
  defp offline_device do
    {:ok, control} = :gen_tcp.listen(0, [:binary, ip: {127, 0, 0, 1}, active: false])
    {:ok, port} = :inet.port(control)
    {:ok, dev} = Tailscale.connect(control_url: "http://127.0.0.1:#{port}")
    {dev, control}
  end

  defp sockets do
    {dev, _} = offline_device()
    {:ok, listener} = Tcp.listen(dev, {0, 0, 0, 0}, 8080)
    {:ok, sock} = Udp.bind(dev, {0, 0, 0, 0}, 5353)
    {dev, listener, sock}
  end

  # A process that calls `fun`, and is in the wait of it when this returns.
  defp waiting(fun) do
    {:ok, pid} = Task.start(fun)
    in_await(pid)
    pid
  end

  defp in_await(pid) do
    if Process.info(pid, :current_function) != {:current_function, {Wait, :await, 2}} do
      Process.sleep(1)
      in_await(pid)
    end
  end

  defp closes?(connection, timeout) do
    case :gen_tcp.recv(connection, 0, timeout) do
      {:ok, _} -> closes?(connection, timeout)
      {:error, :timeout} -> false
      {:error, _} -> true
    end
  end

  test "idle sockets leave the VM its threads" do
    {dev, listener, sock} = sockets()

    waiters =
      for _ <- 1..(:erlang.system_info(:dirty_io_schedulers) + 1),
          call <- [fn -> Tcp.Listener.accept(listener) end, fn -> Udp.recv(sock) end],
          do: waiting(call)

    others = [
      Task.async(fn -> File.read(__ENV__.file) end),
      Task.async(fn -> Udp.bind(dev, {0, 0, 0, 0}, 5354) end)
    ]

    assert [{:ok, _}, {:ok, _}] = Task.await_many(others, @limit)
    assert Enum.all?(waiters, &Process.alive?/1)
    Enum.each(waiters, &Process.exit(&1, :kill))
  end

  test "a call that times out leaves the caller's messages alone" do
    {_dev, listener, sock} = sockets()
    mine = [{make_ref(), :ready}, :ready, {:ok, 1}]
    Enum.each(mine, &send(self(), &1))

    for timeout <- [0, 1, 20] do
      assert Tcp.Listener.accept(listener, timeout) == {:error, :timeout}
      assert Udp.recv(sock, timeout) == {:error, :timeout}
    end

    assert Process.info(self(), :messages) == {:messages, mine}
  end

  test "a timeout is what :gen_tcp takes" do
    {_dev, listener, _sock} = sockets()

    for timeout <- [-1, 1.5, nil] do
      assert_raise FunctionClauseError, fn -> Tcp.Listener.accept(listener, timeout) end
    end
  end

  test "a killed caller lets go of its listener and the device" do
    test = self()

    # Only this process has the listener, and only the listener has the device.
    caller =
      waiting(fn ->
        {dev, control} = offline_device()
        :ok = :gen_tcp.controlling_process(control, test)
        send(test, control)
        {:ok, listener} = Tcp.listen(dev, {0, 0, 0, 0}, 8080)
        Tcp.Listener.accept(listener)
      end)

    assert_receive control, @limit
    {:ok, connection} = :gen_tcp.accept(control, @limit)
    refute closes?(connection, 500)

    Process.exit(caller, :kill)
    assert closes?(connection, 5_000)
  end

  test "a socket keeps its device running" do
    test = self()

    # Only this process has the socket, and only the socket has the device.
    holder =
      waiting(fn ->
        {dev, control} = offline_device()
        :ok = :gen_tcp.controlling_process(control, test)
        send(test, control)
        {:ok, sock} = Udp.bind(dev, {0, 0, 0, 0}, 5353)
        :erlang.garbage_collect()
        Udp.recv(sock)
      end)

    assert_receive control, @limit
    {:ok, connection} = :gen_tcp.accept(control, @limit)
    refute closes?(connection, 2_000)

    Process.exit(holder, :kill)
    assert closes?(connection, 5_000)
  end
end
