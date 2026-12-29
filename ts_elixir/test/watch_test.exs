defmodule Tailscale.WatchTest do
  use ExUnit.Case, async: true

  alias Tailscale.{ClientVersionWatcher, IpnBus, Wait}

  # A call that hangs fails its test after this many milliseconds.
  @limit 20_000

  # A control server that accepts connections and never answers them, and its URL.
  defp silent_control do
    {:ok, listener} = :gen_tcp.listen(0, [:binary, ip: {127, 0, 0, 1}, active: false])
    {:ok, port} = :inet.port(listener)
    {listener, "http://127.0.0.1:#{port}"}
  end

  defp offline_device do
    {_, url} = silent_control()
    {:ok, dev} = Tailscale.connect(control_url: url)
    dev
  end

  # Run `fun` in a process that is gone when this returns, so that nothing of it but the result still
  # refers to a device.
  defp elsewhere(fun), do: Task.await(Task.async(fun), @limit)

  # A process that calls `fun`, and is in the wait of it when this returns.
  defp waiting(fun) do
    task = Task.async(fun)
    in_await(task.pid)
    task
  end

  # Return once `pid` waits. A process that never does makes the test run into its time limit.
  defp in_await(pid) do
    if Process.info(pid, :current_function) != {:current_function, {Wait, :await, 2}} do
      Process.sleep(1)
      in_await(pid)
    end
  end

  # Whether the device closes its connection to the control server before nothing was sent on it for
  # `timeout` milliseconds.
  defp closes?(connection, timeout) do
    case :gen_tcp.recv(connection, 0, timeout) do
      {:ok, _} -> closes?(connection, timeout)
      {:error, :timeout} -> false
      {:error, _} -> true
    end
  end

  test "a new device has no client version and no traffic" do
    dev = offline_device()

    assert {:ok, status} = Tailscale.engine_status(dev)
    assert %{rx_bytes: 0, tx_bytes: 0, live_derps: 0, live_peers: peers} = status
    assert peers == %{}
    assert {:ok, nil} = Tailscale.client_version(dev)
  end

  test "auto_update_check is an option" do
    {_, url} = silent_control()

    for value <- [true, false] do
      assert {:ok, _} = Tailscale.connect(control_url: url, auto_update_check: value)
    end

    assert_raise ArgumentError, fn ->
      Tailscale.connect(control_url: url, auto_update_check: "yes")
    end
  end

  test "reauth_on_expiry is an option" do
    {_, url} = silent_control()

    for value <- [true, false] do
      assert {:ok, _} = Tailscale.connect(control_url: url, reauth_on_expiry: value)
    end

    assert_raise ArgumentError, fn ->
      Tailscale.connect(control_url: url, reauth_on_expiry: "yes")
    end
  end

  test "peerapi_port is an option" do
    {_, url} = silent_control()

    for value <- [0, 41_641] do
      assert {:ok, _} = Tailscale.connect(control_url: url, peerapi_port: value)
    end

    assert_raise ArgumentError, fn ->
      Tailscale.connect(control_url: url, peerapi_port: 65_536)
    end
  end

  test "a typed ping refuses bad arguments and times out" do
    dev = offline_device()

    for type <- [:unknown, "unknown", nil, 1] do
      assert {:error, "unknown ping type"} = Tailscale.ping_typed(dev, "100.64.0.2", type, 50)
    end

    assert {:error, "invalid ip"} = Tailscale.ping_typed(dev, "no address", :disco, 50)

    for type <- [:disco, :tsmp, :icmp, "TSMP"] do
      assert {:error, reason} = Tailscale.ping_typed(dev, "100.64.0.2", type, 50)
      assert reason != "unknown ping type"
    end
  end

  test "the IPN bus mask uses Go's bits" do
    assert IpnBus.mask([]) == 0

    assert IpnBus.mask([
             :initial_state,
             :initial_netmap,
             :peer_changes,
             :peer_patches,
             :peer_wireguard_state
           ]) == 0x4900A
  end

  test "a subscription keeps its device running until it is closed" do
    {listener, url} = silent_control()

    watcher =
      elsewhere(fn ->
        {:ok, dev} = Tailscale.connect(control_url: url)
        {:ok, watcher} = Tailscale.watch_client_version(dev)
        watcher
      end)

    {:ok, connection} = :gen_tcp.accept(listener, @limit)
    refute closes?(connection, 500)

    # One process waits, so that the device has to go although a wait still has the subscription.
    task = waiting(fn -> ClientVersionWatcher.next(watcher) end)
    assert :ok = ClientVersionWatcher.close(watcher)
    assert closes?(connection, 5_000)
    assert Task.await(task, @limit) == :closed

    # The subscription was not collected before: it is still in use here.
    assert {:ok, nil} = ClientVersionWatcher.current(watcher)
    assert :closed = ClientVersionWatcher.next(watcher)
    assert :ok = ClientVersionWatcher.close(watcher)
  end

  test "the IPN bus answers during the first registration" do
    {:ok, bus} = Tailscale.watch_ipn_bus(offline_device(), [:initial_state], @limit)
    assert IpnBus.next(bus, @limit) == {:ok, %{state: "Connecting"}}
    assert IpnBus.next(bus, 50) == :timeout
    IpnBus.close(bus)
    assert IpnBus.next(bus) == :closed
  end

  test "a killed caller lets go of its subscription and the device" do
    {listener, url} = silent_control()

    {:ok, caller} =
      Task.start(fn ->
        {:ok, dev} = Tailscale.connect(control_url: url)
        {:ok, bus} = Tailscale.watch_ipn_bus(dev)
        IpnBus.next(bus)
      end)

    {:ok, connection} = :gen_tcp.accept(listener, @limit)
    in_await(caller)
    refute closes?(connection, 500)

    Process.exit(caller, :kill)
    assert closes?(connection, 5_000)
  end

  test "waiting processes leave the VM its threads for files" do
    dev = offline_device()
    {:ok, watcher} = Tailscale.watch_client_version(dev)
    {:ok, bus} = Tailscale.watch_ipn_bus(dev)

    waiters =
      for _ <- 1..(:erlang.system_info(:dirty_io_schedulers) + 1),
          wait <- [
            fn -> ClientVersionWatcher.next(watcher) end,
            fn -> IpnBus.next(bus) end
          ],
          do: waiting(wait)

    reading = Task.async(fn -> File.read(__ENV__.file) end)
    assert {:ok, {:ok, _}} = Task.yield(reading, 5_000)
    Enum.each(waiters, &Task.shutdown(&1, :brutal_kill))

    # The killed ones have let go of the subscription.
    last = waiting(fn -> ClientVersionWatcher.next(watcher) end)
    ClientVersionWatcher.close(watcher)
    assert Task.await(last, @limit) == :closed
  end

  test "close ends every waiting call" do
    {:ok, watcher} = Tailscale.watch_client_version(offline_device())
    waiters = for _ <- 1..5, do: waiting(fn -> ClientVersionWatcher.next(watcher) end)
    ClientVersionWatcher.close(watcher)
    assert Task.await_many(waiters, @limit) == List.duplicate(:closed, 5)
  end

  test "a call that times out leaves the caller's messages alone" do
    dev = offline_device()
    {:ok, watcher} = Tailscale.watch_client_version(dev)
    mine = [{make_ref(), :ready}, :ready, {:ok, 1}]
    Enum.each(mine, &send(self(), &1))

    for timeout <- [0, 1, 20] do
      assert :timeout = ClientVersionWatcher.next(watcher, timeout)
      # A device that answers fast is in time.
      watching = Tailscale.watch_ipn_bus(dev, [:initial_state], timeout)
      assert watching == :timeout or match?({:ok, _}, watching)
    end

    assert Process.info(self(), :messages) == {:messages, mine}
  end

  # The native side is replaced here, to have its message and its event at an exact moment.
  describe "Tailscale.Wait.next/4" do
    # Gives `answers` one after the other.
    defp answers(answers) do
      {:ok, agent} = Agent.start_link(fn -> answers end)
      fn -> Agent.get_and_update(agent, fn [answer | rest] -> {answer, rest} end) end
    end

    test "ends the wait and removes a message that comes when the time is over" do
      cancel = fn ref ->
        send(self(), {ref, :ready})
        send(self(), :cancelled)
        :ok
      end

      assert Wait.next(answers([:wait, :wait]), & &1, 0, cancel) == :timeout
      assert Process.info(self(), :messages) == {:messages, [:cancelled]}
    end

    test "gives an event that comes when the time is over" do
      assert Wait.next(answers([:wait, {:ok, 1}]), & &1, 0, fn _ -> :ok end) == {:ok, 1}
    end

    test "waits again when another caller got the event" do
      start = fn ref ->
        send(self(), {ref, :ready})
        ref
      end

      take = answers([:wait, :wait, {:ok, 2}])
      assert Wait.next(take, start, -1, fn _ -> :ok end) == {:ok, 2}
      assert Process.info(self(), :messages) == {:messages, []}
    end
  end
end
