defmodule Tailscale.Wait do
  @moduledoc false

  # Waits for native events and calls without a NIF that waits: one would hold a dirty IO thread, which
  # the VM has few of and needs for files.
  #
  # The native side waits on its own threads and sends `{ref, :ready}`. The message says only that it
  # is worth trying again. The event itself stays on the native side until a `take` call returns it,
  # so nothing is lost when the caller gives up or is killed.

  alias Tailscale.Native

  # The longest time `receive` can wait for.
  @max_after 0xFFFFFFFF

  @type deadline() :: integer() | :infinity

  @doc """
  The time at which a wait of `timeout_ms` milliseconds ends. A negative one never ends.
  """
  @spec deadline(integer()) :: deadline()
  def deadline(timeout_ms) when timeout_ms < 0, do: :infinity
  def deadline(timeout_ms), do: now() + timeout_ms

  @doc """
  Call `take` until it returns something else than `:wait`, and return that, or `:timeout` once
  `timeout_ms` milliseconds have passed.

  `start` gets a reference and starts a native wait, which sends `{ref, :ready}` when `take` should be
  called again. `cancel` ends that wait. No message comes after it has returned.
  """
  @spec next((-> result | :wait), (reference() -> wait), integer(), (wait -> :ok)) ::
          result | :timeout
        when result: any(), wait: any()
  def next(take, start, timeout_ms, cancel \\ &Native.wait_cancel/1),
    do: next_until(take, start, cancel, deadline(timeout_ms))

  @doc """
  `next/4` for a socket, with the timeouts of `:gen_tcp`: milliseconds or `:infinity`, and
  `{:error, :timeout}` when the time is over.
  """
  @spec receive_from((-> result | :wait), (reference() -> Native.wait()), timeout()) ::
          result | {:error, :timeout}
        when result: any()
  def receive_from(take, start, :infinity), do: next(take, start, -1)

  def receive_from(take, start, timeout) when is_integer(timeout) and timeout >= 0 do
    with :timeout <- next(take, start, timeout), do: {:error, :timeout}
  end

  @doc """
  Return the result of a native call, or `:timeout` once `timeout_ms` milliseconds have passed. The
  call is over then, as it is when this process is killed.

  `start` gets a reference and starts the call, which sends `{ref, :ready}` when it has its result.
  """
  @spec call((reference() -> Native.call()), integer()) :: result | :timeout when result: any()
  def call(start, timeout_ms \\ -1) do
    ref = make_ref()
    # This process has the only reference to `call`, so the call ends when the process is killed.
    call = start.(ref)
    await(ref, deadline(timeout_ms))
    result = Native.call_finish(call)
    flush(ref)
    result
  end

  defp next_until(take, start, cancel, deadline) do
    with :wait <- take.(),
         :timeout <- wait_once(start, cancel, deadline),
         # An event may have come together with the end of the time.
         :wait <- take.() do
      :timeout
    else
      :ready -> next_until(take, start, cancel, deadline)
      result -> result
    end
  end

  defp wait_once(start, cancel, deadline) do
    ref = make_ref()
    # This process has the only reference to `wait`, so the wait ends when the process is killed.
    wait = start.(ref)
    result = await(ref, deadline)
    cancel.(wait)
    flush(ref)
    result
  end

  @doc """
  Wait for `{ref, :ready}` until `deadline`. Leaves every other message where it is.
  """
  @spec await(reference(), deadline()) :: :ready | :timeout
  def await(ref, deadline) do
    receive do
      {^ref, :ready} -> :ready
    after
      time_left(deadline) ->
        if deadline != :infinity and now() >= deadline, do: :timeout, else: await(ref, deadline)
    end
  end

  @doc """
  Remove `{ref, :ready}` from the mailbox, if it is there.
  """
  @spec flush(reference()) :: :ok
  def flush(ref) do
    receive do
      {^ref, :ready} -> :ok
    after
      0 -> :ok
    end
  end

  defp time_left(:infinity), do: :infinity
  defp time_left(deadline), do: (deadline - now()) |> max(0) |> min(@max_after)

  defp now, do: System.monotonic_time(:millisecond)
end
