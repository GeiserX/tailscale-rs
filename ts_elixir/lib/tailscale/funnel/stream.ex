defmodule Tailscale.Funnel.Stream do
  @moduledoc """
  Connections that a `Tailscale.Funnel.Listener` accepted. TLS is already terminated.
  """

  alias Tailscale.{Native, Wait}

  @typedoc """
  A handle to an accepted Funnel connection.
  """
  @opaque t :: Tailscale.Native.funnel_stream()

  @spec send(t(), binary()) :: {:ok, non_neg_integer()} | {:error, any()}
  @doc """
  Send data to the client, returning the number of bytes actually sent. They are the start of `msg`:
  send the rest with another call.

  There is no timeout, because a call that gave up could not tell how much it had sent. When a process
  is killed while it waits here, the start of its `msg` may still go out, once, with the next `send/2`
  or `close/1`, and nobody learns how much of it. So do not go on with the stream after that, unless the
  client can find where the next message starts. A call holds no thread of the VM while it waits.
  """
  def send(stream, msg), do: Native.funnel_send(stream, msg)

  @spec recv(t(), timeout()) :: {:ok, binary()} | {:error, any()}
  @doc """
  Receive data, blocking until at least one byte is ready, or until `timeout` milliseconds have
  passed: then it returns `{:error, :timeout}`. An empty binary means that the client finished sending.

  A process that times out or is killed while it waits loses no data: the next call returns it. A call
  holds no thread of the VM while it waits.
  """
  def recv(stream, timeout \\ :infinity) do
    Wait.receive_from(
      fn -> Native.funnel_recv_take(stream) end,
      fn ref -> Native.funnel_recv_wait(stream, ref) end,
      timeout
    )
  end

  @spec close(t()) :: :ok | {:error, any()}
  @doc """
  Finish sending, so that the client sees the end of the stream. `recv/2` still works. This waits for a
  `send/2` of another process. When the calling process is killed before this returns, the stream can
  still be open: another process that uses it has to call `close/1` again.
  """
  def close(stream), do: Native.funnel_close(stream)

  @spec target(t()) :: String.t()
  @doc """
  The `host:port` the client connected to.
  """
  def target(stream), do: Native.funnel_target(stream)

  @spec src(t()) :: String.t()
  @doc """
  The client's `ip:port`.
  """
  def src(stream), do: Native.funnel_src(stream)
end
