defmodule Tailscale.Tcp.Stream do
  @moduledoc """
  Tailscale TCP sockets (connected).
  """

  alias Tailscale.{Native, Wait}

  @typedoc """
  A handle to a TCP stream (connected socket).
  """
  @opaque t :: Tailscale.Native.tcp_stream()

  @spec send(t(), binary()) :: {:ok, integer()} | {:error, any()}
  @doc """
  Send data over the TCP socket, blocking until at least one byte can be sent.

  Returns the number of bytes actually sent. They are the start of `msg`: send the rest with another
  call, or use `send_all/2`.

  There is no timeout, because a call that gave up could not tell how much it had sent. When a process
  is killed while it waits here, the start of its `msg` may still go out, once, and nobody learns how
  much of it. So do not go on with the stream after that, unless the other side can find where the next
  message starts. A call holds no thread of the VM while it waits.
  """
  def send(res, msg) do
    Tailscale.Native.tcp_send(res, msg)
  end

  @spec send_all(t(), binary()) :: :ok | {:error, any()}
  @doc """
  Send the payload over the TCP socket, blocking until it is fully sent.

  After an error, or when the process is killed, a part of the payload may have been sent. Use `send/2`
  to know how much.
  """
  def send_all(res, msg) do
    len = byte_size(msg)

    case Tailscale.Tcp.Stream.send(res, msg) do
      {:ok, ^len} -> :ok
      {:ok, n} -> Tailscale.Tcp.Stream.send_all(res, binary_slice(msg, n..len))
      err -> err
    end
  end

  @spec recv(t(), timeout()) :: {:ok, binary()} | {:error, any()}
  @doc """
  Receive data from the TCP socket, blocking until at least one byte can be received, or until
  `timeout` milliseconds have passed: then it returns `{:error, :timeout}`.

  A process that times out or is killed while it waits loses no data: the next call returns it. A call
  holds no thread of the VM while it waits.
  """
  def recv(stream, timeout \\ :infinity) do
    Wait.receive_from(
      fn -> Native.tcp_recv_take(stream) end,
      fn ref -> Native.tcp_recv_wait(stream, ref) end,
      timeout
    )
  end

  @spec local_addr(t()) :: {:inet.ip_address(), :inet.port_number()}
  @doc """
  Get the local address on which this TCP stream is bound.
  """
  def local_addr(stream) do
    Tailscale.Native.tcp_local_addr(stream)
  end

  @spec remote_addr(t()) :: {:inet.ip_address(), :inet.port_number()}
  @doc """
  Get the remote address to which this TCP stream is connected.
  """
  def remote_addr(stream) do
    Tailscale.Native.tcp_remote_addr(stream)
  end
end
