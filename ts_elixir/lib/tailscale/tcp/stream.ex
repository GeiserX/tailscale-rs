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

  Returns the number of bytes actually sent.
  """
  def send(res, msg) do
    Tailscale.Native.tcp_send(res, msg)
  end

  @spec send_all(t(), binary()) :: :ok | {:error, any()}
  @doc """
  Send the payload over the TCP socket, blocking until it is fully sent.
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
