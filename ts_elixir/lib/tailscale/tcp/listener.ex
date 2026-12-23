defmodule Tailscale.Tcp.Listener do
  @moduledoc """
  Tailscale TCP listening socket functionality.

  A listener keeps its device running.
  """

  alias Tailscale.{Native, Wait}

  @typedoc """
  A TCP listener waiting for incoming connections.
  """
  @opaque t :: Tailscale.Native.tcp_listener()

  @spec accept(t(), timeout()) :: {:ok, Tailscale.Tcp.Stream.t()} | {:error, any()}
  @doc """
  Accept an incoming connection on the socket, yielding a connected `Tailscale.Tcp.Stream`.

  Blocks until a connection is ready, or until `timeout` milliseconds have passed: then it returns
  `{:error, :timeout}`. A process that times out or is killed while it waits loses no connection: the
  next call returns it. A call holds no thread of the VM while it waits.
  """
  def accept(listener, timeout \\ :infinity) do
    Wait.receive_from(
      fn -> Native.tcp_accept_take(listener) end,
      fn ref -> Native.tcp_accept_wait(listener, ref) end,
      timeout
    )
  end

  @doc """
  Get the local address on which this listener is bound.
  """
  @spec local_addr(t()) :: {:inet.ip_address(), :inet.port_number()}
  def local_addr(listener) do
    Tailscale.Native.tcp_listen_local_addr(listener)
  end
end
