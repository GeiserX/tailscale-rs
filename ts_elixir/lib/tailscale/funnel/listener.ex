defmodule Tailscale.Funnel.Listener do
  @moduledoc """
  Tailscale Funnel listeners, from `Tailscale.listen_funnel/3`.

  A listener stops when it is closed or garbage-collected, so keep it for as long as the program
  should listen.
  """

  alias Tailscale.{Native, Wait}

  @typedoc """
  A Funnel listener waiting for incoming connections.
  """
  @opaque t :: Tailscale.Native.funnel_listener()

  @spec accept(t(), timeout()) :: {:ok, Tailscale.Funnel.Stream.t()} | {:error, any()}
  @doc """
  Accept an incoming connection, yielding a connected `Tailscale.Funnel.Stream`.

  Blocks until a connection is ready, or until `timeout` milliseconds have passed: then it returns
  `{:error, :timeout}`. Returns an error once the listener is closed.

  A process that times out or is killed while it waits loses no connection: the next call returns it.
  A call holds no thread of the VM while it waits.
  """
  def accept(listener, timeout \\ :infinity) do
    Wait.receive_from(
      fn -> Native.funnel_accept_take(listener) end,
      fn ref -> Native.funnel_accept_wait(listener, ref) end,
      timeout
    )
  end

  @spec close(t()) :: :ok
  @doc """
  Stop listening. Accepted streams stay open.
  """
  def close(listener), do: Native.funnel_close_listener(listener)
end
