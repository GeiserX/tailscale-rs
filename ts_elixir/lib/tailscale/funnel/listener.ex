defmodule Tailscale.Funnel.Listener do
  @moduledoc """
  Tailscale Funnel listeners, from `Tailscale.listen_funnel/3`.

  A listener stops when it is closed or garbage-collected, so keep it for as long as the program
  should listen.
  """

  @typedoc """
  A Funnel listener waiting for incoming connections.
  """
  @opaque t :: Tailscale.Native.funnel_listener()

  @spec accept(t()) :: {:ok, Tailscale.Funnel.Stream.t()} | {:error, any()}
  @doc """
  Accept an incoming connection, yielding a connected `Tailscale.Funnel.Stream`.

  Blocks until a connection is ready. Returns an error once the listener is closed.
  """
  def accept(listener), do: Tailscale.Native.funnel_accept(listener)

  @spec close(t()) :: :ok
  @doc """
  Stop listening. Accepted streams stay open.
  """
  def close(listener), do: Tailscale.Native.funnel_close_listener(listener)
end
