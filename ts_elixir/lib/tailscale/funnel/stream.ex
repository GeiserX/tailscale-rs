defmodule Tailscale.Funnel.Stream do
  @moduledoc """
  Connections that a `Tailscale.Funnel.Listener` accepted. TLS is already terminated.
  """

  @typedoc """
  A handle to an accepted Funnel connection.
  """
  @opaque t :: Tailscale.Native.funnel_stream()

  @spec send(t(), binary()) :: {:ok, non_neg_integer()} | {:error, any()}
  @doc """
  Send data to the client, returning the number of bytes actually sent.
  """
  def send(stream, msg), do: Tailscale.Native.funnel_send(stream, msg)

  @spec recv(t()) :: {:ok, binary()} | {:error, any()}
  @doc """
  Receive data, blocking until at least one byte is ready. An empty binary means that the client
  finished sending.
  """
  def recv(stream), do: Tailscale.Native.funnel_recv(stream)

  @spec close(t()) :: :ok | {:error, any()}
  @doc """
  Finish sending, so that the client sees the end of the stream. `recv/1` still works.
  """
  def close(stream), do: Tailscale.Native.funnel_close(stream)

  @spec target(t()) :: String.t()
  @doc """
  The `host:port` the client connected to.
  """
  def target(stream), do: Tailscale.Native.funnel_target(stream)

  @spec src(t()) :: String.t()
  @doc """
  The client's `ip:port`.
  """
  def src(stream), do: Tailscale.Native.funnel_src(stream)
end
