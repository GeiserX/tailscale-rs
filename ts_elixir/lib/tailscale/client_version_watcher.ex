defmodule Tailscale.ClientVersionWatcher do
  @moduledoc """
  Subscription to the Tailscale client version offered by control (Go `Notify.ClientVersion`).

  The subscription keeps its device running until it is closed or garbage-collected. `close/1` lets go
  of the device at once.

  `next/2` never gives the version that was there when the subscription was made. To miss none,
  subscribe first and then read `current/1`.
  """

  alias Tailscale.{Native, Wait}

  @opaque t() :: Tailscale.Native.client_version_watcher()

  @doc """
  Subscribe to client-version updates from control for `dev`.
  """
  @spec watch(Tailscale.t()) :: {:ok, t()} | {:error, any()}
  defdelegate watch(dev), to: Tailscale.Native, as: :watch_client_version

  @doc """
  Return the latest client version control has sent so far, or `{:ok, nil}` if none has arrived
  yet. Non-blocking.
  """
  @spec current(t()) :: {:ok, Tailscale.ClientVersion.t() | nil}
  defdelegate current(watcher), to: Tailscale.Native, as: :client_version_current

  @doc """
  Wait for the next client version offered by control, for at most `timeout_ms` milliseconds (or
  without limit when `timeout_ms` is negative).

  Only the newest version is kept: when several arrive between two calls, the next call gives the last
  one. Several processes can wait at once, and each version goes to one of them. A process that times
  out or is killed while it waits loses none: a version that came for it is what the next call gives,
  also when a newer one has come since. A call holds no thread of the VM while it waits.
  """
  @spec next(t(), integer()) ::
          {:ok, Tailscale.ClientVersion.t()} | :timeout | :closed | {:error, any()}
  def next(watcher, timeout_ms \\ -1) do
    Wait.next(
      fn -> Native.client_version_take(watcher) end,
      fn ref -> Native.client_version_wait(watcher, ref) end,
      timeout_ms
    )
  end

  @doc """
  Close this subscription and let go of its device. Any waiting `next/2` call returns `:closed`.
  Idempotent.
  """
  @spec close(t()) :: :ok
  defdelegate close(watcher), to: Tailscale.Native, as: :client_version_close
end
