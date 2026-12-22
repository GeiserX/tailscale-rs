defmodule Tailscale.IpnBus do
  @moduledoc """
  Subscription to a device's IPN bus notifications (Go `LocalClient.WatchIPNBus`).

  The subscription keeps its device running until it is closed or garbage-collected. `close/1` lets go
  of the device at once.

  ## Notifications

  A notification is a map with only the keys that changed:

  - `:state`: `"Connecting"`, `"Running"`, `"NeedsLogin"`, `"NeedsMachineAuth"`,
    `"Reauthenticating"`, `"Expired"`, `"NodeRemoved"` or `"Failed"`. `"Failed"` comes with `:error`.
  - `:browse_to_url`: a page the user has to open.
  - `:peers`: every peer, as `t:Tailscale.StatusNode.t/0`. With `:peer_changes`, `:peers_changed`
    (peers) and `:peers_removed` (stable ids) instead. With `:peer_patches`, also `:peers_patched`:
    maps with a `:stable_id` and the new `:online` or `:last_seen`.
  - `:peer_state`: with `:peer_wireguard_state`, a map from the stable id of a peer to its
    `t:Tailscale.PeerState.t/0`.
  - `:self`: this node, when it changed.

  The bus does not measure traffic, so `rx_bytes`, `tx_bytes`, `last_handshake` and `in_engine` of a
  node here are `nil`. Read them with `Tailscale.status/1`.
  """

  import Bitwise

  alias Tailscale.{Native, Wait}

  @opaque t() :: Tailscale.Native.ipn_bus_watcher()

  @type opt() ::
          :initial_state
          | :initial_netmap
          | :peer_changes
          | :peer_patches
          | :peer_wireguard_state

  @doc """
  Convert a list of option atoms into Go's `NotifyWatchOpt` bitmask.
  """
  @spec mask([opt()]) :: non_neg_integer()
  def mask(opts) when is_list(opts) do
    Enum.reduce(opts, 0, fn
      :initial_state, acc -> acc ||| 1 <<< 1
      :initial_netmap, acc -> acc ||| 1 <<< 3
      :peer_changes, acc -> acc ||| 1 <<< 12
      :peer_patches, acc -> acc ||| 1 <<< 15
      :peer_wireguard_state, acc -> acc ||| 1 <<< 18
    end)
  end

  @doc """
  Subscribe to IPN bus notifications for `dev`.

  `opts` may be a list of `t:opt/0` atoms or an integer bitmask with Go's `NotifyWatchOpt` values.
  The subscription keeps `dev` running until closed or garbage-collected.

  This also works while the device registers for the first time: a device that nobody has logged in yet
  reports its login URL here. Returns `:timeout` when the device does not answer within `timeout_ms`
  milliseconds. A negative `timeout_ms`, the default, waits without limit.
  """
  @spec watch(Tailscale.t(), non_neg_integer() | [opt()], integer()) ::
          {:ok, t()} | :timeout | {:error, any()}
  def watch(dev, opts \\ 0, timeout_ms \\ -1)

  def watch(dev, opts, timeout_ms) when is_list(opts), do: watch(dev, mask(opts), timeout_ms)

  def watch(dev, mask, timeout_ms) when is_integer(mask) do
    ref = make_ref()
    opening = Native.watch_ipn_bus_start(dev, mask, ref)
    Wait.await(ref, Wait.deadline(timeout_ms))
    result = Native.watch_ipn_bus_finish(opening)
    Wait.flush(ref)
    result
  end

  @doc """
  Wait for the next notification, for at most `timeout_ms` milliseconds (or without limit when
  `timeout_ms` is negative).

  Returns `{:ok, notification}`, `:timeout`, `:closed`, or `{:error, reason}`. An error means that the
  caller read too slowly and notifications were lost: make a new subscription with the `:initial_*`
  options.

  Several processes can wait at once, and each notification goes to one of them. A process that times
  out or is killed while it waits loses none: the next call returns it. A call holds no thread of the
  VM while it waits.
  """
  @spec next(t(), integer()) :: {:ok, map()} | :timeout | :closed | {:error, any()}
  def next(watcher, timeout_ms \\ -1) do
    Wait.next(
      fn -> Native.ipn_bus_take(watcher) end,
      fn ref -> Native.ipn_bus_wait(watcher, ref) end,
      timeout_ms
    )
  end

  @doc """
  Close this subscription and let go of its device. Any waiting `next/2` call returns `:closed`.
  Idempotent.
  """
  @spec close(t()) :: :ok
  defdelegate close(watcher), to: Tailscale.Native, as: :ipn_bus_close
end
