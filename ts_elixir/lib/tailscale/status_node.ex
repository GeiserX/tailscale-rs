defmodule Tailscale.StatusNode do
  @moduledoc """
  A node of a tailnet, in a `t:Tailscale.Status.t/0`, in the result of `Tailscale.netmap/1` or in a
  notification of `m:Tailscale.IpnBus`.

  - `online`: `nil` when control did not say.
  - `last_seen`: when control last saw the node online, in Unix seconds, or `nil` when unknown. It
    means something only while the node is not online.
  - `allowed_routes`: CIDR strings, for example `"100.64.0.1/32"` or `"0.0.0.0/0"`.
  - `rx_bytes`, `tx_bytes`, `last_handshake` (Unix seconds, or `nil` when there was none) and
    `in_engine`: the WireGuard traffic with a peer. Only `Tailscale.status/1` measures it: these
    fields are `nil` in a netmap and in a notification.

  The actual struct is produced on the Rust side.
  """

  @type t :: %__MODULE__{
          stable_id: String.t(),
          display_name: String.t(),
          ipv4: :inet.ip4_address(),
          ipv6: :inet.ip6_address(),
          online: boolean() | nil,
          last_seen: integer() | nil,
          is_exit_node: boolean(),
          allowed_routes: [String.t()],
          rx_bytes: non_neg_integer() | nil,
          tx_bytes: non_neg_integer() | nil,
          last_handshake: integer() | nil,
          in_engine: boolean() | nil
        }

  defstruct [
    :stable_id,
    :display_name,
    :ipv4,
    :ipv6,
    :online,
    :last_seen,
    :rx_bytes,
    :tx_bytes,
    :last_handshake,
    :in_engine,
    is_exit_node: false,
    allowed_routes: []
  ]
end
