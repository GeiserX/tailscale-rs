defmodule Tailscale.PeerTraffic do
  @moduledoc """
  WireGuard traffic and handshake counters for one peer (Go `ipnstate.PeerStatusLite`).

  `last_handshake` is Unix seconds, or `nil` when no handshake has completed.

  The actual struct is produced on the Rust side.
  """

  @type t :: %__MODULE__{
          rx_bytes: non_neg_integer(),
          tx_bytes: non_neg_integer(),
          last_handshake: integer() | nil
        }

  defstruct rx_bytes: 0,
            tx_bytes: 0,
            last_handshake: nil
end
