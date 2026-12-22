defmodule Tailscale.EngineStatus do
  @moduledoc """
  Snapshot of the WireGuard engine's traffic and handshake counters (Go `ipn.EngineStatus`).

  `live_peers` maps each peer's node public key string to a `t:Tailscale.PeerTraffic.t/0`.

  The actual struct is produced on the Rust side.
  """

  @type t :: %__MODULE__{
          rx_bytes: non_neg_integer(),
          tx_bytes: non_neg_integer(),
          live_derps: non_neg_integer(),
          live_peers: %{optional(String.t()) => Tailscale.PeerTraffic.t()}
        }

  defstruct rx_bytes: 0,
            tx_bytes: 0,
            live_derps: 0,
            live_peers: %{}
end
