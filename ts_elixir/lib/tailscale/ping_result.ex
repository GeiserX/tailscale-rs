defmodule Tailscale.PingResult do
  @moduledoc """
  Result of a typed ping (Go `ipnstate.PingResult`).

  `err` says why a ping could not be done, and is empty otherwise. `peer_api_port` comes from a TSMP
  answer, and `peer_api_url` is what a PeerAPI ping reached.

  The actual struct is produced on the Rust side.
  """

  @type t :: %__MODULE__{
          ip: String.t(),
          node_ip: String.t(),
          node_name: String.t(),
          err: String.t(),
          latency_seconds: float(),
          endpoint: String.t(),
          peer_relay: String.t(),
          derp_region_id: non_neg_integer(),
          derp_region_code: String.t(),
          peer_api_port: non_neg_integer(),
          peer_api_url: String.t(),
          is_local_ip: boolean()
        }

  defstruct ip: "",
            node_ip: "",
            node_name: "",
            err: "",
            latency_seconds: 0.0,
            endpoint: "",
            peer_relay: "",
            derp_region_id: 0,
            derp_region_code: "",
            peer_api_port: 0,
            peer_api_url: "",
            is_local_ip: false
end
