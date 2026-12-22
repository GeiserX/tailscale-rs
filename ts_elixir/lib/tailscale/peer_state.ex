defmodule Tailscale.PeerState do
  @moduledoc """
  WireGuard session state of one peer in an IPN bus notification (Go `ipn.PeerState`).

  `state` is `"none"`, `"handshake"`, `"established"`, or `"expired"`. `at_ms` is the time the
  peer entered that state, in Unix milliseconds.

  The actual struct is produced on the Rust side.
  """

  @type t :: %__MODULE__{
          state: String.t(),
          at_ms: integer()
        }

  defstruct state: "none",
            at_ms: 0
end
