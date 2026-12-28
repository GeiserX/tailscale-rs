defmodule Tailscale.PeerState do
  @moduledoc """
  WireGuard session state of one peer in an IPN bus notification (Go `ipn.PeerState`).

  `state` is `"none"`, `"handshake"`, `"established"`, or `"expired"`. `at_ms` is the time the
  peer entered that state, in Unix milliseconds. `protocol` is the protocol of an established
  session, `"wg-v1"`, or `"wg-v1-ts-pqh-v1"` if its handshake was a hybrid post-quantum one, and
  `nil` in every other state.

  The actual struct is produced on the Rust side.
  """

  @type t :: %__MODULE__{
          state: String.t(),
          at_ms: integer(),
          protocol: String.t() | nil
        }

  defstruct state: "none",
            at_ms: 0,
            protocol: nil
end
