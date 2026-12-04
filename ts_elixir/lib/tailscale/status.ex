defmodule Tailscale.Status do
  @moduledoc """
  A snapshot of the local netmap: this node plus every known peer (like `tailscale status`).

  `current_tailnet` is a `t:Tailscale.TailnetStatus.t/0` once a netmap has arrived, `nil` before.

  The actual struct is produced on the Rust side.
  """

  @type t :: %__MODULE__{}

  defstruct self_node: nil,
            peers: [],
            current_tailnet: nil
end
