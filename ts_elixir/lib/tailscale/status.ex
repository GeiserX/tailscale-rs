defmodule Tailscale.Status do
  @moduledoc """
  A snapshot of the local netmap: this node plus every known peer (like `tailscale status`).

  `current_tailnet` is a `t:Tailscale.TailnetStatus.t/0` once a netmap has arrived, `nil` before.

  `client_version` is the `t:Tailscale.ClientVersion.t/0` control offers. It is `nil` unless the device
  was connected with `auto_update_check: true`, which is not the default.

  The actual struct is produced on the Rust side.
  """

  @type t :: %__MODULE__{}

  defstruct self_node: nil,
            peers: [],
            current_tailnet: nil,
            client_version: nil
end
