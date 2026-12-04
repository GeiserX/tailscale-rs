defmodule Tailscale.TailnetStatus do
  @moduledoc """
  The tailnet this node is a member of (Go `ipnstate.TailnetStatus`), as carried in
  `t:Tailscale.Status.t/0`'s `current_tailnet`.

  `stable_id` is the tailnet's stable, opaque identifier as the Tailscale API names it (Go
  `Node.StableTailnetID` on the self node), or `nil` when control sent none.

  The actual struct is produced on the Rust side.
  """

  @type t :: %__MODULE__{stable_id: String.t() | nil}

  defstruct stable_id: nil
end
