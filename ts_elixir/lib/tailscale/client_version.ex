defmodule Tailscale.ClientVersion do
  @moduledoc """
  The Tailscale client version offered by control (Go `tailcfg.ClientVersion`).

  The actual struct is produced on the Rust side.
  """

  @type t :: %__MODULE__{
          running_latest: boolean(),
          latest_version: String.t(),
          urgent_security_update: boolean(),
          notify: boolean(),
          notify_url: String.t(),
          notify_text: String.t()
        }

  defstruct running_latest: false,
            latest_version: "",
            urgent_security_update: false,
            notify: false,
            notify_url: "",
            notify_text: ""
end
