* **Breaking:** `WebClientError` has two new variants. `Timeout` tells a wait that ran out of time
  from a `NetworkError`. `BadHttpResponse` carries the status and the text of a refusal by control.
  A `match` on the type needs arms for them. The crate root now re-exports the web client types.
