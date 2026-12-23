* **Breaking:** `WebClientError` is now `#[non_exhaustive]` and has two new variants, so a `match`
  on it needs a wildcard arm. `Timeout` tells a wait that ran out of time from a `NetworkError`.
  `BadHttpResponse` carries the status and the text of a refusal by control. The text can name the
  session, so it is only in the `body` field and not in the `Display` or `Debug` text. The crate
  root now re-exports the web client types.
