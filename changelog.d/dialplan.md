* Control: dial-plan candidates without an IP now dial control by DNS, and ACE proxy candidates are dialed instead of skipped.
  `DialMode` gained `Dns` and is now `#[non_exhaustive]`. Update external matches to handle `DialMode::Dns` and add a wildcard arm for future variants.
