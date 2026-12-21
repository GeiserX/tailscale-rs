* **packetfilter:** `SrcIp::NodeCap` now holds a `Cow<'a, str>` instead of `&'a str`, so a
  capability source written with JSON escapes is kept, as in Go. Before, it was skipped.
  Build one with `SrcIp::from_cap("...")`; match it as before and use `&*cap` where a `&str` is
  needed.
