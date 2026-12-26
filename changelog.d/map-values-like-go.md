* **control:** A node decodes a network map as Go does, field by field. Before, one escaped character
  (`\u0026` for `&`), one unknown name, one `null` or one number out of range in any field made the node
  refuse the whole map, and every later map had the same value. A value that Go cannot decode still ends
  the poll, but for one case: an array in place of an object can be accepted. An endpoint with an IPv6
  zone, which Go keeps, is left out.
* **filter:** A packet filter now allows nothing, as in Go, if one of its rules has a `SrcBits` list that
  is not empty or a `Bits` value that is not `null` in `DstPorts`. An invalid string in `SrcIPs` is
  still left out alone.
* **control:** Text in the types of `ts_control_serde`, `ts_packetfilter_serde`, `ts_nodecapability` and
  `ts_peercapability` is `Cow<str>` and no longer `&str`, because `&str` cannot hold a decoded escape.
  Write `"name".into()` where you build one of these types. Read a `NodeCap`, `StableNodeId`,
  `ServiceName` or `ServiceActionType` by reference: they are no longer `Copy`.
  * `ServiceProto` and `DnsResolverAddr` have a new variant `Other` with the text as sent.
    `ServiceProto` has a lifetime.
  * `FilterRule` has a new variant `Refused`.
  * `PacketFilterRules::named` is private. Read the chunks with `PacketFilterRules::chunks()`, which
    gives none while the filter is refused.
  * `RegisterResponse::node_key_signature` holds the bytes and not their base64 text.
  * `ts_control_serde::util` no longer has `deserialize_base64_string`, `deserialize_string_option` and
    `null_values_dropped`.

  See `UPGRADING.md`.
