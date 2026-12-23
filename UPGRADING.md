# Upgrading

What to change in your code when you move to a new version. The newest version comes first. All
changes are in [CHANGELOG.md](CHANGELOG.md).

## 0.70.0

### Exit-node suggestions

- `ExitNodeSuggestion` has a new field, `location: Option<Location>`. Add it where you build the
  struct, and add `..` where you match all its fields.
- `Location::priority` is an `i64`. It was a `usize`. A negative priority is valid and ranks below 0.
  Change the type where you store or compare it.
- The input structs in `ts_runtime::exit_node_suggest` have new fields. This concerns you only if you
  build them yourself. `Device::suggest_exit_node` fills them for you.
- `Device::suggest_exit_node` suggests a node only if it offers both `0.0.0.0/0` and `::/0`. A node
  that offers only `0.0.0.0/0` is no longer suggested. You can still select it with
  `Device::set_exit_node`.

### Serve and Funnel on one port

- `Device::set_serve_config` returns an error for a port on which `Device::listen_funnel` listens in
  the tailnet, and the other way round. Use another port, or set `funnel_only` for the Funnel
  listener. A listener with `funnel_only` can share the port with Serve.
