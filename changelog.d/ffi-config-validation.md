* **ffi:** **BREAKING:** `ts_init` and `ts_init_from_key_file` now fail and return `NULL` instead
  of falling back to defaults or dropping entries when `control_server_url` is malformed, when
  `advertise_routes` contains an unparseable CIDR, or when `control_server_url`, `hostname`,
  `client_name`, `exit_node`, `auth_token`, or any entry of `tags` or `advertise_routes` is not
  valid UTF-8. `NULL` and `""` for `control_server_url` still select the default control server.
