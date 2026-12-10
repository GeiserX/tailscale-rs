# ts_runtime

Tailscale runtime.

## Benchmarks

`benches/map_frame.rs` measures the CPU one map-poll frame costs, from the control client's fold to
the peer tracker's install, at 100, 1k and 5k peers, with Tailnet Lock off and on. It prints a
table of medians over interleaved runs. The file header says what is timed and how to compare two
commits.

```sh
cargo bench -p geiserx_ts_runtime --bench map_frame
```
