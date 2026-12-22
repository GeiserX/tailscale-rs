* **build:** The C, Python and Elixir libraries built on macOS with the macOS 27 SDK load again. macOS
  could refuse them with "mis-aligned LINKEDIT string pool". The fault is in the strip step of Rust
  before 1.98, so a build from this repository no longer strips on macOS and its libraries are about
  40% larger. Run `strip -x` on a library to make it small. If you set `RUSTFLAGS`, add `-C strip=none` to
  it, because it replaces the setting in `.cargo/config.toml`. The published C library for macOS was
  not affected and stays small.
