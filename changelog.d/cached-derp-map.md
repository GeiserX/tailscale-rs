* **runtime:** `Device::derp_map` answers from the cached netmap after a cold start, also while the
  node still waits for control. The home region choice uses the cached region scores from the first
  measurement. `ts_control::NetmapCache::load_derp_map` reads the cached map. **Breaking:** the
  runtime message `control_runner::CurrentDerpMap` is gone; use `Runtime::derp_map`.
