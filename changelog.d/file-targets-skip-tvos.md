* **runtime:** `file_targets` now leaves out peers whose Hostinfo OS is `tvOS`, as Go's Taildrop
  does: an Apple TV cannot receive files.
