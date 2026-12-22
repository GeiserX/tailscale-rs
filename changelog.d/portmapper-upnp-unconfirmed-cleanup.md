* **portmapper:** Record unconfirmed UPnP targets before sending `AddPortMapping` or
  `AddAnyPortMapping` (distinct from confirmed targets), continue multi-device fallback after
  ambiguous create errors while retaining ownership of the earlier device's target, require a
  second absence check after 5 s before retiring an unconfirmed target, and scan
  `GetGenericPortMappingEntry` on `WANIPConnection:2` skipping confirmed ports and malformed
  rows so lost router-chosen ports are cleaned up without deleting another device's rule.
