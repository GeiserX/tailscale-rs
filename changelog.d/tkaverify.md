* **tka:** Verify every AUM from control against its parent state before storing it in `MemAumStore`, refusing the whole sync batch on orphan, unsigned, badly signed, or state-invalid AUMs.
