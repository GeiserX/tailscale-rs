* **audit log:** `Device::send_audit_log_as` sends a record only while the node has the node key that you name.
  Without it, a login to another tailnet could send a waiting record to the admins of that tailnet.
  * An `AuditLogger` that was stopped during a slow save no longer overwrites a record that the next logger of
    the same store has just saved.
  * `delete_audit_records` deletes the records of a profile. An `AuditLogger` that was stopped during a slow save
    does not bring them back.
  * `AuditLogger::enqueue` and `AuditLogger::start` now wait while another logger of the same store loads or
    saves.
  * `AuditLogger::flush_and_stop` lets a send that is under way finish. Before, it cancelled the send and
    repeated it, so an admin could see the record twice.
  * The error for a corrupt queue file names only the line and the column. Before, it could quote what a user
    wrote. The `source` of `AuditStorageError::Corrupt` is now always of the category `Data`, so its `is_eof()`
    and `is_syntax()` are false.
