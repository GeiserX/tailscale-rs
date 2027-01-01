* **dns:** An answer that is larger than a program accepts over UDP now comes back without records and with
  the "truncated" mark, so the program asks again over TCP. Before, the node sent the whole answer with that
  mark. Such a packet can get lost, or a resolver in between can cut it in the middle of a record.
  * The limit is 512 bytes, or the size that the question names. A named size below 512 counts as 512.
  * `Device::query_dns` has no such limit any more. Its answer no longer has the "truncated" mark only
    because it is larger than 512 bytes.
