* **portmapper:** Track permanent UPnP leases (`NewLeaseDuration = 0`) and prior WAN service
  delete targets in the owned-rule ledger. Permanent rules never expire locally without a
  `DeletePortMapping`, unreachable or delete-refusing permanent rules park outside the four
  admission slots so they cannot starve future networks or protocols, expired finite targets are
  dropped and non-current targets verify ownership before deleting, cleanup runs current-first
  within a 3 s pass budget, and `DeletePortMapping` treats SOAP 714 (`NoSuchEntryInArray`) as
  already deleted.
