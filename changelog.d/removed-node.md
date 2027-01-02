* **control:** A node that control removed from the tailnet now says so: its state is `NodeRemoved`, or `Expired`
  with a newer Headscale. It waits for a login, as a Go node does. Before, a node registered again each
  time it connected to control again.
  * With a valid auth key, a removed node came back by itself. This is now only so for an ephemeral node: it logs
    in again one time for each removal. While Tailnet Lock is on, the auth key must be signed for the lock. To keep
    such a node out, also revoke its auth key.
  * Without one, it stayed in its old state and asked control for a new login URL again and again.
* **control:** When an admin takes back the approval of a node that runs, its state is now `NeedsMachineAuth`.
  Before, it stayed `Running`.
* **exit node:** In TUN mode, a removed node gives the host its own routes and DNS servers back, as a node with
  an expired key does. Its traffic then does not go through the selected exit node. `Status::health` has the new
  warning `exit-node-bypassed` in both cases, and after a logout.
