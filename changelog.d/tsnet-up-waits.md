* **tsnet:** `Server::up` goes on waiting when control cannot be reached or answers with an error that
  says nothing about the login, as Go's does. The node tries again by itself, so a short outage at
  start no longer fails the call. It still ends when control refuses the login or a person has to
  visit a URL. The `exit_node` example waits in the same way until its time limit.
