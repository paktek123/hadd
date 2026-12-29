# Worker identity

The controller checks that a worker's call comes from the worker it names. A
call that names a worker is accepted when:

- the connection that carries it belongs to that worker, or
- it carries a signature made with that worker's node key. A worker signs its
  own calls, and a worker that relays calls for a downstream worker passes the
  signature on.

Any other call is refused with `PermissionDenied`.

A signature covers the call and the time it was made. The clock of a worker
behind another worker has to be within five minutes of the controller's.

## Upgrade order

1. Upgrade the controllers.
2. Upgrade the workers that have downstream workers.
3. Upgrade the workers behind them.

A worker that connects to a controller directly keeps working before it is
upgraded. A worker that reaches the controller through another worker is refused
until both it and every worker in between are upgraded, so plan for those
workers to serve no sessions during the upgrade.
