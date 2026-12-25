# Duty matrix review

A diff review reads the lines that changed. It misses the lines that should have changed and
did not: a wait loop that skips a duty the other loops run, a state that never sends a signal
the other states send. The duty matrix catches that class. It is review gate 9 in
[RELEASE.md](RELEASE.md).

Example: the REBIND loop in the keeper refreshed the heartbeat and polled the CARP role, but
never ran the ARP nudge or the follow watchdog. Its comment said it did "exactly as
`_hold_lease` does". A master stuck in REBIND for hours sent no nudges (#128, fixed in #140).
Row R2 of the matrix below would have shown the empty cells.

What was seen in the field and on the bench, and why the code is as it is, stands in
[Findings](net/os-carp-vip-dhcp/docs/findings.md).

## The method

1. **Rows: every state or wait** the component can sit in. Find them in the code, not in the
   docs: every loop, every sleep, every blocking call. A row is "where can time pass here?".
2. **Columns: every duty** that must happen while time passes, and every rule that must
   hold, for example "never transmit on a backup".
3. **Write down what each cell should be before reading the code.** The reference is the
   intended behaviour: the RFC, the docs, the design. Neither the comments nor the code are
   the reference: both can be wrong, and they can be wrong the same way.
4. **Then fill each cell from what the code does**, with the function that does it. Allowed
   values:
   - **yes** with where (`_maintenance_tick`, loop head, ...);
   - **no, on purpose** with the reason, and that reason is also a comment at the site;
   - **n/a** with why the duty cannot apply (no lease, no binding);
   - **gap**: an empty cell with no reason. A gap is a bug or an open question, never a
     pass.
   A cell where the code differs from step 3 is a finding, whatever the comment says.
5. **Trust no claim, in a comment or in a reviewer's reading.** A comment that says "as X
   does" or "the same as" is checked against X, cell by cell. Where comment and code disagree,
   decide from step 3 which is wrong; it may be both. A cell filled by reading the code is
   still a claim: mark which cells a test or a live run confirms (**T** below) and treat the
   rest as read only.
6. **Keep one source per duty.** When several rows need the same duties, they call one shared
   function (the keeper's `_maintenance_tick`), and a row that skips a duty says so with an
   explicit argument (`pulse=False`), not by leaving a line out.
7. **Test the negative rows.** A row only the failure paths reach (REBIND, no carrier, a
   config error) gets a test that drives it, ideally through the real loop on a fake clock,
   and a bench case where the DHCP server ignores the client.

### When to use it

- Any change to a loop, a sleep, a state or a duty in a component listed below.
- Adding a duty (fill its column for every row) or a state (fill its row for every column).
- Before a release (gate 9): re-check the cells the release touched, and any row marked gap.
- As a periodic full review, given to a reviewer without the diff: "find the cells that are
  gaps".

## Keeper (`leasekeeper/keeper.py`)

State of the code in 1.19.3, filled by reading the code (the names are the current ones: the
bound-lease pass has since moved to `renewal.py` unchanged). Rows are the places the
daemon waits; the loop head is `_maintain_step`, which every row except R6 and R7 returns to
after each transition. **T** marks a cell a test under `net/os-carp-vip-dhcp/tests/` drives through the
real loop; every other cell is read only and still needs a test or a bench run.

### Rows

| Row | State | Where time passes |
|---|---|---|
| R1 | Bound master, waiting for T1 | `BoundLeasePass._wait_for_t1` (`renewal.py`): `_wait_and_serve` (up to 30 s, to a deadline taken once), then `_maintenance_tick()`; at T1 on the lease clock the RENEW exchange (`renew`, up to 3 x 3 s) |
| R2 | Bound master, RENEW failed, REBIND until T2 | `BoundLeasePass._rebind` loop: `_wait_and_serve` (~10 s, jittered), then `_maintenance_tick(pulse=False)`, then the REBIND exchange (`renew`, up to 3 x 3 s); a loop that wakes past T2 goes straight to one REBIND, one past the expiry drops the lease without a send (`_renew_or_rebind`) |
| R3 | Passive backup | `_passive_backup_step`: forgets the lease's age, `_maintenance_tick(master=False)`, then `_wait_and_serve(30, poll_link=False)` |
| R4 | Configuration error (any role) | `_config_error_step`: `_maintenance_tick(master=role)`, then `_wait_and_serve(30, poll_link=False)` |
| R5 | Unbound master or unknown role: acquire and backoff | loop head: `_acquire_step` (one DORA; at the first acquire since start INIT-REBOOT, and DORA only when that does not bind; or the hold while there is no carrier), the default withdrawn if it did not bind, then `_apply_unbound_wait` (`_wait_for_link_return`: the hold, 10 s, or the backoff, 10 to 45 s) |
| R6 | Unexpected error in the main loop | `run()`: `_publish_heartbeat()`, then `_sleep_unless_stopped(10)` |
| R7 | Startup, capture not yet open | `run()`: `_sleep_unless_stopped(5)` until the capture starts |

### Duties and rules

| Column | Duty or rule |
|---|---|
| D1 | Heartbeat refreshed (the CARP hook and the banner judge its age) |
| D2 | CARP role polled, with promotion and demotion side effects (`_role.poll`) |
| D3 | Lease MAC rewrite reconciled (`_vmac_egress.reconcile`) |
| D4 | Default route and backup egress reconciled |
| D5 | Follow watchdog (re-drive a stalled follow) |
| D6 | Peer ACK observation handled (`_follow_policy.process_peer_ack`) |
| D7 | Periodic ARP nudge to the gateway |
| D8 | Hourly "lease healthy" line |
| D9 | Stop, SIGUSR1 (manual nudge) and SIGUSR2 (role re-check) handled within about 1 s |
| D10 | DHCP transmit: when, and never on a confirmed backup |
| D11 | Link-return poll (re-acquire at once when the carrier comes back) |

### Matrix

| | D1 | D2 | D3 | D4 | D5 | D6 | D7 | D8 | D9 | D10 | D11 |
|---|---|---|---|---|---|---|---|---|---|---|---|
| R1 | yes, tick | yes, tick | yes, tick | yes, tick **T** | yes, tick | yes, sleep | yes, tick | yes, tick | yes during the sleep; a RENEW exchange checks for a stop every second of its reply wait and probes the role before each attempt (up to the 5 s an `ifconfig` may take), a SIGUSR1 waits for the next sleep | RENEW at T1 counted from the REQUEST that obtained the lease, or at once after a promotion; not if demoted during the wait or the exchange **T** | n/a, bound |
| R2 | yes, tick | yes, tick | yes, tick | yes, tick **T** | yes, tick **T** | yes, sleep | yes, tick; not after the T2 deadline, which is checked before the tick **T**, but before the one REBIND owed when the loop woke past T2 on a valid lease | no, on purpose: the lease is not healthy; instead a REBIND progress line with the REQUEST and reply counts, at most every 15 minutes **T** | yes during the sleep; a REBIND exchange checks for a stop every second of its reply wait and probes the role before each attempt (up to the 5 s an `ifconfig` may take), a SIGUSR1 waits for the next sleep | REBIND each step until T2 on the lease clock (after an early renew or a backup spell: T2 - T1 from the early renew, never past a known expiry), at least one while the lease is valid, no REQUEST past a known expiry, and a reply wait that ends within 0.05 s of it, an exchange's retries included, while the role is not backup, also between the attempts of one exchange; an unreadable probe keeps the last known role **T** | n/a, bound |
| R3 | yes, tick | yes, tick and loop head | yes, loop head | yes, tick | yes, tick | yes, sleep | no, on purpose: backup (gated in the nudge) **T** | silent: no held lease | yes, sleep | never **T** | no, on purpose: a backup cannot act on it |
| R4 | yes, tick | yes, tick and loop head | yes, loop head | yes, tick | yes, tick | yes, sleep | gated in the nudge: needs a lease and master | silent unless a lease is held | yes, sleep | never | no, on purpose |
| R5 | yes, each acquire step | yes, loop head | yes, loop head **T** | backup egress before the acquire, default withdrawn after a failed one and before its wait **T** | no, on purpose: runs again once bound, see Q1 | yes, backoff sleep | n/a until bound; one forced nudge on BOUND | n/a | yes during backoff; not during a DORA exchange | DORA while master or role unknown (fail-safe), checked before every send **T**; an exchange ended by a stop or a demotion is no failure and starts no backoff **T** | yes **T** |
| R6 | yes, once | no | no | no | no | no | no | no | stop only | no | no |
| R7 | no, see Q2 | no | no | no | no | no | no | no | stop only | no | no |

### Open questions

Cells marked gap, or rows not yet checked end to end. Each is a question, not a known bug.

- **Q1 (R5, D5): answered, no change.** The follow watchdog does not run while unbound. A
  follow adopts the new lease at once (`FollowPolicy.on_changed_address`), so the keeper is
  bound and the watchdog runs in its tick. Only a lease lost after the follow fired and before
  the restart applied pauses it, and it resumes once the keeper is bound again; re-driving a
  follow to an address the keeper does not hold would not be wanted.
- **Q2 (R7, D1):** no heartbeat is written while the capture cannot open. The CARP hook demotes
  a node with a missing heartbeat (see the hook below) **T**; check what the status banner shows
  for a keeper that never wrote one, on a master.
- **Q3 (R2, D10):** REBIND runs from T1 and the lease is given up at T2, where RFC 2131 renews
  (unicast) from T1, rebinds (broadcast) from T2 and keeps the lease until it expires. An early
  RENEW after a promotion that fails also enters REBIND at once and gives the lease up T2 - T1
  later, before its real T2 (kept on purpose in 1.19.3, which moved only the usual path to
  T1 and T2 on the lease clock). RENEW is also broadcast (`dhcpclient.renew`, so the capture sees
  the reply), where RFC 2131 and dhclient unicast it to the server; a server that ignores a
  broadcast RENEW would never answer the keeper. See #128.
- **Q4 (R6):** the error backoff uses `_sleep_unless_stopped`, not `_wait_and_serve`, so SIGUSR1/SIGUSR2
  wait up to 10 s. Probably fine for a rare path; confirm it is intended.
- **Q5 (R1, R2, R5, D10): closed in 1.19.2.** A demotion in the middle of a DHCP exchange let
  the remaining attempts go out from the shared MAC. Every send now asks for the role first.
  Left as it is: a RELEASE sent when an ACK for another address is refused (the enforce
  policies) is not gated on the role.
- **Q6 (R1, R2): closed in 1.19.2.** A stop during RENEW or REBIND was logged and handled as an
  expired lease.

## CARP service-status hook

`src/etc/rc.carp_service_status.d/carpvipdhcp`: OPNsense asks it whether this node may hold the
CARP master role. Only keepers with "fail over on loss" (`demote=1` in `keeper.conf`) count; one
failed keeper makes the node ineligible. Tests: `tests/test_carp_status_hook.py`, under a POSIX
sh. **T** marks a verdict a test drives.

| Heartbeat of a `demote=1` keeper | Verdict | Why |
|---|---|---|
| No `keeper.conf`, or no `demote=1` keeper | eligible **T** | nothing to judge |
| Missing | demote **T** | the keeper never ran, or does not run |
| Older than 600 s (file mtime) | demote **T** | the keeper is stopped or hung; a working one leaves a few minutes at most |
| Empty or blank | demote **T** | damage from outside: the keeper writes it atomically |
| `MISMATCH` (enforce: the server handed another address) | demote, either role **T** | the line stays until an ACK is adopted or the node is a confirmed backup **T** |
| `cfgerr=1` | demote, either role **T** | no DHCP at all: a backup could not take the lease |
| `demote_now=1` | demote **T** | a master past its acquire grace (monotonic clock **T**) |
| `demote_now=0` | eligible **T** | bound master, backup, or a master inside its grace |
| `demote_ok` (daemon 1.14 to 1.19) | as `demote_now` **T** | upgrade window |
| Neither (daemon older than 1.14) | demote only for a master without a lease **T** | upgrade window |

OPNsense runs the hook only at boot, so today these verdicts do not move the role when the lease is
lost ([finding](net/os-carp-vip-dhcp/docs/findings.md#fail-over-on-loss-is-never-triggered)).

Open: whether a demoted node can flap back (backup, `demote_now=0`, eligible, preempt) needs two
nodes with `demote=1` on the bench; the banner and the status page still judge age by the epoch
in the file, not the mtime.

## Other components to give a matrix

Not filled yet. The same method applies.

- **Lease MAC rewrite (vmac egress):** rows are the ways the rewrite can end (demotion, CARP
  syshook, `rc.d stop`, `+POST_DEINSTALL`, keeper crash, option turned off, keeper disabled,
  downgrade); columns are "node removed", "marker cleaned", "status page correct", "read back".
- **Status banner (`CarpVipDhcpStatus.php`):** rows are heartbeat states (fresh, stale,
  missing, config error, backup, master, unknown role); columns are each banner reason and
  whether it may fire there.
- **Follow (`follow_update.php`):** rows are the steps (lock, VIP rewrite, gateway, alias,
  newwanip hooks, keeper restart); columns are "idempotent on re-drive", "logged",
  "lock held", "safe to interrupt".
