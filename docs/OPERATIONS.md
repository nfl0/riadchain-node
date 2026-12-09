# Verify and back up a private network

Each node holds a copy of chain data, but replication is not a backup. Keep at
least one verified copy on separate, normally disconnected storage. The backup
contains signed history and the bytes of all **active** FILE objects. It does
not contain signing seeds or guarantee recovery of the bytes of retired files.
Treat both the backup and the separately stored credentials as private.

## Create and check a backup

1. Keep a trusted copy of the full genesis pin outside the node and backup
   directories. For recovery planning, also record the full hash and height of
   an ordinary confirmed block separately. A height or filename alone is not a
   trust anchor.
2. Stop the node cleanly. Use the installed CLI for that node's version, with
   its actual configuration. Leave the other node alone unless its own
   maintenance is planned. Use a new directory on the backup disk; the command
   will not overwrite an existing destination.

   ```sh
   umask 077
   riadchain-cli --config "$NODE_CONFIG" backup "$NEW_BACKUP"
   riadchain-cli verify-backup --genesis "$TRUSTED_GENESIS" "$NEW_BACKUP"
   ```

3. Require a successful exit and `verified: true`. Record the verified
   `height`, `tip`, and `activeFiles` alongside the backup inventory. If
   both commands succeed, restart the original node and check `healthcheck`.
   Re-run verification periodically and after copying to a different disk.
   Compare the result with the independently recorded checkpoint: a valid
   backup can still be old. Keep the older verified copy until the replacement
   has been checked.

To require that the backup contains an independently recorded confirmed
block, provide both its height and full hash:

```sh
riadchain-cli verify-backup --genesis "$TRUSTED_GENESIS" \
  --confirmed-height "$TRUSTED_HEIGHT" --confirmed-hash "$TRUSTED_HASH" \
  "$BACKUP"
```

A successful check includes `checkedConfirmation` in the JSON report. This
also accepts a newer backup that contains the pinned block. Obtain the pin
from your trusted records, not from the backup you are checking.

If a backup refuses a pending proposal, do not remove pending state to force
it. Resolve the node's pending work through normal operation, stop cleanly and
try a new backup. RPC FILE uploads stay in staging until their CID is active
in signed history. On restart, the daemon finishes publishing any confirmed
staged bytes before checking the active archive. If verification fails, keep
the affected copy for diagnosis and verify another copy; do not overwrite good
state with it.

## Prepare for restore before you need it

Protect each machine's original `node.json`, `peer.seed` and
`producer.seed` separately from its data backup. Also retain the deployment
configuration and RPC token separately; these are not recreated by the
restore command. Test that you can access each copy without relying on the
original machine. Do not put any of these files in Git.

Fence the original identity before restoring it. In particular, disable
automatic restarts and ensure the old instance cannot sign or reconnect.
**Never run two copies of the same identity.** An offline restore drill may
use a temporary directory, but must not start a second daemon with live
credentials.

```sh
umask 077
riadchain-cli verify-backup --genesis "$TRUSTED_GENESIS" "$BACKUP"
riadchain-cli restore "$BACKUP" "$ORIGINAL_IDENTITY_DIR" "$UNUSED_RESTORE_DIR"
```

Verify the reported genesis and tip before changing any deployment paths.
For guarded storage, follow the pinned-volume requirements in
[native packaging](../packaging/README.md); do not swap in an unpinned mount.
After a planned cutover, verify the restored node's status and synchronization
before treating it as a healthy replica.

Use `restore-from-peer` only when recovering a fenced node from the surviving
peer's verified backup. It additionally requires the trusted donor's
`node.json` and the independently recorded ordinary confirmed block height
and full hash. See `riadchain-cli restore-from-peer --help` for the exact
options. It does not grant standalone production permission.
