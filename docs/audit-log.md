# Audit log

The server writes entries to `HSM_AUDIT_DIR` when a key is created, rotated, deleted or used, and when a namespace or a webhook changes. An entry and its checkpoint are on disk before the client gets an answer. If they can't be written, the request fails. Only checking a signature goes on without its entry.

## Changes

A change of a key, a namespace or a webhook has two entries:

1. Before the change, an entry of the type `authorization`, for example with the operation `authorize_rotate_key`. It says who changes what. If it can't be written, nothing changes.
2. After the change, an entry with the result, for example with the operation `rotate_key`. Its `metadata` has the `sequence` number of the first entry, which only the files show, not `GET /audit`. If the change made a new key, its `key_id` is that of the new key.

The server completes a change and logs the result even if the client closes the connection or gets a timeout. When the server is told to stop, it first completes the changes that it has begun.

An `authorization` entry without a result means that

- the change is still under way,
- the server was killed or crashed in between, or
- it could not write to the log. If it had made the change, its output has an error that says so, with the ID of a new key.

In the second case, look at the keys to see whether the change was made. The entry doesn't have the ID of a new key, so look for a key that the log doesn't name. This lists the entries without a result:

```bash
cat $(ls -rv audit.log*) | jq -cnR 'reduce (inputs | fromjson?) as $e ({};
  if $e.event_type == "authorization" then .["\($e.sequence)"] = $e
  else del(.["\($e.metadata.authorization?)"]) end) | .[]'
```

## Files

| File | Content |
|---|---|
| `audit.log` | The latest entries, one line of JSON each |
| `audit.log.1` to `audit.log.10` | Older entries. `audit.log.10` has the oldest |
| `checkpoint.json` | The number of entries logged so far, and one hash over all of them |

When `audit.log` reaches 100 MB, which is about 260,000 entries, the server renames it and begins a new one. It keeps ten old files. When there is one more, it deletes the oldest. To keep entries longer, copy the files to another place before that. Don't move or delete them yourself: the server does not start if one is missing.

`GET /audit` searches the latest 100,000 entries and returns those of the client's own namespace: the 100 oldest, or as many as `limit` says. With `order=desc`, it returns the newest instead, and the newest of them first. Older entries, and the entries of all namespaces together, are only in the files.

## What the server checks when it starts

It reads the whole log, which takes about ten seconds of CPU time when all files are full. Until then, it answers no request. The startup probe in [`statefulset.yaml`](../deploy/kubernetes/statefulset.yaml) allows five minutes for it.

It does not start if

- an entry was changed, removed, added or moved,
- a file is missing, also when it is `checkpoint.json`, or
- the checkpoint was written without the key of this server.

The server derives this key from the master key, so it has one only if `HSM_DATA_DIR` is set. Without a key, anyone who can write to the directory can change the log and replace the checkpoint with one that matches.

Two things are allowed, because they happen when the server is stopped in the middle of a write: an incomplete entry at the end, and one entry that the checkpoint does not cover yet. An incomplete entry does not count, and the next one takes its place. No client got an answer for it. The server writes a warning to its output in both cases.

The server can't refuse a log if someone

- added one entry at the end. This looks like the second case above, with the same warning.
- put back an older copy of the whole directory, or emptied it. To find this, compare the number of entries, which the server writes to its output when it starts.

To find every change, send the entries to a system that people with access to the disk can't change.

## When the server refuses to start

The error names the directory and what is wrong, for example `Hash chain verification failed at sequence 4`. Two errors are expected after a change that you made yourself:

- `the checkpoint was written without the key that protects it`: the log is from before you set `HSM_DATA_DIR`, or from a version of the server that did not use a key.
- `checkpoint integrity tag mismatch`: the master key is a new one, or you removed `HSM_DATA_DIR`.

The log is then as good as before, but this server can't continue it. Steps 1 and 2 are enough.

Otherwise the server can't tell whether somebody changed the log or the disk damaged it, so treat it as an incident.

1. Leave the directory as it is. It is evidence.
2. Set `HSM_AUDIT_DIR` to a new directory and start the server. It begins a new log there. Keys are not affected.
3. Compare the old log with your copy of it.

## Copies

Take a snapshot of the volume, or copy the directory while the server is stopped. If entries are logged while you copy, the log and the checkpoint in the copy may not match.
