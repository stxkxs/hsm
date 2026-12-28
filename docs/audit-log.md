# Audit log

The server writes an entry to `HSM_AUDIT_DIR` when a key is created, rotated, deleted or used, and when a namespace or a webhook changes. The entry and its checkpoint are on disk before the client gets an answer. If they can't be written, the request fails. Only checking a signature goes on without its entry.

## Files

| File | Content |
|---|---|
| `audit.log` | The latest entries, one line of JSON each |
| `audit.log.1` to `audit.log.10` | Older entries. `audit.log.10` has the oldest |
| `checkpoint.json` | The number of entries logged so far, and one hash over all of them |

When `audit.log` reaches 100 MB, which is about 260,000 entries, the server renames it and begins a new one. It keeps ten old files. When there is one more, it deletes the oldest. To keep entries longer, copy the files to another place before that. Don't move or delete them yourself: the server does not start if one is missing.

`GET /audit` searches the latest 100,000 entries and returns those of the client's own namespace. Older entries, and the entries of all namespaces together, are only in the files.

## What the server checks when it starts

It reads the whole log, which takes about ten seconds when all files are full. It does not start if

- an entry was changed, removed, added or moved, or
- a file is missing, also when it is `checkpoint.json`.

Two things are allowed, because they happen when the server is stopped in the middle of a write: an incomplete entry at the end, and one entry that the checkpoint does not cover yet. An incomplete entry does not count, and the next one takes its place. No client got an answer for it.

The server can't notice that

- someone added one entry at the end,
- someone replaced the log and the checkpoint with others that match, or
- someone put back an older copy of the whole directory.

To find these too, send the entries to a system that people with access to the disk can't change.

## When the server refuses to start

The error names the directory and what is wrong, for example `Hash chain verification failed at sequence 4`. The server can't tell whether somebody changed the log or the disk damaged it, so treat it as an incident.

1. Leave the directory as it is. It is evidence.
2. Set `HSM_AUDIT_DIR` to a new directory and start the server. It begins a new log there. Keys are not affected.
3. Compare the old log with your copy of it.

## Copies

Take a snapshot of the volume, or copy the directory while the server is stopped. If entries are logged while you copy, the log and the checkpoint in the copy may not match.
