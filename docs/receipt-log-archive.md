# Retiring a full receipt log

The receipt log cannot be opened above 1 GiB (`MAX_LOG_BYTES`), and every log file starts from the same blank first page. `stack-receipt-archive` (`crates/stack-receipt`) retires a log into an archive and links the files, so a lender can keep the records its retention rule requires. Decisions behind it, 2026-12-13: handover notes beside the files, kernel stopped while it runs, an operator command plus a size warning.

## Use

Stop the kernel first. The tool takes the log's lock, so a running kernel makes it refuse and change nothing.

```text
stack-receipt-archive status --log receipts.log
stack-receipt-archive retire --log receipts.log --archive ARCHIVE_DIR --kernel-id ID --key-file keys.txt
stack-receipt-archive check  --archive ARCHIVE_DIR --kernel-id ID --key-file keys.txt --expect-last-note HEX
```

The key file holds the kernel's receipt public keys (64 hex characters per line). The archive directory must already exist. Exit codes: 0 fine, 1 a failure or finding, 2 bad arguments, 3 `status` at or past 70% of the cap.

`retire` verifies the live log (chain and every signature), copies it to `segment-NNNNNN.log`, checks the copy byte for byte, writes `segment-NNNNNN.note`, syncs the directory and only then removes the live file. It never overwrites a segment. If a run stops after writing the note but before removing the live file, running it again removes the live file and returns the same note.

## What a note holds

Segment number, kernel id, record count, last sequence, head hash, file length and SHA-256, the previous note's hash, the retirement time the tool read from the system clock, and the note's own hash. Notes hold no personal data.

## What it proves

- No archived segment was altered, swapped, reordered or removed from the middle (`check` finds it).
- Each segment's records verify under the kernel's receipt keys and end where the note says.

## What it does not prove

- **The notes are not signed.** The tool holds no signing key, on purpose. Someone who can rewrite the whole archive can rebuild a consistent chain.
- **Removing the newest segments is not detected** unless the operator publishes the last note hash somewhere the log's writer cannot rewrite, and passes it as `--expect-last-note`. The tool prints that hash on every `retire` and `check`.
- **The gap between segments** is covered only by the kernel having been stopped (the lock was free). That is not a cryptographic proof.
- **Offline only.** The kernel does not rotate itself. The log reaches the cap if nobody runs `status` and acts on it.
- **Only the receipt log.** The one-time-use store and the replay store are not touched and have no equivalent tool.
- **Storage.** The tool does not choose where the archive lives. Your retention decision requires write-once or separately controlled storage, and the lender provides it.
- **The time in a note** is the machine's clock when it ran.
