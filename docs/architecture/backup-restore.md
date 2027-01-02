# System backup and recovery

## Current scope

The first backup command creates one ZIP containing:

- A standalone SQLite snapshot produced with `VACUUM INTO`, so committed WAL content is included in a consistent database image.
- Every attachment blob referenced by the attachment records in that database snapshot.
- A manifest with the format version, schema version, creation time, byte counts and SHA-256 checksums for each included file.

The database is copied as a whole. This preserves interaction history, memories, documents, tasks, policies, audit records, approval state and encrypted credential values, not only the Markdown content that appears in a document export.

Attachment files are copied in their stored representation. Sensitive and secret attachment blobs therefore remain encrypted exactly as stored. Sensitive/secret database payloads remain encrypted in the SQLite snapshot. Normal-classified data is not additionally encrypted by the backup format; treat the ZIP as private personal data.

The archive deliberately does **not** contain the local master key, API bearer token, runtime configuration, Telegram bot configuration, PicoClaw configuration, logs or external MCP server data. Back up the master-key file separately and securely. Without the matching key, encrypted records and credential values in a restored database cannot be decrypted. Keep a secure copy of the key outside the backup archive.

## Create a backup

Stop is not required for normal application writes: SQLite creates a consistent database snapshot, then the backup copies the attachment blobs referenced by that snapshot. If an attachment disappears while its blob is being copied, the operation fails instead of publishing a partial archive.

Create a backup with the configured database and attachment locations:

```sh
go run ./cmd/pico-personal backup create \
  --output "$HOME/Backups/pico-personal-$(date +%F-%H%M%S).zip"
```

Override either storage location when needed:

```sh
go run ./cmd/pico-personal backup create \
  --db /path/to/personal.db \
  --attachments /path/to/attachments \
  --output /path/to/backups/personal.zip
```

The output file is created with owner-only permissions (`0600`). A new output directory is created with owner-only permissions (`0700`). Existing output files are never overwritten. The output cannot be placed inside the attachment storage directory.

The backup command requires an initialized, file-backed database. It does not run migrations or modify application records. An in-memory database is not eligible for system backup.

## Integrity and recovery status

This first increment creates the archive and stores checksums in its manifest. It does not yet provide an offline `backup verify` command or a system restore command. Do not treat successful creation alone as a complete disaster-recovery test.

The next increments add standalone ZIP/manifest/checksum/database integrity verification, followed by restore into new empty destinations only. Restore must validate the entire archive before publishing either destination and must never overwrite an existing database or attachment directory.
