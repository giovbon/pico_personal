-- Searchable attachment metadata. Sensitive/secret metadata stays encrypted
-- and is deliberately excluded from the plaintext FTS index.
CREATE VIRTUAL TABLE attachments_fts USING fts5(
    original_name,
    media_type,
    content='attachments',
    content_rowid='rowid',
    tokenize='unicode61 remove_diacritics 2'
);

INSERT INTO attachments_fts(rowid, original_name, media_type)
SELECT rowid, COALESCE(original_name, ''), COALESCE(media_type, '')
FROM attachments
WHERE classification = 'normal';

CREATE TRIGGER attachments_fts_insert AFTER INSERT ON attachments
WHEN NEW.classification = 'normal'
BEGIN
    INSERT INTO attachments_fts(rowid, original_name, media_type)
    VALUES (NEW.rowid, COALESCE(NEW.original_name, ''), COALESCE(NEW.media_type, ''));
END;

CREATE TRIGGER attachments_fts_update AFTER UPDATE ON attachments
BEGIN
    INSERT INTO attachments_fts(attachments_fts, rowid, original_name, media_type)
        SELECT 'delete', OLD.rowid, COALESCE(OLD.original_name, ''), COALESCE(OLD.media_type, '')
        WHERE OLD.classification = 'normal';
    INSERT INTO attachments_fts(rowid, original_name, media_type)
        SELECT NEW.rowid, COALESCE(NEW.original_name, ''), COALESCE(NEW.media_type, '')
        WHERE NEW.classification = 'normal';
END;

CREATE TRIGGER attachments_fts_delete AFTER DELETE ON attachments
WHEN OLD.classification = 'normal'
BEGIN
    INSERT INTO attachments_fts(attachments_fts, rowid, original_name, media_type)
    VALUES ('delete', OLD.rowid, COALESCE(OLD.original_name, ''), COALESCE(OLD.media_type, ''));
END;
