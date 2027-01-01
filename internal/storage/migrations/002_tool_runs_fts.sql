-- Search tool results only when their data classification is normal.
-- Sensitive results remain encrypted and are not indexed in plaintext.

CREATE VIRTUAL TABLE tool_runs_fts USING fts5(
    tool_name,
    result_text,
    content='tool_runs',
    content_rowid='rowid',
    tokenize='unicode61 remove_diacritics 2'
);

CREATE TRIGGER tool_runs_fts_insert AFTER INSERT ON tool_runs
WHEN NEW.classification = 'normal'
BEGIN
    INSERT INTO tool_runs_fts(rowid, tool_name, result_text)
        VALUES (NEW.rowid, NEW.tool_name, COALESCE(NEW.result_text, ''));
END;

CREATE TRIGGER tool_runs_fts_update AFTER UPDATE ON tool_runs
BEGIN
    INSERT INTO tool_runs_fts(tool_runs_fts, rowid, tool_name, result_text)
        SELECT 'delete', OLD.rowid, OLD.tool_name, COALESCE(OLD.result_text, '')
        WHERE OLD.classification = 'normal';
    INSERT INTO tool_runs_fts(rowid, tool_name, result_text)
        SELECT NEW.rowid, NEW.tool_name, COALESCE(NEW.result_text, '')
        WHERE NEW.classification = 'normal';
END;

CREATE TRIGGER tool_runs_fts_delete AFTER DELETE ON tool_runs
WHEN OLD.classification = 'normal'
BEGIN
    INSERT INTO tool_runs_fts(tool_runs_fts, rowid, tool_name, result_text)
        VALUES ('delete', OLD.rowid, OLD.tool_name, COALESCE(OLD.result_text, ''));
END;
