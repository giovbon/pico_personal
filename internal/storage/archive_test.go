package storage

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/giovbon/pico_personal/internal/security"
)

func unzipMarkdownArchive(t *testing.T, data []byte) map[string][]byte {
	t.Helper()
	reader, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatalf("zip.NewReader() error = %v", err)
	}
	files := make(map[string][]byte, len(reader.File))
	for _, file := range reader.File {
		rc, err := file.Open()
		if err != nil {
			t.Fatalf("open ZIP entry %q: %v", file.Name, err)
		}
		content, readErr := io.ReadAll(rc)
		closeErr := rc.Close()
		if readErr != nil {
			t.Fatalf("read ZIP entry %q: %v", file.Name, readErr)
		}
		if closeErr != nil {
			t.Fatalf("close ZIP entry %q: %v", file.Name, closeErr)
		}
		files[file.Name] = content
	}
	return files
}

func TestMarkdownArchiveRoundTripAndSensitiveOptIn(t *testing.T) {
	ctx := context.Background()
	sourceDB, sourceKey, sourceRoot := openContentTestDB(t)
	sourceStore, err := NewAttachmentStore(sourceDB, sourceRoot+"/archive-source")
	if err != nil {
		t.Fatalf("NewAttachmentStore(source) error = %v", err)
	}
	records := []DocumentInput{
		{ID: "archive-normal", Title: "Normal note", Folder: "projects", Content: "Portable Markdown content."},
		{ID: "archive-sensitive", Title: "Sensitive note", Folder: "private", Content: "Sensitive plaintext marker.", Classification: "sensitive"},
		{ID: "archive-secret", Title: "Secret note", Content: "Secret plaintext marker.", Classification: "secret"},
	}
	for _, input := range records {
		if _, err := sourceDB.CreateDocument(ctx, input, sourceKey); err != nil {
			t.Fatalf("CreateDocument(%s) error = %v", input.ID, err)
		}
	}
	attachments := []AttachmentInput{
		{ID: "archive-normal-attachment", DocumentID: "archive-normal", FileName: "report.pdf", MediaType: "application/pdf", Content: []byte("normal attachment")},
		{ID: "archive-sensitive-attachment", DocumentID: "archive-sensitive", FileName: "private.pdf", MediaType: "application/pdf", Content: []byte("Sensitive attachment marker."), Classification: "sensitive"},
		{ID: "archive-secret-attachment", DocumentID: "archive-secret", FileName: "secret.pdf", MediaType: "application/pdf", Content: []byte("Secret attachment marker."), Classification: "secret"},
	}
	for _, input := range attachments {
		if _, err := sourceStore.Save(ctx, input, sourceKey); err != nil {
			t.Fatalf("AttachmentStore.Save(%s) error = %v", input.ID, err)
		}
	}

	var normalArchive bytes.Buffer
	normalSummary, err := sourceStore.WriteMarkdownArchive(ctx, &normalArchive, ArchiveExportOptions{}, nil)
	if err != nil {
		t.Fatalf("WriteMarkdownArchive(normal) error = %v", err)
	}
	if normalSummary.Documents != 1 || normalSummary.Attachments != 1 {
		t.Fatalf("normal export summary = %+v, want one document and attachment", normalSummary)
	}
	normalFiles := unzipMarkdownArchive(t, normalArchive.Bytes())
	for _, content := range normalFiles {
		if strings.Contains(string(content), "Sensitive plaintext marker") ||
			strings.Contains(string(content), "Secret plaintext marker") ||
			strings.Contains(string(content), "Sensitive attachment marker") ||
			strings.Contains(string(content), "Secret attachment marker") {
			t.Fatal("default archive leaked sensitive or secret content")
		}
	}
	var manifest ArchiveManifest
	if err := json.Unmarshal(normalFiles[markdownArchiveManifest], &manifest); err != nil {
		t.Fatalf("decode normal export manifest: %v", err)
	}
	if len(manifest.Documents) != 1 || manifest.Documents[0].ID != "archive-normal" {
		t.Fatalf("normal export manifest documents = %+v", manifest.Documents)
	}

	targetDB, targetKey, targetRoot := openContentTestDB(t)
	targetStore, err := NewAttachmentStore(targetDB, targetRoot+"/archive-target")
	if err != nil {
		t.Fatalf("NewAttachmentStore(target) error = %v", err)
	}
	imported, err := targetStore.ImportMarkdownArchive(ctx, normalArchive.Bytes(), ArchiveImportOptions{}, nil)
	if err != nil {
		t.Fatalf("ImportMarkdownArchive(normal) error = %v", err)
	}
	if imported.Documents != 1 || imported.Attachments != 1 {
		t.Fatalf("normal import summary = %+v", imported)
	}
	roundTrip, err := targetDB.GetDocument(ctx, "archive-normal", targetKey)
	if err != nil || roundTrip.Content != "Portable Markdown content." || roundTrip.Folder != "projects" {
		t.Fatalf("normal document round trip = %+v, error = %v", roundTrip, err)
	}
	roundTripAttachment, err := targetStore.Get(ctx, "archive-normal-attachment", targetKey)
	if err != nil || string(roundTripAttachment.Content) != "normal attachment" || roundTripAttachment.FileName != "report.pdf" {
		t.Fatalf("normal attachment round trip = %+v, error = %v", roundTripAttachment, err)
	}
	if _, err := targetStore.ImportMarkdownArchive(ctx, normalArchive.Bytes(), ArchiveImportOptions{}, nil); !errors.Is(err, ErrArchiveConflict) {
		t.Fatalf("second import error = %v, want ErrArchiveConflict", err)
	}

	var fullArchive bytes.Buffer
	fullSummary, err := sourceStore.WriteMarkdownArchive(ctx, &fullArchive, ArchiveExportOptions{IncludeSensitive: true}, sourceKey)
	if err != nil {
		t.Fatalf("WriteMarkdownArchive(sensitive opt-in) error = %v", err)
	}
	if fullSummary.Documents != 2 || fullSummary.Attachments != 2 || fullSummary.SensitiveIncluded != 2 {
		t.Fatalf("sensitive export summary = %+v", fullSummary)
	}
	fullFiles := unzipMarkdownArchive(t, fullArchive.Bytes())
	allContents := ""
	for _, content := range fullFiles {
		allContents += string(content)
	}
	if !strings.Contains(allContents, "Sensitive plaintext marker") ||
		!strings.Contains(allContents, "Sensitive attachment marker") {
		t.Fatal("explicit sensitive export omitted the requested sensitive content")
	}
	if strings.Contains(allContents, "Secret plaintext marker") || strings.Contains(allContents, "Secret attachment marker") {
		t.Fatal("secret content must never be exported")
	}

	privateDB, privateKey, privateRoot := openContentTestDB(t)
	privateStore, err := NewAttachmentStore(privateDB, privateRoot+"/archive-private-target")
	if err != nil {
		t.Fatalf("NewAttachmentStore(private) error = %v", err)
	}
	if _, err := privateStore.ImportMarkdownArchive(ctx, fullArchive.Bytes(), ArchiveImportOptions{}, privateKey); !errors.Is(err, ErrArchiveSensitiveRequiresKey) {
		t.Fatalf("sensitive import without opt-in error = %v, want ErrArchiveSensitiveRequiresKey", err)
	}
	privateImported, err := privateStore.ImportMarkdownArchive(ctx, fullArchive.Bytes(), ArchiveImportOptions{IncludeSensitive: true}, privateKey)
	if err != nil {
		t.Fatalf("ImportMarkdownArchive(sensitive) error = %v", err)
	}
	if privateImported.Documents != 2 || privateImported.Attachments != 2 {
		t.Fatalf("sensitive import summary = %+v", privateImported)
	}
	privateDocument, err := privateDB.GetDocument(ctx, "archive-sensitive", privateKey)
	if err != nil || !strings.Contains(privateDocument.Content, "Sensitive plaintext marker") {
		t.Fatalf("sensitive document import = %+v, error = %v", privateDocument, err)
	}
	var plainContent sql.NullString
	if err := privateDB.sql.QueryRowContext(ctx,
		"SELECT content FROM documents WHERE id='archive-sensitive'").Scan(&plainContent); err != nil {
		t.Fatalf("read sensitive imported document column: %v", err)
	}
	if plainContent.Valid {
		t.Fatal("sensitive document was imported into SQLite as plaintext")
	}
	privateAttachment, err := privateStore.Get(ctx, "archive-sensitive-attachment", privateKey)
	if err != nil || string(privateAttachment.Content) != "Sensitive attachment marker." {
		t.Fatalf("sensitive attachment import = %+v, error = %v", privateAttachment, err)
	}
}

func TestMarkdownArchiveRejectsPathTraversalAndBadChecksum(t *testing.T) {
	ctx := context.Background()
	db, keyring, root := openContentTestDB(t)
	store, err := NewAttachmentStore(db, root+"/archive-validation")
	if err != nil {
		t.Fatalf("NewAttachmentStore() error = %v", err)
	}

	var unsafe bytes.Buffer
	zw := zip.NewWriter(&unsafe)
	manifest := ArchiveManifest{
		Format: markdownArchiveFormat, Version: markdownArchiveVersion,
		Documents: []ArchiveDocument{{
			ID: "unsafe", Title: "Unsafe", Classification: "normal",
			ContentPath: "../outside.md", ContentSHA256: archiveSHA256([]byte("unsafe")),
		}},
	}
	manifestBytes, _ := json.Marshal(manifest)
	mf, _ := zw.Create(markdownArchiveManifest)
	_, _ = mf.Write(manifestBytes)
	evil, _ := zw.Create("../outside.md")
	_, _ = evil.Write([]byte("unsafe"))
	_ = zw.Close()
	if _, err := store.ImportMarkdownArchive(ctx, unsafe.Bytes(), ArchiveImportOptions{}, keyring); err == nil {
		t.Fatal("archive path traversal was accepted")
	}

	var badChecksum bytes.Buffer
	zw = zip.NewWriter(&badChecksum)
	manifest = ArchiveManifest{
		Format: markdownArchiveFormat, Version: markdownArchiveVersion,
		Documents: []ArchiveDocument{{
			ID: "bad-checksum", Title: "Bad checksum", Classification: "normal",
			ContentPath: "documents/bad.md", ContentSHA256: strings.Repeat("0", 64),
		}},
	}
	manifestBytes, _ = json.Marshal(manifest)
	mf, _ = zw.Create(markdownArchiveManifest)
	_, _ = mf.Write(manifestBytes)
	body, _ := zw.Create("documents/bad.md")
	_, _ = body.Write([]byte("actual content"))
	_ = zw.Close()
	if _, err := store.ImportMarkdownArchive(ctx, badChecksum.Bytes(), ArchiveImportOptions{}, keyring); err == nil {
		t.Fatal("archive with incorrect SHA-256 was accepted")
	}
	var count int
	if err := db.sql.QueryRowContext(ctx, "SELECT COUNT(*) FROM documents WHERE id='bad-checksum'").Scan(&count); err != nil {
		t.Fatalf("check failed import left no documents: %v", err)
	}
	if count != 0 {
		t.Fatal("invalid archive partially imported a document")
	}
}
