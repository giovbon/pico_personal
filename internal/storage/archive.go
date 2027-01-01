package storage

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strings"
	"time"

	"github.com/giovbon/pico_personal/internal/security"
)

const (
	markdownArchiveFormat = "pico-personal-markdown-archive"
	markdownArchiveVersion = 1
	markdownArchiveManifest = "manifest.json"
	maxMarkdownArchiveInput = 256 << 20
	maxMarkdownArchiveEntry = 256 << 20
	maxMarkdownArchiveTotal = 1 << 30
	maxMarkdownArchiveFiles = 10000
	maxMarkdownManifestSize = 8 << 20
)

var (
	ErrArchiveConflict = errors.New("archive contains an identifier that already exists")
	ErrArchiveSensitiveRequiresKey = errors.New("including sensitive archive data requires the local encryption key")
)

type ArchiveExportOptions struct {
	IncludeSensitive bool
}

type ArchiveImportOptions struct {
	IncludeSensitive bool
}

type ArchiveManifest struct {
	Format string
	Version int
	ExportedAt time.Time
	Documents []ArchiveDocument
	Attachments []ArchiveAttachment
}

type ArchiveDocument struct {
	ID string
	Title string
	Folder string
	Classification string
	AgentAccess string
	SourceToolRunID string
	ContentPath string
	ContentSHA256 string
}

type ArchiveAttachment struct {
	ID string
	DocumentID string
	FileName string
	MediaType string
	Classification string
	AgentAccess string
	Path string
	SHA256 string
	SizeBytes int64
}

type ArchiveSummary struct {
	Documents int
	Attachments int
	Bytes int64
	SensitiveIncluded int
}

type ArchiveImportSummary struct {
	Documents int
	Attachments int
	Bytes int64
}

type archivePayload struct {
	manifest ArchiveManifest
	files map[string][]byte
}

func archiveIDToken(id string) string {
	sum := sha256.Sum256([]byte(id))
	return hex.EncodeToString(sum[:16])
}

func safeArchiveFileName(value string) string {
	value = path.Base(strings.ReplaceAll(strings.TrimSpace(value), "\\", "/"))
	var builder strings.Builder
	for _, r := range value {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9',
			r == '.', r == '-', r == '_':
			builder.WriteRune(r)
		default:
			builder.WriteByte('_')
		}
	}
	result := strings.Trim(builder.String(), "._")
	if result == "" {
		return "attachment"
	}
	if len(result) > 120 {
		result = result[:120]
	}
	return result
}

func archiveSHA256(content []byte) string {
	sum := sha256.Sum256(content)
	return hex.EncodeToString(sum[:])
}

func writeArchiveFile(writer *zip.Writer, name string, content []byte) error {
	header := &zip.FileHeader{
		Name: name,
		Method: zip.Deflate,
	}
	header.SetMode(0o600)
	header.Modified = time.Now().UTC()
	entry, err := writer.CreateHeader(header)
	if err != nil {
		return fmt.Errorf("create ZIP entry %q: %w", name, err)
	}
	if _, err := entry.Write(content); err != nil {
		return fmt.Errorf("write ZIP entry %q: %w", name, err)
	}
	return nil
}

// WriteMarkdownArchive writes a versioned ZIP containing Markdown documents,
// linked attachments and a manifest. Secret records are never exported;
// sensitive records require IncludeSensitive and the local encryption key.
func (store *AttachmentStore) WriteMarkdownArchive(ctx context.Context, destination io.Writer, options ArchiveExportOptions, keyring *security.Keyring) (ArchiveSummary, error) {
	if store == nil || store.db == nil || store.db.sql == nil {
		return ArchiveSummary{}, errors.New("attachment store is not initialized")
	}
	if destination == nil {
		return ArchiveSummary{}, errors.New("archive destination is required")
	}
	if options.IncludeSensitive && keyring == nil {
		return ArchiveSummary{}, ErrArchiveSensitiveRequiresKey
	}

	classificationClause := "classification = 'normal'"
	if options.IncludeSensitive {
		classificationClause = "classification IN ('normal','sensitive')"
	}
	docRows, err := store.db.sql.QueryContext(ctx,
		"SELECT "+documentColumns+" FROM documents WHERE deleted_at IS NULL AND "+classificationClause+" ORDER BY folder,title,id")
	if err != nil {
		return ArchiveSummary{}, fmt.Errorf("query archive documents: %w", err)
	}

	zipWriter := zip.NewWriter(destination)
	manifest := ArchiveManifest{
		Format: markdownArchiveFormat,
		Version: markdownArchiveVersion,
		ExportedAt: time.Now().UTC(),
		Documents: make([]ArchiveDocument, 0),
		Attachments: make([]ArchiveAttachment, 0),
	}
	exportedDocumentIDs := make(map[string]struct{})
	summary := ArchiveSummary{}
	var exportErr error
	for docRows.Next() {
		if err := ctx.Err(); err != nil {
			exportErr = err
			break
		}
		record, scanErr := scanDocumentContent(docRows, keyring)
		if scanErr != nil {
			exportErr = fmt.Errorf("read archive document: %w", scanErr)
			break
		}
		if record.Classification == "secret" {
			continue
		}
		archivePath := "documents/" + archiveIDToken(record.ID) + ".md"
		content := []byte(record.Content)
		if err := writeArchiveFile(zipWriter, archivePath, content); err != nil {
			exportErr = err
			break
		}
		manifest.Documents = append(manifest.Documents, ArchiveDocument{
			ID: record.ID, Title: record.Title, Folder: record.Folder,
			Classification: record.Classification, AgentAccess: record.AgentAccess,
			SourceToolRunID: record.SourceToolRunID, ContentPath: archivePath,
			ContentSHA256: archiveSHA256(content),
		})
		exportedDocumentIDs[record.ID] = struct{}{}
		summary.Documents++
		summary.Bytes += int64(len(content))
		if record.Classification == "sensitive" {
			summary.SensitiveIncluded++
		}
	}
	if exportErr == nil {
		exportErr = docRows.Err()
	}
	closeErr := docRows.Close()
	if exportErr != nil {
		_ = zipWriter.Close()
		return ArchiveSummary{}, fmt.Errorf("export documents: %w", exportErr)
	}
	if closeErr != nil {
		_ = zipWriter.Close()
		return ArchiveSummary{}, fmt.Errorf("close archive document query: %w", closeErr)
	}

	attachmentRows, err := store.db.sql.QueryContext(ctx,
		"SELECT id FROM attachments WHERE "+classificationClause+" ORDER BY id")
	if err != nil {
		_ = zipWriter.Close()
		return ArchiveSummary{}, fmt.Errorf("query archive attachments: %w", err)
	}
	attachmentIDs := make([]string, 0)
	for attachmentRows.Next() {
		var id string
		if err := attachmentRows.Scan(&id); err != nil {
			exportErr = fmt.Errorf("read archive attachment ID: %w", err)
			break
		}
		attachmentIDs = append(attachmentIDs, id)
	}
	if exportErr == nil {
		exportErr = attachmentRows.Err()
	}
	closeErr = attachmentRows.Close()
	if exportErr != nil {
		_ = zipWriter.Close()
		return ArchiveSummary{}, exportErr
	}
	if closeErr != nil {
		_ = zipWriter.Close()
		return ArchiveSummary{}, fmt.Errorf("close archive attachment query: %w", closeErr)
	}

	for _, id := range attachmentIDs {
		if err := ctx.Err(); err != nil {
			_ = zipWriter.Close()
			return ArchiveSummary{}, err
		}
		record, err := store.Get(ctx, id, keyring)
		if err != nil {
			_ = zipWriter.Close()
			return ArchiveSummary{}, fmt.Errorf("read archive attachment %q: %w", id, err)
		}
		if record.DocumentID != "" {
			if _, exists := exportedDocumentIDs[record.DocumentID]; !exists {
				continue
			}
		}
		archivePath := "attachments/" + archiveIDToken(record.ID) + "_" + safeArchiveFileName(record.FileName)
		if err := writeArchiveFile(zipWriter, archivePath, record.Content); err != nil {
			_ = zipWriter.Close()
			return ArchiveSummary{}, err
		}
		manifest.Attachments = append(manifest.Attachments, ArchiveAttachment{
			ID: record.ID, DocumentID: record.DocumentID, FileName: record.FileName,
			MediaType: record.MediaType, Classification: record.Classification,
			AgentAccess: record.AgentAccess, Path: archivePath,
			SHA256: record.SHA256, SizeBytes: record.SizeBytes,
		})
		summary.Attachments++
		summary.Bytes += int64(len(record.Content))
		if record.Classification == "sensitive" {
			summary.SensitiveIncluded++
		}
	}
	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		_ = zipWriter.Close()
		return ArchiveSummary{}, fmt.Errorf("encode archive manifest: %w", err)
	}
	if err := writeArchiveFile(zipWriter, markdownArchiveManifest, manifestBytes); err != nil {
		_ = zipWriter.Close()
		return ArchiveSummary{}, err
	}
	if err := zipWriter.Close(); err != nil {
		return ArchiveSummary{}, fmt.Errorf("finalize Markdown archive: %w", err)
	}
	summary.Bytes += int64(len(manifestBytes))
	return summary, nil
}

func validateArchiveFolder(folder string) error {
	if strings.TrimSpace(folder) == "" {
		return nil
	}
	if strings.ContainsRune(folder, 0) || strings.Contains(folder, "\\") || path.IsAbs(folder) {
		return errors.New("archive document folder must be a relative logical path")
	}
	clean := path.Clean(folder)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || clean != folder {
		return errors.New("archive document folder contains an unsafe path")
	}
	return nil
}

func validateArchivePath(name string) error {
	if name == "" || strings.ContainsRune(name, 0) || strings.Contains(name, "\\") || path.IsAbs(name) {
		return fmt.Errorf("invalid archive path %q", name)
	}
	clean := path.Clean(name)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || clean != name {
		return fmt.Errorf("unsafe archive path %q", name)
	}
	return nil
}

func readArchiveFile(file *zip.File, maxSize int64) ([]byte, error) {
	if file.UncompressedSize64 > uint64(maxSize) {
		return nil, fmt.Errorf("archive entry %q exceeds size limit", file.Name)
	}
	reader, err := file.Open()
	if err != nil {
		return nil, fmt.Errorf("open archive entry %q: %w", file.Name, err)
	}
	content, readErr := io.ReadAll(io.LimitReader(reader, maxSize+1))
	closeErr := reader.Close()
	if readErr != nil {
		return nil, fmt.Errorf("read archive entry %q: %w", file.Name, readErr)
	}
	if closeErr != nil {
		return nil, fmt.Errorf("close archive entry %q: %w", file.Name, closeErr)
	}
	if int64(len(content)) > maxSize || uint64(len(content)) != file.UncompressedSize64 {
		return nil, fmt.Errorf("archive entry %q has an invalid uncompressed size", file.Name)
	}
	return content, nil
}

func (store *AttachmentStore) parseMarkdownArchive(data []byte, options ArchiveImportOptions, keyring *security.Keyring) (archivePayload, error) {
	if len(data) == 0 || len(data) > maxMarkdownArchiveInput {
		return archivePayload{}, fmt.Errorf("archive size must be between 1 byte and %d bytes", maxMarkdownArchiveInput)
	}
	reader, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return archivePayload{}, fmt.Errorf("open Markdown archive: %w", err)
	}
	if len(reader.File) == 0 || len(reader.File) > maxMarkdownArchiveFiles {
		return archivePayload{}, errors.New("archive contains an invalid number of entries")
	}
	fileMap := make(map[string]*zip.File, len(reader.File))
	var totalUncompressed uint64
	var manifestFile *zip.File
	for _, file := range reader.File {
		if err := validateArchivePath(file.Name); err != nil {
			return archivePayload{}, err
		}
		if file.FileInfo().IsDir() || file.Mode()&os.ModeSymlink != 0 {
			return archivePayload{}, fmt.Errorf("archive entry %q is not a regular file", file.Name)
		}
		if _, exists := fileMap[file.Name]; exists {
			return archivePayload{}, fmt.Errorf("archive contains duplicate path %q", file.Name)
		}
		if file.UncompressedSize64 > maxMarkdownArchiveEntry {
			return archivePayload{}, fmt.Errorf("archive entry %q exceeds the per-file limit", file.Name)
		}
		totalUncompressed += file.UncompressedSize64
		if totalUncompressed > maxMarkdownArchiveTotal {
			return archivePayload{}, errors.New("archive exceeds the total uncompressed size limit")
		}
		fileMap[file.Name] = file
		if file.Name == markdownArchiveManifest {
			manifestFile = file
		}
	}
	if manifestFile == nil {
		return archivePayload{}, errors.New("archive manifest is missing")
	}
	manifestBytes, err := readArchiveFile(manifestFile, maxMarkdownManifestSize)
	if err != nil {
		return archivePayload{}, err
	}
	var manifest ArchiveManifest
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil {
		return archivePayload{}, fmt.Errorf("decode archive manifest: %w", err)
	}
	if manifest.Format != markdownArchiveFormat || manifest.Version != markdownArchiveVersion {
		return archivePayload{}, errors.New("unsupported Markdown archive format or version")
	}
	if len(manifest.Documents)+len(manifest.Attachments) > maxMarkdownArchiveFiles {
		return archivePayload{}, errors.New("archive manifest contains too many records")
	}
	if len(manifest.Documents) > 0 && options.IncludeSensitive && keyring == nil {
		return archivePayload{}, ErrArchiveSensitiveRequiresKey
	}

	payload := archivePayload{manifest: manifest, files: make(map[string][]byte)}
	referencedPaths := map[string]struct{}{markdownArchiveManifest: {}}
	documentIDs := make(map[string]struct{}, len(manifest.Documents))
	for _, document := range manifest.Documents {
		if document.ID == "" || document.Title == "" {
			return archivePayload{}, errors.New("archive document is missing its ID or title")
		}
		if _, exists := documentIDs[document.ID]; exists {
			return archivePayload{}, fmt.Errorf("archive contains duplicate document ID %q", document.ID)
		}
		documentIDs[document.ID] = struct{}{}
		if err := validateArchiveFolder(document.Folder); err != nil {
			return archivePayload{}, fmt.Errorf("archive document %q: %w", document.ID, err)
		}
		if document.Classification == "secret" {
			return archivePayload{}, errors.New("secret documents are not accepted in Markdown archives")
		}
		if document.Classification != "normal" && document.Classification != "sensitive" {
			return archivePayload{}, fmt.Errorf("archive document %q has invalid classification", document.ID)
		}
		if document.Classification == "sensitive" && (!options.IncludeSensitive || keyring == nil) {
			return archivePayload{}, ErrArchiveSensitiveRequiresKey
		}
		if !strings.HasPrefix(document.ContentPath, "documents/") {
			return archivePayload{}, fmt.Errorf("archive document %q has an invalid content path", document.ID)
		}
		if err := validateArchivePath(document.ContentPath); err != nil {
			return archivePayload{}, err
		}
		file, exists := fileMap[document.ContentPath]
		if !exists {
			return archivePayload{}, fmt.Errorf("archive document content %q is missing", document.ContentPath)
		}
		if _, exists := referencedPaths[document.ContentPath]; exists {
			return archivePayload{}, fmt.Errorf("archive path %q is referenced more than once", document.ContentPath)
		}
		referencedPaths[document.ContentPath] = struct{}{}
		content, err := readArchiveFile(file, maxMarkdownArchiveEntry)
		if err != nil {
			return archivePayload{}, err
		}
		if archiveSHA256(content) != document.ContentSHA256 {
			return archivePayload{}, fmt.Errorf("archive document %q failed its SHA-256 check", document.ID)
		}
		payload.files[document.ContentPath] = content
	}

	attachmentIDs := make(map[string]struct{}, len(manifest.Attachments))
	for _, attachment := range manifest.Attachments {
		if attachment.ID == "" || strings.TrimSpace(attachment.FileName) == "" {
			return archivePayload{}, errors.New("archive attachment is missing its ID or filename")
		}
		if _, exists := attachmentIDs[attachment.ID]; exists {
			return archivePayload{}, fmt.Errorf("archive contains duplicate attachment ID %q", attachment.ID)
		}
		attachmentIDs[attachment.ID] = struct{}{}
		if attachment.Classification == "secret" {
			return archivePayload{}, errors.New("secret attachments are not accepted in Markdown archives")
		}
		if attachment.Classification != "normal" && attachment.Classification != "sensitive" {
			return archivePayload{}, fmt.Errorf("archive attachment %q has invalid classification", attachment.ID)
		}
		if attachment.Classification == "sensitive" && (!options.IncludeSensitive || keyring == nil) {
			return archivePayload{}, ErrArchiveSensitiveRequiresKey
		}
		if attachment.DocumentID != "" {
			if _, exists := documentIDs[attachment.DocumentID]; !exists {
				return archivePayload{}, fmt.Errorf("archive attachment %q references a document not included in the archive", attachment.ID)
			}
		}
		if !strings.HasPrefix(attachment.Path, "attachments/") {
			return archivePayload{}, fmt.Errorf("archive attachment %q has an invalid content path", attachment.ID)
		}
		if err := validateArchivePath(attachment.Path); err != nil {
			return archivePayload{}, err
		}
		file, exists := fileMap[attachment.Path]
		if !exists {
			return archivePayload{}, fmt.Errorf("archive attachment content %q is missing", attachment.Path)
		}
		if _, exists := referencedPaths[attachment.Path]; exists {
			return archivePayload{}, fmt.Errorf("archive path %q is referenced more than once", attachment.Path)
		}
		referencedPaths[attachment.Path] = struct{}{}
		content, err := readArchiveFile(file, maxMarkdownArchiveEntry)
		if err != nil {
			return archivePayload{}, err
		}
		if int64(len(content)) != attachment.SizeBytes || archiveSHA256(content) != attachment.SHA256 {
			return archivePayload{}, fmt.Errorf("archive attachment %q failed its size or SHA-256 check", attachment.ID)
		}
		payload.files[attachment.Path] = content
	}
	if len(referencedPaths) != len(fileMap) {
		return archivePayload{}, errors.New("archive contains files not listed in its manifest")
	}
	return payload, nil
}

// ImportMarkdownArchive validates the complete ZIP before writing any records.
// On a persistence error it compensates by removing records and blobs created
// during this import. Existing IDs are never overwritten.
func (store *AttachmentStore) ImportMarkdownArchive(ctx context.Context, data []byte, options ArchiveImportOptions, keyring *security.Keyring) (ArchiveImportSummary, error) {
	if store == nil || store.db == nil || store.db.sql == nil {
		return ArchiveImportSummary{}, errors.New("attachment store is not initialized")
	}
	if options.IncludeSensitive && keyring == nil {
		return ArchiveImportSummary{}, ErrArchiveSensitiveRequiresKey
	}
	payload, err := store.parseMarkdownArchive(data, options, keyring)
	if err != nil {
		return ArchiveImportSummary{}, err
	}
	for _, document := range payload.manifest.Documents {
		var exists int
		if err := store.db.sql.QueryRowContext(ctx, "SELECT COUNT(*) FROM documents WHERE id = ?", document.ID).Scan(&exists); err != nil {
			return ArchiveImportSummary{}, fmt.Errorf("check imported document ID: %w", err)
		}
		if exists != 0 {
			return ArchiveImportSummary{}, fmt.Errorf("%w: document %q", ErrArchiveConflict, document.ID)
		}
	}
	for _, attachment := range payload.manifest.Attachments {
		var exists int
		if err := store.db.sql.QueryRowContext(ctx, "SELECT COUNT(*) FROM attachments WHERE id = ?", attachment.ID).Scan(&exists); err != nil {
			return ArchiveImportSummary{}, fmt.Errorf("check imported attachment ID: %w", err)
		}
		if exists != 0 {
			return ArchiveImportSummary{}, fmt.Errorf("%w: attachment %q", ErrArchiveConflict, attachment.ID)
		}
	}

	createdDocuments := make([]string, 0, len(payload.manifest.Documents))
	createdAttachments := make([]string, 0, len(payload.manifest.Attachments))
	cleanup := func(cause error) error {
		cleanupErrors := []error{cause}
		for i := len(createdAttachments) - 1; i >= 0; i-- {
			if removeErr := store.Remove(context.Background(), createdAttachments[i]); removeErr != nil {
				cleanupErrors = append(cleanupErrors, fmt.Errorf("rollback attachment %q: %w", createdAttachments[i], removeErr))
			}
		}
		for i := len(createdDocuments) - 1; i >= 0; i-- {
			if _, deleteErr := store.db.sql.ExecContext(context.Background(), "DELETE FROM documents WHERE id = ?", createdDocuments[i]); deleteErr != nil {
				cleanupErrors = append(cleanupErrors, fmt.Errorf("rollback document %q: %w", createdDocuments[i], deleteErr))
			}
		}
		return errors.Join(cleanupErrors...)
	}

	summary := ArchiveImportSummary{}
	for _, document := range payload.manifest.Documents {
		if err := ctx.Err(); err != nil {
			return ArchiveImportSummary{}, cleanup(err)
		}
		_, err := store.db.CreateDocument(ctx, DocumentInput{
			ID: document.ID, Title: document.Title, Folder: document.Folder,
			Content: string(payload.files[document.ContentPath]),
			Classification: document.Classification, AgentAccess: document.AgentAccess,
			SourceToolRunID: document.SourceToolRunID,
		}, keyring)
		if err != nil {
			return ArchiveImportSummary{}, cleanup(fmt.Errorf("import document %q: %w", document.ID, err))
		}
		createdDocuments = append(createdDocuments, document.ID)
		summary.Documents++
		summary.Bytes += int64(len(payload.files[document.ContentPath]))
	}
	for _, attachment := range payload.manifest.Attachments {
		if err := ctx.Err(); err != nil {
			return ArchiveImportSummary{}, cleanup(err)
		}
		_, err := store.Save(ctx, AttachmentInput{
			ID: attachment.ID, DocumentID: attachment.DocumentID,
			FileName: attachment.FileName, MediaType: attachment.MediaType,
			Content: payload.files[attachment.Path], Classification: attachment.Classification,
			AgentAccess: attachment.AgentAccess,
		}, keyring)
		if err != nil {
			return ArchiveImportSummary{}, cleanup(fmt.Errorf("import attachment %q: %w", attachment.ID, err))
		}
		createdAttachments = append(createdAttachments, attachment.ID)
		summary.Attachments++
		summary.Bytes += attachment.SizeBytes
	}
	return summary, nil
}

