package storage

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/giovbon/pico_personal/internal/security"
)

var ErrAttachmentNotFound = errors.New("attachment not found")

type AttachmentInput struct {
	ID string
	DocumentID string
	FileName string
	MediaType string
	Content []byte
	Classification string
	AgentAccess string
}

type AttachmentRecord struct {
	ID string
	DocumentID string
	StorageKey string
	FileName string
	MediaType string
	SizeBytes int64
	SHA256 string
	Classification string
	AgentAccess string
	CreatedAt time.Time
	Content []byte
}

type sealedAttachmentMetadata struct {
	FileName string
	MediaType string
}

// AttachmentStore stores binary payloads in a private directory and metadata in SQLite.
// Storage keys are random and caller-provided filenames are never used as paths.
type AttachmentStore struct {
	db *DB
	directory string
}

func NewAttachmentStore(db *DB, directory string) (*AttachmentStore, error) {
	if db == nil || db.sql == nil { return nil, errors.New("database is not open") }
	if strings.TrimSpace(directory) == "" { return nil, errors.New("attachment directory is required") }
	absolute, err := filepath.Abs(directory)
	if err != nil { return nil, fmt.Errorf("resolve attachment directory: %w", err) }
	if err := os.MkdirAll(absolute, 0o700); err != nil { return nil, fmt.Errorf("create attachment directory: %w", err) }
	info, err := os.Lstat(absolute)
	if err != nil { return nil, fmt.Errorf("inspect attachment directory: %w", err) }
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() { return nil, errors.New("attachment path must be a real directory, not a symbolic link") }
	if err := os.Chmod(absolute, 0o700); err != nil { return nil, fmt.Errorf("secure attachment directory: %w", err) }
	return &AttachmentStore{db:db, directory:absolute}, nil
}

func (store *AttachmentStore) Save(ctx context.Context, input AttachmentInput, keyring *security.Keyring) (AttachmentRecord, error) {
	if store == nil || store.db == nil { return AttachmentRecord{}, errors.New("attachment store is not initialized") }
	fileName := path.Base(strings.ReplaceAll(strings.TrimSpace(input.FileName), "\\", "/"))
	if fileName == "" || fileName == "." || fileName == "/" { return AttachmentRecord{}, errors.New("attachment filename is required") }
	if input.ID == "" {
		var err error
		input.ID, err = randomAttachmentID("att_")
		if err != nil { return AttachmentRecord{}, err }
	}
	classification, access, err := normalizeClassification(input.Classification, input.AgentAccess)
	if err != nil { return AttachmentRecord{}, err }
	sum := sha256.Sum256(input.Content)
	checksum := hex.EncodeToString(sum[:])
	blob := append([]byte(nil), input.Content...)
	var sealedMetadata []byte
	var keyID any
	encrypted := 0
	if classification != "normal" {
		if keyring == nil { return AttachmentRecord{}, errors.New("refusing to store a sensitive attachment without an encryption key") }
		blobAAD, err := security.AssociatedData("attachment_blobs", input.ID)
		if err != nil { return AttachmentRecord{}, err }
		blob, err = keyring.Encrypt(blob, blobAAD)
		if err != nil { return AttachmentRecord{}, fmt.Errorf("encrypt attachment: %w", err) }
		metadata, err := json.Marshal(sealedAttachmentMetadata{FileName:fileName, MediaType:input.MediaType})
		if err != nil { return AttachmentRecord{}, fmt.Errorf("encode attachment metadata: %w", err) }
		metaAAD, err := security.AssociatedData("attachments", input.ID)
		if err != nil { return AttachmentRecord{}, err }
		sealedMetadata, err = keyring.Encrypt(metadata, metaAAD)
		if err != nil { return AttachmentRecord{}, fmt.Errorf("encrypt attachment metadata: %w", err) }
		fileName, input.MediaType, keyID, encrypted = "", "", keyring.KeyID(), 1
	}
	storageKey, err := randomAttachmentID("")
	if err != nil { return AttachmentRecord{}, err }
	storageKey += ".blob"
	filePath, err := store.storagePath(storageKey)
	if err != nil { return AttachmentRecord{}, err }
	if err := writePrivateAttachment(store.directory, filePath, blob); err != nil { return AttachmentRecord{}, err }
	now := time.Now().UTC()
	_, err = store.db.sql.ExecContext(ctx,
		"INSERT INTO attachments(id,document_id,storage_key,original_name,media_type,size_bytes,sha256,content_encrypted,classification,agent_access,sealed_metadata,encryption_key_id,created_at) "+
		"VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
		input.ID, nullableString(input.DocumentID), storageKey, nullableString(fileName), nullableString(input.MediaType),
		int64(len(input.Content)), checksum, encrypted, classification, access, nullableBytes(sealedMetadata), keyID,
		now.Format(time.RFC3339Nano))
	if err != nil {
		_ = os.Remove(filePath)
		return AttachmentRecord{}, fmt.Errorf("save attachment metadata: %w", err)
	}
	return AttachmentRecord{
		ID:input.ID, DocumentID:input.DocumentID, StorageKey:storageKey, FileName:fileName,
		MediaType:input.MediaType, SizeBytes:int64(len(input.Content)), SHA256:checksum,
		Classification:classification, AgentAccess:access, CreatedAt:now,
	}, nil
}

func (store *AttachmentStore) Get(ctx context.Context, id string, keyring *security.Keyring) (AttachmentRecord, error) {
	record, encrypted, keyID, sealedMetadata, err := store.readAttachmentMetadata(ctx, id, keyring)
	if err != nil { return AttachmentRecord{}, err }
	filePath, err := store.storagePath(record.StorageKey)
	if err != nil { return AttachmentRecord{}, err }
	info, err := os.Lstat(filePath)
	if err != nil { return AttachmentRecord{}, fmt.Errorf("inspect attachment data: %w", err) }
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() { return AttachmentRecord{}, errors.New("attachment storage object is not a regular file") }
	blob, err := os.ReadFile(filePath)
	if err != nil { return AttachmentRecord{}, fmt.Errorf("read attachment data: %w", err) }
	if encrypted {
		if keyring == nil || !keyID.Valid { return AttachmentRecord{}, errors.New("encrypted attachment requires its local encryption key") }
		blobAAD, err := security.AssociatedData("attachment_blobs", record.ID)
		if err != nil { return AttachmentRecord{}, err }
		blob, err = keyring.Decrypt(keyID.String, blob, blobAAD)
		if err != nil { return AttachmentRecord{}, fmt.Errorf("decrypt attachment: %w", err) }
		metaAAD, err := security.AssociatedData("attachments", record.ID)
		if err != nil { return AttachmentRecord{}, err }
		metadata, err := keyring.Decrypt(keyID.String, sealedMetadata, metaAAD)
		if err != nil { return AttachmentRecord{}, fmt.Errorf("decrypt attachment metadata: %w", err) }
		var payload sealedAttachmentMetadata
		if err := json.Unmarshal(metadata, &payload); err != nil { return AttachmentRecord{}, fmt.Errorf("decode attachment metadata: %w", err) }
		record.FileName, record.MediaType = payload.FileName, payload.MediaType
	}
	sum := sha256.Sum256(blob)
	if int64(len(blob)) != record.SizeBytes || hex.EncodeToString(sum[:]) != record.SHA256 {
		return AttachmentRecord{}, errors.New("attachment integrity check failed")
	}
	record.Content = blob
	return record, nil
}

func (store *AttachmentStore) ListForDocument(ctx context.Context, documentID string, keyring *security.Keyring) ([]AttachmentRecord, error) {
	if store == nil || store.db == nil { return nil, errors.New("attachment store is not initialized") }
	rows, err := store.db.sql.QueryContext(ctx,
		"SELECT id,storage_key,original_name,media_type,size_bytes,sha256,classification,agent_access,created_at,content_encrypted,encryption_key_id,sealed_metadata "+
		"FROM attachments WHERE document_id=? ORDER BY created_at,id", documentID)
	if err != nil { return nil, fmt.Errorf("list document attachments: %w", err) }
	defer rows.Close()
	records := make([]AttachmentRecord, 0)
	for rows.Next() {
		var record AttachmentRecord
		var fileName, mediaType, keyID sql.NullString
		var createdAt string
		var encrypted int
		var sealedMetadata []byte
		if err := rows.Scan(&record.ID,&record.StorageKey,&fileName,&mediaType,&record.SizeBytes,&record.SHA256,
			&record.Classification,&record.AgentAccess,&createdAt,&encrypted,&keyID,&sealedMetadata); err != nil {
			return nil, fmt.Errorf("scan attachment metadata: %w", err)
		}
		if encrypted != 0 {
			if keyring == nil || !keyID.Valid { return nil, errors.New("encrypted attachment metadata requires its local encryption key") }
			aad, err := security.AssociatedData("attachments", record.ID)
			if err != nil { return nil, err }
			plain, err := keyring.Decrypt(keyID.String, sealedMetadata, aad)
			if err != nil { return nil, fmt.Errorf("decrypt attachment metadata: %w", err) }
			var payload sealedAttachmentMetadata
			if err := json.Unmarshal(plain, &payload); err != nil { return nil, fmt.Errorf("decode attachment metadata: %w", err) }
			record.FileName, record.MediaType = payload.FileName, payload.MediaType
		} else {
			record.FileName, record.MediaType = fileName.String, mediaType.String
		}
		record.CreatedAt, err = parseAttachmentTime(createdAt)
		if err != nil { return nil, fmt.Errorf("parse attachment creation time: %w", err) }
		records = append(records, record)
	}
	if err := rows.Err(); err != nil { return nil, fmt.Errorf("iterate attachment metadata: %w", err) }
	return records, nil
}

// Remove deletes the blob and its metadata in one SQLite transaction. SQLite
// and the filesystem cannot share a transaction; a failed commit is reported.
func (store *AttachmentStore) Remove(ctx context.Context, id string) error {
	if store == nil || store.db == nil { return errors.New("attachment store is not initialized") }
	tx, err := store.db.sql.BeginTx(ctx, nil)
	if err != nil { return fmt.Errorf("begin attachment removal: %w", err) }
	defer tx.Rollback()
	var storageKey string
	if err := tx.QueryRowContext(ctx,"SELECT storage_key FROM attachments WHERE id=?",id).Scan(&storageKey); err != nil {
		if errors.Is(err,sql.ErrNoRows) { return ErrAttachmentNotFound }
		return fmt.Errorf("read attachment storage key: %w",err)
	}
	filePath, err := store.storagePath(storageKey)
	if err != nil { return err }
	if err := os.Remove(filePath); err != nil && !errors.Is(err,os.ErrNotExist) { return fmt.Errorf("remove attachment data: %w",err) }
	if _, err := tx.ExecContext(ctx,"DELETE FROM attachments WHERE id=?",id); err != nil { return fmt.Errorf("remove attachment metadata: %w",err) }
	if err := tx.Commit(); err != nil { return fmt.Errorf("commit attachment removal after deleting blob: %w",err) }
	return nil
}

func (store *AttachmentStore) readAttachmentMetadata(ctx context.Context, id string, keyring *security.Keyring) (AttachmentRecord, bool, sql.NullString, []byte, error) {
	if store == nil || store.db == nil { return AttachmentRecord{},false,sql.NullString{},nil,errors.New("attachment store is not initialized") }
	var record AttachmentRecord
	var documentID, fileName, mediaType, keyID sql.NullString
	var encrypted int
	var sealedMetadata []byte
	var createdAt string
	err := store.db.sql.QueryRowContext(ctx,
		"SELECT id,document_id,storage_key,original_name,media_type,size_bytes,sha256,classification,agent_access,created_at,content_encrypted,encryption_key_id,sealed_metadata "+
		"FROM attachments WHERE id=?",id).
		Scan(&record.ID,&documentID,&record.StorageKey,&fileName,&mediaType,&record.SizeBytes,&record.SHA256,
			&record.Classification,&record.AgentAccess,&createdAt,&encrypted,&keyID,&sealedMetadata)
	if errors.Is(err,sql.ErrNoRows) { return AttachmentRecord{},false,sql.NullString{},nil,ErrAttachmentNotFound }
	if err != nil { return AttachmentRecord{},false,sql.NullString{},nil,fmt.Errorf("read attachment metadata: %w",err) }
	record.DocumentID,record.FileName,record.MediaType = documentID.String,fileName.String,mediaType.String
	record.CreatedAt,err = parseAttachmentTime(createdAt)
	if err != nil { return AttachmentRecord{},false,sql.NullString{},nil,fmt.Errorf("parse attachment creation time: %w",err) }
	if encrypted == 0 { return record,false,keyID,sealedMetadata,nil }
	if keyring == nil || !keyID.Valid { return AttachmentRecord{},false,keyID,nil,errors.New("encrypted attachment requires its local encryption key") }
	return record,true,keyID,sealedMetadata,nil
}

func (store *AttachmentStore) storagePath(storageKey string) (string,error) {
	if len(storageKey)!=69 || !strings.HasSuffix(storageKey,".blob") { return "",errors.New("invalid attachment storage key") }
	if _,err:=hex.DecodeString(strings.TrimSuffix(storageKey,".blob")); err!=nil { return "",errors.New("invalid attachment storage key") }
	return filepath.Join(store.directory,storageKey),nil
}

func randomAttachmentID(prefix string) (string,error) {
	value:=make([]byte,32)
	if _,err:=rand.Read(value); err!=nil { return "",fmt.Errorf("generate attachment identifier: %w",err) }
	return prefix+hex.EncodeToString(value),nil
}

func writePrivateAttachment(directory,destination string,content []byte) error {
	file,err:=os.CreateTemp(directory,".attachment-*")
	if err!=nil { return fmt.Errorf("create temporary attachment: %w",err) }
	temp:=file.Name()
	defer os.Remove(temp)
	if err:=file.Chmod(0o600); err!=nil { _=file.Close(); return fmt.Errorf("secure temporary attachment: %w",err) }
	if _,err:=file.Write(content); err!=nil { _=file.Close(); return fmt.Errorf("write attachment: %w",err) }
	if err:=file.Sync(); err!=nil { _=file.Close(); return fmt.Errorf("sync attachment: %w",err) }
	if err:=file.Close(); err!=nil { return fmt.Errorf("close attachment: %w",err) }
	if err:=os.Rename(temp,destination); err!=nil { return fmt.Errorf("publish attachment: %w",err) }
	return nil
}

func parseAttachmentTime(value string) (time.Time,error) {
	parsed,err:=time.Parse(time.RFC3339Nano,value)
	if err!=nil { return time.Time{},err }
	return parsed.UTC(),nil
}
