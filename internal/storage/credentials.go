package storage

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/giovbon/pico_personal/internal/security"
)

const (
	maxCredentialValueBytes = 64 << 10
	maxCredentialsPerProvider = 100
)

var ErrCredentialReferenceNotFound = errors.New("credential reference not found")

type CredentialReference struct {
	ID             string
	Provider       string
	ReferenceName  string
	SecretBackend  string
	MetadataJSON   string
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

// SaveCredential stores a credential encrypted under the local keyring.
// The reference name is the environment variable supplied only to the selected
// MCP child process; the credential value never appears in ordinary columns.
func (db *DB) SaveCredential(ctx context.Context, provider, referenceName string, value []byte, keyring *security.Keyring) error {
	if db == nil || db.sql == nil {
		return errors.New("database is not open")
	}
	provider = strings.TrimSpace(provider)
	referenceName = strings.TrimSpace(referenceName)
	if err := validateCredentialProvider(provider); err != nil {
		return err
	}
	if err := ValidateCredentialEnvironmentName(referenceName); err != nil {
		return err
	}
	if len(value) == 0 || len(value) > maxCredentialValueBytes {
		return fmt.Errorf("credential value must contain between 1 and %d bytes", maxCredentialValueBytes)
	}
	if bytes.IndexByte(value, 0) >= 0 {
		return errors.New("credential value cannot contain a NUL byte")
	}
	if keyring == nil {
		return errors.New("credential storage requires the local encryption key")
	}

	now := time.Now().UTC().Format(time.RFC3339Nano)
	tx, err := db.sql.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin credential update: %w", err)
	}
	defer tx.Rollback()

	var id string
	err = tx.QueryRowContext(ctx,
		"SELECT id FROM credential_refs WHERE provider = ? AND reference_name = ?",
		provider, referenceName,
	).Scan(&id)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		id, err = newCredentialReferenceID()
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx,
			"INSERT INTO credential_refs(id,provider,reference_name,secret_backend,external_key,metadata_json,created_at,updated_at) "+
				"VALUES(?,?,?,'local_keyring',NULL,'{}',?,?)",
			id, provider, referenceName, now, now,
		)
	case err != nil:
		return fmt.Errorf("find credential reference: %w", err)
	default:
		_, err = tx.ExecContext(ctx,
			"UPDATE credential_refs SET secret_backend='local_keyring',external_key=NULL,metadata_json='{}',updated_at=? WHERE id=?",
			now, id,
		)
	}
	if err != nil {
		return fmt.Errorf("save credential reference metadata: %w", err)
	}

	aad, err := security.AssociatedData("credential_values", id)
	if err != nil {
		return err
	}
	sealed, err := keyring.Encrypt(value, aad)
	if err != nil {
		return fmt.Errorf("encrypt credential value: %w", err)
	}
	_, err = tx.ExecContext(ctx,
		"INSERT INTO credential_values(credential_ref_id,sealed_value,encryption_key_id,updated_at) "+
			"VALUES(?,?,?,?) "+
			"ON CONFLICT(credential_ref_id) DO UPDATE SET sealed_value=excluded.sealed_value,"+
			"encryption_key_id=excluded.encryption_key_id,updated_at=excluded.updated_at",
		id, sealed, keyring.KeyID(), now,
	)
	if err != nil {
		return fmt.Errorf("save encrypted credential value: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit credential update: %w", err)
	}
	return nil
}

// ListCredentialReferences returns reference metadata only. It never reads or
// decrypts credential_values.
func (db *DB) ListCredentialReferences(ctx context.Context, provider string, limit int) ([]CredentialReference, error) {
	if db == nil || db.sql == nil {
		return nil, errors.New("database is not open")
	}
	provider = strings.TrimSpace(provider)
	if provider != "" {
		if err := validateCredentialProvider(provider); err != nil {
			return nil, err
		}
	}
	if limit <= 0 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}
	rows, err := db.sql.QueryContext(ctx,
		"SELECT id,provider,reference_name,secret_backend,metadata_json,created_at,updated_at "+
			"FROM credential_refs WHERE (?='' OR provider=?) ORDER BY provider,reference_name LIMIT ?",
		provider, provider, limit,
	)
	if err != nil {
		return nil, fmt.Errorf("list credential references: %w", err)
	}
	defer rows.Close()

	references := make([]CredentialReference, 0)
	for rows.Next() {
		var ref CredentialReference
		var createdAt, updatedAt string
		if err := rows.Scan(&ref.ID,&ref.Provider,&ref.ReferenceName,&ref.SecretBackend,
			&ref.MetadataJSON,&createdAt,&updatedAt); err != nil {
			return nil, fmt.Errorf("scan credential reference: %w", err)
		}
		ref.CreatedAt, err = parseCredentialTime(createdAt)
		if err != nil {
			return nil, fmt.Errorf("parse credential creation time: %w", err)
		}
		ref.UpdatedAt, err = parseCredentialTime(updatedAt)
		if err != nil {
			return nil, fmt.Errorf("parse credential update time: %w", err)
		}
		references = append(references, ref)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate credential references: %w", err)
	}
	return references, nil
}

// DeleteCredentialReference deletes a reference and its encrypted value.
func (db *DB) DeleteCredentialReference(ctx context.Context, provider, referenceName string) error {
	if db == nil || db.sql == nil {
		return errors.New("database is not open")
	}
	provider = strings.TrimSpace(provider)
	referenceName = strings.TrimSpace(referenceName)
	if err := validateCredentialProvider(provider); err != nil {
		return err
	}
	if err := ValidateCredentialEnvironmentName(referenceName); err != nil {
		return err
	}
	result, err := db.sql.ExecContext(ctx,
		"DELETE FROM credential_refs WHERE provider=? AND reference_name=?",
		provider,referenceName,
	)
	if err != nil {
		return fmt.Errorf("delete credential reference: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("check credential reference deletion: %w", err)
	}
	if affected == 0 {
		return ErrCredentialReferenceNotFound
	}
	return nil
}

// ResolveCredentialEnvironment decrypts all credentials for one MCP server.
// The returned byte slices are owned by the caller and should be wiped after
// constructing the child process environment.
func (db *DB) ResolveCredentialEnvironment(ctx context.Context, provider string, keyring *security.Keyring) (map[string][]byte, error) {
	if db == nil || db.sql == nil {
		return nil, errors.New("database is not open")
	}
	provider = strings.TrimSpace(provider)
	if err := validateCredentialProvider(provider); err != nil {
		return nil, err
	}
	if keyring == nil {
		return nil, errors.New("credential resolution requires the local encryption key")
	}

	rows, err := db.sql.QueryContext(ctx,
		"SELECT r.id,r.reference_name,r.secret_backend,v.sealed_value,v.encryption_key_id "+
			"FROM credential_refs r LEFT JOIN credential_values v ON v.credential_ref_id=r.id "+
			"WHERE r.provider=? ORDER BY r.reference_name LIMIT ?",
		provider,maxCredentialsPerProvider+1,
	)
	if err != nil {
		return nil, fmt.Errorf("query MCP credential references: %w", err)
	}
	defer rows.Close()

	values := make(map[string][]byte)
	cleanup := func() {
		for _, value := range values {
			wipeCredentialBytes(value)
		}
	}
	count := 0
	for rows.Next() {
		count++
		if count > maxCredentialsPerProvider {
			cleanup()
			return nil, fmt.Errorf("MCP provider %q has more than %d credential references",provider,maxCredentialsPerProvider)
		}
		var id,name,backend string
		var sealed []byte
		var keyID sql.NullString
		if err := rows.Scan(&id,&name,&backend,&sealed,&keyID); err != nil {
			cleanup()
			return nil, fmt.Errorf("read MCP credential reference: %w",err)
		}
		if err := ValidateCredentialEnvironmentName(name); err != nil {
			cleanup()
			return nil, fmt.Errorf("invalid stored credential reference: %w",err)
		}
		if backend != "local_keyring" || len(sealed)==0 || !keyID.Valid {
			cleanup()
			return nil, fmt.Errorf("credential reference %q is not backed by an encrypted local value",name)
		}
		aad,err:=security.AssociatedData("credential_values",id)
		if err!=nil {
			cleanup()
			return nil,err
		}
		plain,err:=keyring.Decrypt(keyID.String,sealed,aad)
		if err!=nil {
			cleanup()
			return nil,fmt.Errorf("cannot decrypt credential reference %q",name)
		}
		if len(plain)==0 || len(plain)>maxCredentialValueBytes || bytes.IndexByte(plain,0)>=0 {
			wipeCredentialBytes(plain)
			cleanup()
			return nil,fmt.Errorf("credential reference %q contains an invalid value",name)
		}
		values[name]=plain
	}
	if err:=rows.Err();err!=nil {
		cleanup()
		return nil,fmt.Errorf("iterate MCP credential references: %w",err)
	}
	return values,nil
}

// ValidateCredentialEnvironmentName constrains references to ordinary
// environment variables and blocks variables that alter process loading.
func ValidateCredentialEnvironmentName(name string) error {
	name=strings.TrimSpace(name)
	if name=="" || len(name)>128 {
		return errors.New("credential environment name must contain 1 to 128 characters")
	}
	for i,r:=range name {
		valid:= (r>='A'&&r<='Z') || r=='_' || (i>0 && r>='0' && r<='9')
		if !valid {
			return errors.New("credential environment name must use uppercase ASCII letters, digits and underscores")
		}
	}
	for _,reserved:=range []string{
		"PATH","HOME","PWD","OLDPWD","SHELL","IFS","ENV","BASH_ENV","BASHOPTS","SHELLOPTS",
		"TMPDIR","TMP","TEMP","SYSTEMROOT","WINDIR","APPDATA","LOCALAPPDATA",
		"PYTHONPATH","PYTHONHOME","NODE_OPTIONS","RUBYOPT","PERL5OPT","JAVA_TOOL_OPTIONS",
		"CLASSPATH","GIT_CONFIG","GIT_CONFIG_GLOBAL","GIT_CONFIG_SYSTEM",
	} {
		if name==reserved {
			return fmt.Errorf("environment variable %q is reserved",name)
		}
	}
	for _,prefix:=range []string{"LD_","DYLD_","PICO_PERSONAL_","PICOCLAW_"} {
		if strings.HasPrefix(name,prefix) {
			return fmt.Errorf("environment variable prefix %q is reserved",prefix)
		}
	}
	return nil
}

func validateCredentialProvider(provider string) error {
	if provider=="" || len(provider)>63 {
		return errors.New("credential provider must contain 1 to 63 characters")
	}
	for i,r:=range provider {
		valid:=(r>='a'&&r<='z') || r=='_' || r=='-' || (r>='0'&&r<='9')
		if !valid || (i==0 && r=='-') {
			return errors.New("credential provider must use lowercase ASCII letters, digits, hyphens and underscores")
		}
	}
	return nil
}

func newCredentialReferenceID() (string,error) {
	random:=make([]byte,24)
	if _,err:=rand.Read(random);err!=nil {
		return "",fmt.Errorf("generate credential reference ID: %w",err)
	}
	return "cred_"+hex.EncodeToString(random),nil
}

func parseCredentialTime(value string)(time.Time,error){
	parsed,err:=time.Parse(time.RFC3339Nano,value)
	if err!=nil{return time.Time{},err}
	return parsed.UTC(),nil
}

func wipeCredentialBytes(value []byte) {
	for i:=range value {
		value[i]=0
	}
}
