package storage

import (
	"bytes"
	"context"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"

	"github.com/giovbon/pico_personal/internal/security"
)

func TestCredentialValueEncryptedAndReferenceMetadataOnly(t *testing.T) {
	ctx:=context.Background()
	db,keyring,_:=openContentTestDB(t)

	first:=[]byte("calendar-secret-value-never-plaintext")
	if err:=db.SaveCredential(ctx,"calendar","CALENDAR_API_TOKEN",first,keyring);err!=nil{
		t.Fatalf("SaveCredential() error = %v",err)
	}

	var provider, name, backend string
	var metadata sql.NullString
	if err:=db.sql.QueryRowContext(ctx,
		"SELECT provider,reference_name,secret_backend,metadata_json FROM credential_refs").
		Scan(&provider,&name,&backend,&metadata);err!=nil{
		t.Fatalf("read credential reference: %v",err)
	}
	if provider!="calendar" || name!="CALENDAR_API_TOKEN" || backend!="local_keyring" || !metadata.Valid {
		t.Fatalf("unexpected credential reference metadata: %q %q %q %+v",provider,name,backend,metadata)
	}

	var sealed []byte
	var keyID string
	if err:=db.sql.QueryRowContext(ctx,
		"SELECT sealed_value,encryption_key_id FROM credential_values").
		Scan(&sealed,&keyID);err!=nil{
		t.Fatalf("read credential ciphertext: %v",err)
	}
	if len(sealed)==0 || bytes.Contains(sealed,first) || keyID!=keyring.KeyID() {
		t.Fatal("credential value was not stored as ciphertext under the current key")
	}

	refs,err:=db.ListCredentialReferences(ctx,"calendar",10)
	if err!=nil{t.Fatalf("ListCredentialReferences() error = %v",err)}
	if len(refs)!=1 || refs[0].ReferenceName!="CALENDAR_API_TOKEN" {
		t.Fatalf("credential references = %+v",refs)
	}
	if err:=db.SaveCredential(ctx,"github","GITHUB_TOKEN",[]byte("github-other-server-secret"),keyring);err!=nil{
		t.Fatalf("SaveCredential(other provider) error = %v",err)
	}

	resolved,err:=db.ResolveCredentialEnvironment(ctx,"calendar",keyring)
	if err!=nil{t.Fatalf("ResolveCredentialEnvironment() error = %v",err)}
	if len(resolved)!=1 || !bytes.Equal(resolved["CALENDAR_API_TOKEN"],first) {
		t.Fatalf("resolved credential environment did not match the selected provider")
	}
	if _,exists:=resolved["GITHUB_TOKEN"];exists{
		t.Fatal("calendar MCP process received the other provider's credential")
	}
	wipeCredentialBytes(resolved["CALENDAR_API_TOKEN"])

	rotated:=[]byte("calendar-rotated-secret-value")
	if err:=db.SaveCredential(ctx,"calendar","CALENDAR_API_TOKEN",rotated,keyring);err!=nil{
		t.Fatalf("SaveCredential(rotation) error = %v",err)
	}
	refs,err=db.ListCredentialReferences(ctx,"calendar",10)
	if err!=nil || len(refs)!=1 {
		t.Fatalf("rotation created duplicate refs: refs=%+v err=%v",refs,err)
	}
	resolved,err=db.ResolveCredentialEnvironment(ctx,"calendar",keyring)
	if err!=nil{t.Fatalf("ResolveCredentialEnvironment(after rotation) error = %v",err)}
	if !bytes.Equal(resolved["CALENDAR_API_TOKEN"],rotated) {
		t.Fatal("credential rotation did not replace the old value")
	}
	wipeCredentialBytes(resolved["CALENDAR_API_TOKEN"])

	wrongKey,err:=security.NewKeyring("wrong-v1",bytes.Repeat([]byte{0x77},32))
	if err!=nil{t.Fatalf("NewKeyring(wrong) error = %v",err)}
	if values,err:=db.ResolveCredentialEnvironment(ctx,"calendar",wrongKey);err==nil || values!=nil {
		t.Fatalf("wrong key returned credentials or no error: values=%v err=%v",values,err)
	}
}

func TestCredentialReferenceDeletionRemovesCiphertext(t *testing.T) {
	ctx:=context.Background()
	db,keyring,_:=openContentTestDB(t)
	if err:=db.SaveCredential(ctx,"github","GITHUB_TOKEN",[]byte("github-token-secret"),keyring);err!=nil{
		t.Fatalf("SaveCredential() error = %v",err)
	}
	if err:=db.DeleteCredentialReference(ctx,"github","GITHUB_TOKEN");err!=nil{
		t.Fatalf("DeleteCredentialReference() error = %v",err)
	}
	var refs,values int
	if err:=db.sql.QueryRowContext(ctx,"SELECT COUNT(*) FROM credential_refs").Scan(&refs);err!=nil{
		t.Fatalf("count credential refs: %v",err)
	}
	if err:=db.sql.QueryRowContext(ctx,"SELECT COUNT(*) FROM credential_values").Scan(&values);err!=nil{
		t.Fatalf("count credential values: %v",err)
	}
	if refs!=0 || values!=0{
		t.Fatalf("credential deletion left rows: refs=%d values=%d",refs,values)
	}
	if err:=db.DeleteCredentialReference(ctx,"github","GITHUB_TOKEN");err!=ErrCredentialReferenceNotFound{
		t.Fatalf("DeleteCredentialReference(missing) error = %v",err)
	}
}

func TestCredentialNamesRejectProcessControlVariables(t *testing.T) {
	for _,name:=range []string{"PATH","HOME","LD_PRELOAD","DYLD_INSERT_LIBRARIES","PICO_PERSONAL_DB","PICOCLAW_CONFIG","PYTHONPATH","NODE_OPTIONS","RUBYOPT","PERL5OPT","JAVA_TOOL_OPTIONS","lowercase_token","bad-name","1TOKEN"}{
		if err:=ValidateCredentialEnvironmentName(name);err==nil{
			t.Errorf("ValidateCredentialEnvironmentName(%q) unexpectedly succeeded",name)
		}
	}
	for _,provider:=range []string{"Calendar","../github","",strings.Repeat("a",64),"gcal server"}{
		if err:=validateCredentialProvider(provider);err==nil{
			t.Errorf("validateCredentialProvider(%q) unexpectedly succeeded",provider)
		}
	}
	if err:=validateCredentialProvider("1password");err!=nil{
		t.Fatalf("numeric-leading MCP server alias should be allowed: %v",err)
	}
}

func TestCredentialReferencesSurviveDatabaseReopen(t *testing.T) {
	ctx:=context.Background()
	path:=filepath.Join(t.TempDir(),"credentials.db")
	db,err:=Open(ctx,path)
	if err!=nil{t.Fatalf("Open() error = %v",err)}
	if err:=db.Migrate(ctx);err!=nil{t.Fatalf("Migrate() error = %v",err)}
	keyring,err:=security.NewKeyring("reopen-v1",bytes.Repeat([]byte{0x48},32))
	if err!=nil{t.Fatalf("NewKeyring() error = %v",err)}
	if err:=db.SaveCredential(ctx,"search","SEARCH_API_TOKEN",[]byte("stored-across-reopen"),keyring);err!=nil{
		t.Fatalf("SaveCredential() error = %v",err)
	}
	if err:=db.Close();err!=nil{t.Fatalf("Close() error = %v",err)}
	db,err=Open(ctx,path)
	if err!=nil{t.Fatalf("reopen database: %v",err)}
	defer db.Close()
	if err:=db.Migrate(ctx);err!=nil{t.Fatalf("Migrate(reopen) error = %v",err)}
	resolved,err:=db.ResolveCredentialEnvironment(ctx,"search",keyring)
	if err!=nil{t.Fatalf("ResolveCredentialEnvironment(reopen) error = %v",err)}
	if !bytes.Equal(resolved["SEARCH_API_TOKEN"],[]byte("stored-across-reopen")){
		t.Fatal("encrypted credential did not survive database reopen")
	}
	wipeCredentialBytes(resolved["SEARCH_API_TOKEN"])
}
