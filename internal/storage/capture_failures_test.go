package storage

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/giovbon/pico_personal/internal/security"
)

func TestCaptureFailureQueueEncryptsClaimsReschedulesAndFailsAfterLimit(t *testing.T) {
	ctx := context.Background()
	db, keyring, _ := openContentTestDB(t)
	payload := []byte(`{"UserMessage":"private retry payload pessoa@example.com"}`)
	if err := db.SaveCaptureFailure(ctx, CaptureFailureInput{
		ID:"cap_runtime_1", EventKind:"runtime_event", Payload:payload,
		LastErrorCode:"runtime_event_persist_failed",
		NextAttemptAt:time.Now().UTC().Add(-time.Second),
	}, keyring); err != nil {
		t.Fatalf("SaveCaptureFailure() error = %v", err)
	}
	var sealed []byte
	var storedKey string
	var status string
	if err := db.sql.QueryRowContext(ctx,
		"SELECT sealed_payload,encryption_key_id,status FROM capture_failures WHERE id='cap_runtime_1'").
		Scan(&sealed,&storedKey,&status); err != nil {
		t.Fatalf("read encrypted capture failure: %v", err)
	}
	if bytes.Contains(sealed, []byte("private retry payload")) || bytes.Contains(sealed, []byte("pessoa@example.com")) {
		t.Fatal("capture retry payload was stored as plaintext")
	}
	if storedKey != keyring.KeyID() || status != "pending" {
		t.Fatalf("stored key/status = %q/%q",storedKey,status)
	}
	health,err:=db.CaptureHealth(ctx)
	if err!=nil{t.Fatalf("CaptureHealth() error = %v",err)}
	if health.Pending!=1 || health.Failed!=0 || health.OldestPendingAt==nil {
		t.Fatalf("unexpected initial health: %+v",health)
	}

	now:=time.Now().UTC()
	claimed,err:=db.ClaimDueCaptureFailures(ctx,now,2*time.Minute,10,keyring)
	if err!=nil{t.Fatalf("ClaimDueCaptureFailures() error = %v",err)}
	if len(claimed)!=1 || claimed[0].Attempts!=1 || !bytes.Equal(claimed[0].Payload,payload) {
		t.Fatalf("claimed failures = %+v",claimed)
	}
	if err:=db.FinishCaptureFailure(ctx,"cap_runtime_1",false,"capture_retry_failed",now.Add(-time.Second),2);err!=nil{
		t.Fatalf("FinishCaptureFailure(reschedule) error = %v",err)
	}
	claimed,err=db.ClaimDueCaptureFailures(ctx,now.Add(time.Second),2*time.Minute,10,keyring)
	if err!=nil{t.Fatalf("ClaimDueCaptureFailures(second) error = %v",err)}
	if len(claimed)!=1 || claimed[0].Attempts!=2 {t.Fatalf("second claim = %+v",claimed)}
	if err:=db.FinishCaptureFailure(ctx,"cap_runtime_1",false,"capture_retry_failed",now.Add(time.Hour),2);err!=nil{
		t.Fatalf("FinishCaptureFailure(max attempts) error = %v",err)
	}
	health,err=db.CaptureHealth(ctx)
	if err!=nil{t.Fatalf("CaptureHealth(final) error = %v",err)}
	if health.Pending!=0 || health.Failed!=1 {
		t.Fatalf("failure did not move to terminal state: %+v",health)
	}
	requeued,err:=db.RequeueFailedCaptureFailures(ctx)
	if err!=nil{t.Fatalf("RequeueFailedCaptureFailures() error = %v",err)}
	if requeued!=1{t.Fatalf("requeued count = %d, want 1",requeued)}
	claimed,err=db.ClaimDueCaptureFailures(ctx,time.Now().UTC(),2*time.Minute,10,keyring)
	if err!=nil{t.Fatalf("ClaimDueCaptureFailures(after requeue) error = %v",err)}
	if len(claimed)!=1 || claimed[0].Attempts!=1{
		t.Fatalf("manual requeue did not reset attempt count: %+v",claimed)
	}
	if err:=db.FinishCaptureFailure(ctx,"cap_runtime_1",true,"",time.Time{},2);err!=nil{
		t.Fatalf("FinishCaptureFailure(after manual requeue) error = %v",err)
	}
}

func TestCaptureFailureCanBeResolvedAndLeaseRecoversAfterExpiry(t *testing.T) {
	ctx:=context.Background()
	db,keyring,_:=openContentTestDB(t)
	now:=time.Now().UTC()
	if err:=db.SaveCaptureFailure(ctx,CaptureFailureInput{
		ID:"cap_runtime_2",EventKind:"runtime_event",Payload:[]byte(`{"Kind":"agent.turn.start"}`),
		NextAttemptAt:now.Add(-time.Second),
	},keyring);err!=nil{t.Fatalf("SaveCaptureFailure() error = %v",err)}
	claimed,err:=db.ClaimDueCaptureFailures(ctx,now,5*time.Second,10,keyring)
	if err!=nil{t.Fatalf("ClaimDueCaptureFailures() error = %v",err)}
	if len(claimed)!=1{t.Fatalf("claimed %d records, want 1",len(claimed))}
	claimed,err=db.ClaimDueCaptureFailures(ctx,now.Add(6*time.Second),5*time.Second,10,keyring)
	if err!=nil{t.Fatalf("ClaimDueCaptureFailures(expired lease) error = %v",err)}
	if len(claimed)!=1 || claimed[0].Attempts!=2 {
		t.Fatalf("expired lease was not reclaimed: %+v",claimed)
	}
	if err:=db.FinishCaptureFailure(ctx,"cap_runtime_2",true,"",time.Time{},5);err!=nil{
		t.Fatalf("FinishCaptureFailure(success) error = %v",err)
	}
	var payload []byte
	var status string
	if err:=db.sql.QueryRowContext(ctx,"SELECT sealed_payload,status FROM capture_failures WHERE id='cap_runtime_2'").Scan(&payload,&status);err!=nil{
		t.Fatalf("read resolved retry row: %v",err)
	}
	if len(payload)!=0 || status!="resolved"{t.Fatalf("resolved payload/status = %d/%q",len(payload),status)}
	if err:=db.ResolveCaptureFailure(ctx,"does-not-exist");err!=nil{t.Fatalf("idempotent ResolveCaptureFailure() error = %v",err)}
}

func TestCaptureFailureWrongKeyCannotRevealPayload(t *testing.T) {
	ctx:=context.Background()
	db,keyring,_:=openContentTestDB(t)
	now:=time.Now().UTC()
	if err:=db.SaveCaptureFailure(ctx,CaptureFailureInput{
		ID:"cap_wrong_key",EventKind:"runtime_event",Payload:[]byte("secret content"),
		NextAttemptAt:now.Add(-time.Second),
	},keyring);err!=nil{t.Fatalf("SaveCaptureFailure() error = %v",err)}
	wrong,err:=security.NewKeyring("other-key",bytes.Repeat([]byte{0x33},32))
	if err!=nil{t.Fatalf("NewKeyring() error = %v",err)}
	claimed,claimErr:=db.ClaimDueCaptureFailures(ctx,now,2*time.Minute,10,wrong)
	if claimErr!=nil{t.Fatalf("ClaimDueCaptureFailures(wrong key) error = %v",claimErr)}
	if len(claimed)!=0{t.Fatalf("wrong key returned a decrypted payload: %+v",claimed)}
	// An unreadable payload is moved to a terminal failed state, never returned as plaintext.
	health,healthErr:=db.CaptureHealth(ctx)
	if healthErr!=nil{t.Fatalf("CaptureHealth() error = %v",healthErr)}
	if health.Failed!=1{t.Fatalf("wrong-key capture payload not quarantined: %+v",health)}
}

