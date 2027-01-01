package capture

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/giovbon/pico_personal/internal/security"
	"github.com/giovbon/pico_personal/internal/storage"
)

func TestRuntimeEventPersistenceFailureIsEncryptedAndReplayed(t *testing.T) {
	recorder, _, keyring, path := newTestRecorder(t)
	rawDB := openReadDB(t,path)
	ctx:=context.Background()
	if _,err:=rawDB.ExecContext(ctx,
		"CREATE TRIGGER fail_interaction_capture BEFORE INSERT ON interaction_events BEGIN SELECT RAISE(FAIL,'simulated persistence outage'); END");err!=nil{
		t.Fatalf("create failure trigger: %v",err)
	}
	event:=RuntimeEvent{
		ID:"retry-runtime-001",Kind:"agent.turn.start",Time:time.Now().UTC(),Scope:testScope(),
		Payload:json.RawMessage(`{"UserMessage":"Private retry phrase pessoa@example.com","MediaCount":0}`),
	}
	queued,err:=recorder.RecordRuntimeEventTracked(ctx,event)
	if err!=nil{t.Fatalf("RecordRuntimeEventTracked() error = %v",err)}
	if !queued{t.Fatal("failed runtime event was not queued")}

	var sealed []byte
	var keyID,status string
	if err:=rawDB.QueryRowContext(ctx,
		"SELECT sealed_payload,encryption_key_id,status FROM capture_failures WHERE event_kind='runtime_event'").
		Scan(&sealed,&keyID,&status);err!=nil{
		t.Fatalf("read queued capture failure: %v",err)
	}
	if len(sealed)==0 || keyID!="test-v1" || status!="pending"{
		t.Fatalf("unexpected queued failure: sealed=%d key=%q status=%q",len(sealed),keyID,status)
	}
	if strings.Contains(string(sealed),"Private retry phrase") || strings.Contains(string(sealed),"pessoa@example.com"){
		t.Fatal("queued event payload is present in plaintext")
	}
	var count int
	if err:=rawDB.QueryRowContext(ctx,"SELECT COUNT(*) FROM interaction_events").Scan(&count);err!=nil{
		t.Fatalf("count events before retry: %v",err)
	}
	if count!=0{t.Fatalf("event was persisted despite test trigger: %d",count)}

	if _,err:=rawDB.ExecContext(ctx,"DROP TRIGGER fail_interaction_capture");err!=nil{
		t.Fatalf("drop failure trigger: %v",err)
	}
	if _,err:=rawDB.ExecContext(ctx,
		"UPDATE capture_failures SET next_attempt_at=? WHERE event_kind='runtime_event'",
		time.Now().UTC().Add(-time.Second).Format(time.RFC3339Nano));err!=nil{
		t.Fatalf("make retry due: %v",err)
	}
	retried,err:=recorder.RetryPendingCaptureFailures(ctx,10,5)
	if err!=nil{t.Fatalf("RetryPendingCaptureFailures() error = %v",err)}
	if retried.Claimed!=1 || retried.Succeeded!=1 || retried.Failed!=0{
		t.Fatalf("retry result = %+v",retried)
	}
	if err:=rawDB.QueryRowContext(ctx,"SELECT COUNT(*) FROM interaction_events WHERE event_type='user_message'").Scan(&count);err!=nil{
		t.Fatalf("count events after retry: %v",err)
	}
	if count!=1{t.Fatalf("persisted user event count = %d, want 1",count)}
	var content sql.NullString
	var eventSealed []byte
	var eventKeyID string
	if err:=rawDB.QueryRowContext(ctx,
		"SELECT content,sealed_payload,encryption_key_id FROM interaction_events WHERE event_type='user_message'").
		Scan(&content,&eventSealed,&eventKeyID);err!=nil{
		t.Fatalf("read replayed event: %v",err)
	}
	if content.Valid || len(eventSealed)==0 || eventKeyID!=keyring.KeyID(){
		t.Fatalf("sensitive replay was not encrypted: content_valid=%v sealed=%d key=%q",content.Valid,len(eventSealed),eventKeyID)
	}
	aad,err:=security.AssociatedData("interaction_events","evt_retry-runtime-001")
	if err!=nil{t.Fatalf("AssociatedData() error = %v",err)}
	plaintext,err:=keyring.Decrypt(eventKeyID,eventSealed,aad)
	if err!=nil{t.Fatalf("Decrypt() replayed event error = %v",err)}
	var replayed struct{ Content string `json:"content"` }
	if err:=json.Unmarshal(plaintext,&replayed);err!=nil{
		t.Fatalf("decode replayed sensitive event: %v",err)
	}
	if !strings.Contains(replayed.Content,"Private retry phrase"){
		t.Fatalf("replayed event content missing: %q",replayed.Content)
	}
	if err:=rawDB.QueryRowContext(ctx,"SELECT status FROM capture_failures WHERE event_kind='runtime_event'").Scan(&status);err!=nil{
		t.Fatalf("read final retry status: %v",err)
	}
	if status!="resolved"{t.Fatalf("capture retry status = %q, want resolved",status)}
	var resolvedPayload []byte
	if err:=rawDB.QueryRowContext(ctx,"SELECT sealed_payload FROM capture_failures WHERE event_kind='runtime_event'").Scan(&resolvedPayload);err!=nil{
		t.Fatalf("read cleared retry payload: %v",err)
	}
	if len(resolvedPayload)!=0{t.Fatalf("resolved payload was retained: %d bytes",len(resolvedPayload))}
}

func TestAfterToolPersistenceFailureIsQueuedAndReplayed(t *testing.T) {
	recorder, _, _, path := newTestRecorder(t)
	rawDB:=openReadDB(t,path)
	ctx:=context.Background()
	if _,err:=rawDB.ExecContext(ctx,
		"CREATE TRIGGER fail_tool_event BEFORE INSERT ON interaction_events BEGIN SELECT RAISE(FAIL,'simulated persistence outage'); END");err!=nil{
		t.Fatalf("create failure trigger: %v",err)
	}
	payload:=afterToolPayload{
		Meta:hookMeta{
			AgentID:"main",TurnID:"turn-after-tool-retry",
			SessionKey:"telegram:bot:direct:987654",Iteration:1,
			TracePath:"main/turn-1/tool-1",
		},
		Context:&hookContext{Inbound:&hookInbound{Channel:"telegram",Account:"bot",ChatID:"987654"}},
		Tool:"calendar_list",
		Arguments:map[string]any{"calendar":"personal"},
		Result:&hookToolResult{ForLLM:"Found one personal appointment",ForUser:"Found one appointment"},
		Duration:25*time.Millisecond,
	}
	queued,err:=recorder.RecordAfterToolTracked(ctx,payload)
	if err!=nil{t.Fatalf("RecordAfterToolTracked() error = %v",err)}
	if !queued{t.Fatal("failed after_tool result was not queued")}
	if _,err:=rawDB.ExecContext(ctx,"DROP TRIGGER fail_tool_event");err!=nil{
		t.Fatalf("drop failure trigger: %v",err)
	}
	if _,err:=rawDB.ExecContext(ctx,
		"UPDATE capture_failures SET next_attempt_at=? WHERE event_kind='after_tool'",
		time.Now().UTC().Add(-time.Second).Format(time.RFC3339Nano));err!=nil{
		t.Fatalf("make after_tool retry due: %v",err)
	}
	result,err:=recorder.RetryPendingCaptureFailures(ctx,10,5)
	if err!=nil{t.Fatalf("RetryPendingCaptureFailures() error = %v",err)}
	if result.Claimed!=1 || result.Succeeded!=1{
		t.Fatalf("after_tool retry result = %+v",result)
	}
	var count int
	if err:=rawDB.QueryRowContext(ctx,"SELECT COUNT(*) FROM tool_runs WHERE tool_name='calendar_list'").Scan(&count);err!=nil{
		t.Fatalf("count replayed tool runs: %v",err)
	}
	if count!=1{t.Fatalf("replayed tool run count = %d, want 1",count)}
}

func TestMalformedQueuedRuntimeEventBecomesTerminal(t *testing.T) {
	recorder, _, keyring, _ := newTestRecorder(t)
	ctx:=context.Background()
	if err:=recorder.db.SaveCaptureFailure(ctx,storage.CaptureFailureInput{
		ID:"cap_invalid_payload",EventKind:"runtime_event",
		Payload:[]byte("not-json"),
		LastErrorCode:"runtime_event_persist_failed",
		NextAttemptAt:time.Now().UTC().Add(-time.Second),
	},keyring);err!=nil{
		t.Fatalf("SaveCaptureFailure() error = %v",err)
	}
	result,err:=recorder.RetryPendingCaptureFailures(ctx,10,5)
	if err!=nil{t.Fatalf("RetryPendingCaptureFailures() error = %v",err)}
	if result.Claimed!=1 || result.Failed!=1 || result.Rescheduled!=0{
		t.Fatalf("malformed capture retry result = %+v",result)
	}
	health,err:=recorder.db.CaptureHealth(ctx)
	if err!=nil{t.Fatalf("CaptureHealth() error = %v",err)}
	if health.Pending!=0 || health.Failed!=1{
		t.Fatalf("malformed payload was not terminal: %+v",health)
	}
}
