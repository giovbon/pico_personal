package storage

import (
	"context"
	"strings"
	"testing"
)

func TestSearchIndexesDocumentsTasksAndAttachmentsWithoutSensitiveLeaks(t *testing.T) {
	ctx := context.Background()
	db, keyring, root := openContentTestDB(t)

	if _, err := db.CreateDocument(ctx, DocumentInput{
		ID: "search-doc-normal", Title: "Orion deployment",
		Folder: "projects", Content: "Deploy the Orion service to production.",
	}, keyring); err != nil {
		t.Fatalf("create normal document: %v", err)
	}
	if _, err := db.CreateDocument(ctx, DocumentInput{
		ID: "search-doc-private", Title: "Orion private journal",
		Content: "Orion confidential journal entry.", Classification: "sensitive",
	}, keyring); err != nil {
		t.Fatalf("create sensitive document: %v", err)
	}

	documents, err := db.SearchDocuments(ctx, "Orion deployment", 10, keyring)
	if err != nil {
		t.Fatalf("SearchDocuments() error = %v", err)
	}
	if len(documents) != 1 || documents[0].ID != "search-doc-normal" {
		t.Fatalf("SearchDocuments() = %+v, want only normal document", documents)
	}
	if _, err := db.SearchDocuments(ctx, "\" OR *", 10, keyring); err != ErrEmptySearchQuery {
		t.Fatalf("SearchDocuments(punctuation) error = %v, want ErrEmptySearchQuery", err)
	}

	if _, err := db.CreateTask(ctx, TaskInput{
		ID: "search-task-normal", Title: "Review Orion deployment",
		Details: "Check production rollout.", Status: "open",
	}, keyring); err != nil {
		t.Fatalf("create normal task: %v", err)
	}
	if _, err := db.CreateTask(ctx, TaskInput{
		ID: "search-task-private", Title: "Orion confidential",
		Details: "Private details.", Classification: "secret",
	}, keyring); err != nil {
		t.Fatalf("create secret task: %v", err)
	}
	tasks, err := db.SearchTasks(ctx, "Orion deployment", 10, keyring)
	if err != nil {
		t.Fatalf("SearchTasks() error = %v", err)
	}
	if len(tasks) != 1 || tasks[0].ID != "search-task-normal" {
		t.Fatalf("SearchTasks() = %+v, want only normal task", tasks)
	}

	store, err := NewAttachmentStore(db, root+"/search-attachments")
	if err != nil {
		t.Fatalf("NewAttachmentStore() error = %v", err)
	}
	if _, err := store.Save(ctx, AttachmentInput{
		ID: "search-attachment-normal", FileName: "orion-invoice.pdf",
		MediaType: "application/pdf", Content: []byte("invoice data"),
	}, keyring); err != nil {
		t.Fatalf("save normal attachment: %v", err)
	}
	if _, err := store.Save(ctx, AttachmentInput{
		ID: "search-attachment-private", FileName: "orion-secret.pdf",
		MediaType: "application/pdf", Content: []byte("private data"),
		Classification: "sensitive",
	}, keyring); err != nil {
		t.Fatalf("save sensitive attachment: %v", err)
	}
	attachments, err := store.Search(ctx, "orion invoice", 10)
	if err != nil {
		t.Fatalf("AttachmentStore.Search() error = %v", err)
	}
	if len(attachments) != 1 || attachments[0].ID != "search-attachment-normal" {
		t.Fatalf("attachment search = %+v, want only normal attachment", attachments)
	}

	if _, err := db.UpdateDocument(ctx, DocumentInput{
		ID: "search-doc-normal", Title: "Nova deployment",
		Folder: "projects", Content: "Deploy Nova service.",
	}, keyring); err != nil {
		t.Fatalf("update document: %v", err)
	}
	documents, err = db.SearchDocuments(ctx, "Orion deployment", 10, keyring)
	if err != nil {
		t.Fatalf("SearchDocuments() after update error = %v", err)
	}
	if len(documents) != 0 {
		t.Fatalf("old document term still indexed: %+v", documents)
	}
	documents, err = db.SearchDocuments(ctx, "Nova deployment", 10, keyring)
	if err != nil {
		t.Fatalf("SearchDocuments() for new terms error = %v", err)
	}
	if len(documents) != 1 || documents[0].ID != "search-doc-normal" {
		t.Fatalf("new document terms not indexed: %+v", documents)
	}

	if err := db.DeleteDocument(ctx, "search-doc-normal"); err != nil {
		t.Fatalf("delete document: %v", err)
	}
	documents, err = db.SearchDocuments(ctx, "Nova deployment", 10, keyring)
	if err != nil {
		t.Fatalf("SearchDocuments() after delete error = %v", err)
	}
	if len(documents) != 0 {
		t.Fatalf("soft-deleted document remains indexed: %+v", documents)
	}

	if _, err := store.Save(ctx, AttachmentInput{
		ID: "search-attachment-normal-2", FileName: "invoice-2028.pdf",
		MediaType: "application/pdf", Content: []byte("another invoice"),
	}, keyring); err != nil {
		t.Fatalf("save second normal attachment: %v", err)
	}
	attachments, err = store.Search(ctx, "invoice", 10)
	if err != nil {
		t.Fatalf("search attachment after insert error = %v", err)
	}
	if len(attachments) != 2 {
		t.Fatalf("attachment search count = %d, want 2", len(attachments))
	}
	for _, item := range attachments {
		if strings.Contains(item.FileName, "secret") {
			t.Fatalf("sensitive attachment leaked into search: %+v", item)
		}
	}
}

func TestSearchRejectsInvalidLimitsAndEmptyQuery(t *testing.T) {
	ctx := context.Background()
	db, keyring, root := openContentTestDB(t)
	if _, err := db.SearchDocuments(ctx, "anything", -1, keyring); err == nil {
		t.Fatal("negative search limit was accepted")
	}
	if _, err := db.SearchTasks(ctx, "anything", -1, keyring); err == nil {
		t.Fatal("negative task search limit was accepted")
	}
	store, err := NewAttachmentStore(db, root+"/empty-search-attachments")
	if err != nil {
		t.Fatalf("NewAttachmentStore() error = %v", err)
	}
	if _, err := store.Search(ctx, "   ", 10); err != ErrEmptySearchQuery {
		t.Fatalf("empty attachment search error = %v, want ErrEmptySearchQuery", err)
	}
}
