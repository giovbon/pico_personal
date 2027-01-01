package approval

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/giovbon/pico_personal/internal/policy"
	"github.com/giovbon/pico_personal/internal/security"
	"github.com/giovbon/pico_personal/internal/storage"
)

const telegramAPIBase = "https://api.telegram.org"

// TelegramBot sends encrypted-at-rest approval requests to one configured
// owner and accepts only callbacks originating from that owner's private chat.
type TelegramBot struct {
	db       *storage.DB
	keyring  *security.Keyring
	token    string
	ownerID  int64
	client   *http.Client
}

func NewTelegramBot(db *storage.DB, keyring *security.Keyring, token, ownerID string) (*TelegramBot, error) {
	if db == nil || keyring == nil {
		return nil, errors.New("Telegram approval bot requires storage and keyring")
	}
	token = strings.TrimSpace(token)
	if token == "" {
		return nil, errors.New("PICO_PERSONAL_TELEGRAM_APPROVAL_BOT_TOKEN is required")
	}
	if strings.ContainsAny(token, "/?#\\") {
		return nil, errors.New("Telegram bot token contains invalid URL characters")
	}
	normalizedOwner, err := normalizeOwnerID(ownerID)
	if err != nil {
		return nil, err
	}
	parsedOwnerID, err := strconv.ParseInt(normalizedOwner, 10, 64)
	if err != nil || parsedOwnerID <= 0 {
		return nil, errors.New("Telegram owner ID must be a positive numeric user ID")
	}
	return &TelegramBot{
		db: db, keyring: keyring, token: token, ownerID: parsedOwnerID,
		client: &http.Client{Timeout: 35 * time.Second},
	}, nil
}

// Run starts the long-polling approval worker. Use a dedicated bot token;
// PicoClaw's Telegram bot must keep its own update stream.
func (b *TelegramBot) Run(ctx context.Context, diagnostics *slog.Logger) error {
	if b == nil || b.db == nil || b.keyring == nil || b.client == nil {
		return errors.New("Telegram approval bot is not initialized")
	}
	if diagnostics == nil {
		diagnostics = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	var me telegramUser
	if err := b.call(ctx, "getMe", map[string]any{}, &me); err != nil {
		return errors.New("Telegram approval bot authentication failed; verify its dedicated bot token")
	}
	var webhook struct {
		URL string `json:"url"`
	}
	if err := b.call(ctx, "getWebhookInfo", map[string]any{}, &webhook); err != nil {
		return errors.New("could not verify the Telegram approval bot update mode")
	}
	if webhook.URL != "" {
		return errors.New("Telegram approval bot has a webhook configured; remove it before using long polling")
	}
	diagnostics.Info(fmt.Sprintf("Telegram approval bot is running as @%s", me.Username))

	go b.dispatchLoop(ctx, diagnostics)
	var offset int64
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		var updates []telegramUpdate
		err := b.call(ctx, "getUpdates", map[string]any{
			"offset": offset, "timeout": 20,
			"allowed_updates": []string{"message", "callback_query"},
		}, &updates)
		if err != nil {
			diagnostics.Warn(fmt.Sprintf("Telegram approval polling failed; retrying without exposing bot credentials"))
			if !waitContext(ctx, 2*time.Second) {
				return ctx.Err()
			}
			continue
		}
		for _, update := range updates {
			if update.UpdateID >= offset {
				offset = update.UpdateID + 1
			}
			b.handleUpdate(ctx, update, diagnostics)
		}
	}
}

func (b *TelegramBot) dispatchLoop(ctx context.Context, diagnostics *slog.Logger) {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		if err := ctx.Err(); err != nil {
			return
		}
		b.dispatchPending(ctx, diagnostics)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (b *TelegramBot) dispatchPending(ctx context.Context, diagnostics *slog.Logger) {
	now := time.Now().UTC()
	requests, err := b.db.ListApprovalRequestsForNotification(ctx, now, 20*time.Second, 20)
	if err != nil {
		diagnostics.Warn(fmt.Sprintf("could not list Telegram approval requests"))
		return
	}
	for _, request := range requests {
		// Claim the notification attempt before making the network call. A failed
		// delivery can be retried after 20 seconds; a successful one records its
		// message ID so the same request is not sent repeatedly.
		claimed, err := b.db.MarkApprovalNotificationAttempt(ctx, request.ID, time.Now().UTC(), nil)
		if err != nil {
			diagnostics.Warn(fmt.Sprintf("could not claim Telegram approval notification"))
			continue
		}
		if !claimed {
			continue
		}
		message, err := b.buildApprovalMessage(request)
		if err != nil {
			auditID, auditErr := randomID("audit_")
			if auditErr == nil {
				_, auditErr = b.db.CancelApprovalRequest(ctx, request.ID, auditID, time.Now().UTC())
			}
			diagnostics.Warn(fmt.Sprintf("approval request %s could not be safely previewed and remains blocked", request.ID))
			if auditErr != nil {
				diagnostics.Warn(fmt.Sprintf("could not close unpreviewable approval request %s", request.ID))
			}
			continue
		}
		var sent telegramMessage
		if err := b.call(ctx, "sendMessage", map[string]any{
			"chat_id": b.ownerID,
			"text": message,
			"reply_markup": map[string]any{
				"inline_keyboard": [][]map[string]string{{
					{"text": "✓ Aprovar", "callback_data": "a:" + request.ID},
					{"text": "✕ Rejeitar", "callback_data": "r:" + request.ID},
				}},
			},
			"disable_web_page_preview": true,
			"protect_content": true,
		}, &sent); err != nil {
			diagnostics.Warn(fmt.Sprintf("could not deliver Telegram approval request %s; it will be retried", request.ID))
			continue
		}
		messageID := sent.MessageID
		if _, err := b.db.MarkApprovalNotificationAttempt(ctx, request.ID, time.Now().UTC(), &messageID); err != nil {
			diagnostics.Warn(fmt.Sprintf("Telegram approval request %s was sent but its message reference could not be saved", request.ID))
		}
	}
}

func (b *TelegramBot) buildApprovalMessage(request storage.ApprovalRequestRecord) (string, error) {
	aad, err := security.AssociatedData("approval_request", request.ID+":"+request.OperationDigest)
	if err != nil {
		return "", err
	}
	operation, err := b.keyring.Decrypt(request.EncryptionKeyID, request.SealedOperation, aad)
	if err != nil {
		return "", err
	}
	defer wipeBytes(operation)

	var preview struct {
		Tool      string          `json:"tool"`
		Action    string          `json:"action"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(operation, &preview); err != nil {
		return "", fmt.Errorf("decode encrypted approval operation: %w", err)
	}
	if preview.Tool != request.Tool || preview.Action != request.Action ||
		policy.ComputeOperationDigest(operation) != request.OperationDigest {
		return "", errors.New("encrypted operation does not match its authenticated metadata or digest")
	}

	argumentsText := "{}"
	if len(preview.Arguments) > 0 {
		var pretty bytes.Buffer
		if err := json.Indent(&pretty, preview.Arguments, "", "  "); err != nil {
			return "", fmt.Errorf("format approval arguments: %w", err)
		}
		argumentsText = pretty.String()
	}
	if sanitized, found := security.RedactSecrets(argumentsText); found {
		argumentsText = sanitized
	}
	if len(argumentsText) > 3000 {
		return "", errors.New("approval arguments exceed Telegram's safe preview size; operation remains blocked")
	}

	classification := "normal"
	if request.Classification == "sensitive" {
		classification = "sensível"
	}
	message := strings.Join([]string{
		"Solicitação de aprovação do PicoPersonal",
		"",
		fmt.Sprintf("Ferramenta: %s", request.Tool),
		fmt.Sprintf("Ação: %s", request.Action),
		fmt.Sprintf("Classificação: %s", classification),
		"",
		"Argumentos exatos da operação:",
		argumentsText,
		"",
		fmt.Sprintf("A autorização vale apenas para esta operação e expira às %s UTC.", request.ExpiresAt.UTC().Format("15:04:05")),
	}, "\n")
	return message, nil
}

func (b *TelegramBot) handleUpdate(ctx context.Context, update telegramUpdate, diagnostics *slog.Logger) {
	if update.Message != nil {
		message := update.Message
		if message.From.ID == b.ownerID && message.Chat.ID == b.ownerID &&
			message.Chat.Type == "private" && strings.HasPrefix(strings.TrimSpace(message.Text), "/start") {
			_, err := b.sendMessage(ctx, b.ownerID,
				"Bot de aprovação do PicoPersonal ativo. As solicitações de operações protegidas aparecerão aqui com botões para aprovar ou rejeitar.")
			if err != nil {
				diagnostics.Warn(fmt.Sprintf("could not acknowledge Telegram approval bot startup"))
			}
		}
		return
	}
	if update.CallbackQuery == nil {
		return
	}
	callback := update.CallbackQuery
	if !isOwnerPrivateCallback(callback, b.ownerID) {
		b.answerCallback(ctx, callback.ID, "Não autorizado.", true)
		return
	}
	action, requestID, ok := parseApprovalCallback(callback.Data)
	if !ok {
		b.answerCallback(ctx, callback.ID, "Botão inválido ou expirado.", true)
		return
	}

	status := "rejected"
	answer := "Solicitação rejeitada."
	statusLine := "\n\n✕ Rejeitada pelo proprietário."
	if action == "approve" {
		status = "approved"
		answer = "Solicitação aprovada."
		statusLine = "\n\n✓ Aprovada pelo proprietário."
	}
	auditID, err := randomID("audit_")
	if err != nil {
		b.answerCallback(ctx, callback.ID, "Não foi possível registrar a decisão.", true)
		return
	}
	request, err := b.db.GetApprovalRequest(ctx, requestID)
	if err != nil || request.Status != "pending" {
		b.answerCallback(ctx, callback.ID, "Solicitação expirada ou já processada.", true)
		return
	}
	decidedAt := time.Now().UTC()
	decisionProof, err := b.keyring.Token(
		"approval-decision:"+requestID,
		approvalDecisionMaterial(status, "telegram_owner", request.OperationDigest, decidedAt),
	)
	if err != nil {
		b.answerCallback(ctx, callback.ID, "Não foi possível autenticar a decisão.", true)
		return
	}
	decided, err := b.db.DecideApprovalRequest(
		ctx, requestID, status, "telegram_owner", auditID, decisionProof, request.OperationDigest, decidedAt,
	)
	if err != nil {
		diagnostics.Warn(fmt.Sprintf("could not persist Telegram approval decision for %s", requestID))
		b.answerCallback(ctx, callback.ID, "Erro ao registrar a decisão.", true)
		return
	}
	if !decided {
		answer = "Solicitação expirada ou já processada."
		statusLine = "\n\n⌛ Solicitação expirada ou já processada."
	}
	b.answerCallback(ctx, callback.ID, answer, false)
	if callback.Message != nil {
		_, _ = b.callResult(ctx, "editMessageText", map[string]any{
			"chat_id": callback.Message.Chat.ID,
			"message_id": callback.Message.MessageID,
			"text": truncateUTF8(callback.Message.Text, 3200) + statusLine,
			"reply_markup": map[string]any{"inline_keyboard": [][]map[string]string{}},
		})
	}
}

func (b *TelegramBot) sendMessage(ctx context.Context, chatID int64, message string) (telegramMessage, error) {
	var sent telegramMessage
	err := b.call(ctx, "sendMessage", map[string]any{
		"chat_id": chatID, "text": message, "disable_web_page_preview": true,
	}, &sent)
	return sent, err
}

func (b *TelegramBot) answerCallback(ctx context.Context, callbackID, message string, alert bool) {
	_ = b.call(ctx, "answerCallbackQuery", map[string]any{
		"callback_query_id": callbackID, "text": message, "show_alert": alert,
	}, nil)
}

func (b *TelegramBot) callResult(ctx context.Context, method string, payload any) (json.RawMessage, error) {
	var result json.RawMessage
	err := b.call(ctx, method, payload, &result)
	return result, err
}

func (b *TelegramBot) call(ctx context.Context, method string, payload any, target any) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("encode Telegram %s request: %w", method, err)
	}
	url := telegramAPIBase + "/bot" + b.token + "/" + method
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("build Telegram %s request: %w", method, err)
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := b.client.Do(request)
	if err != nil {
		// http.Client errors can contain the full URL, including the bot token.
		return fmt.Errorf("Telegram %s request failed", method)
	}
	defer response.Body.Close()
	responseBody, err := io.ReadAll(io.LimitReader(response.Body, 4*1024*1024))
	if err != nil {
		return fmt.Errorf("read Telegram %s response", method)
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return fmt.Errorf("Telegram %s returned HTTP %d", method, response.StatusCode)
	}
	var envelope struct {
		OK     bool            `json:"ok"`
		Result json.RawMessage `json:"result"`
	}
	if err := json.Unmarshal(responseBody, &envelope); err != nil || !envelope.OK {
		return fmt.Errorf("Telegram %s was rejected by the Bot API", method)
	}
	if target != nil && len(envelope.Result) > 0 {
		if err := json.Unmarshal(envelope.Result, target); err != nil {
			return fmt.Errorf("decode Telegram %s response", method)
		}
	}
	return nil
}

type telegramUser struct {
	ID       int64  `json:"id"`
	Username string `json:"username"`
}

type telegramChat struct {
	ID   int64  `json:"id"`
	Type string `json:"type"`
}

type telegramMessage struct {
	MessageID int64       `json:"message_id"`
	From      telegramUser `json:"from"`
	Chat      telegramChat `json:"chat"`
	Text      string      `json:"text"`
}

type telegramCallbackQuery struct {
	ID      string           `json:"id"`
	From    telegramUser     `json:"from"`
	Message *telegramMessage `json:"message"`
	Data    string           `json:"data"`
}

type telegramUpdate struct {
	UpdateID      int64                  `json:"update_id"`
	Message       *telegramMessage       `json:"message"`
	CallbackQuery *telegramCallbackQuery `json:"callback_query"`
}

func parseApprovalCallback(data string) (action, requestID string, ok bool) {
	parts := strings.SplitN(data, ":", 2)
	if len(parts) != 2 {
		return "", "", false
	}
	switch parts[0] {
	case "a":
		action = "approve"
	case "r":
		action = "reject"
	default:
		return "", "", false
	}
	requestID = parts[1]
	if len(requestID) != len("apr_")+32 || !strings.HasPrefix(requestID, "apr_") {
		return "", "", false
	}
	for _, r := range strings.TrimPrefix(requestID, "apr_") {
		if !(r >= '0' && r <= '9') && !(r >= 'a' && r <= 'f') {
			return "", "", false
		}
	}
	return action, requestID, true
}

func truncateUTF8(value string, maxBytes int) string {
	if len(value) <= maxBytes {
		return value
	}
	cut := maxBytes
	for cut > 0 && (value[cut]&0xc0) == 0x80 {
		cut--
	}
	return value[:cut]
}

func wipeBytes(value []byte) {
	for i := range value {
		value[i] = 0
	}
}

func waitContext(ctx context.Context, delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func isOwnerPrivateCallback(callback *telegramCallbackQuery, ownerID int64) bool {
	return callback != nil && callback.From.ID == ownerID &&
		callback.Message != nil && callback.Message.Chat.ID == ownerID &&
		callback.Message.Chat.Type == "private"
}
