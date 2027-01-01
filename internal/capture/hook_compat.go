package capture

import "encoding/json"

// UnmarshalJSON accepts both the original exported Go field names and the
// current process-hook snake_case metadata fields.
func (meta *hookMeta) UnmarshalJSON(data []byte) error {
	type legacyMeta hookMeta
	var legacy legacyMeta
	if err := json.Unmarshal(data, &legacy); err != nil {
		return err
	}
	var snake struct {
		AgentID      string `json:"agent_id"`
		TurnID       string `json:"turn_id"`
		ParentTurnID string `json:"parent_turn_id"`
		SessionKey   string `json:"session_key"`
		Iteration    int    `json:"iteration"`
		TracePath    string `json:"trace_path"`
		Source       string `json:"source"`
	}
	if err := json.Unmarshal(data, &snake); err != nil {
		return err
	}
	*meta = hookMeta(legacy)
	if meta.AgentID == "" {
		meta.AgentID = snake.AgentID
	}
	if meta.TurnID == "" {
		meta.TurnID = snake.TurnID
	}
	if meta.ParentTurnID == "" {
		meta.ParentTurnID = snake.ParentTurnID
	}
	if meta.SessionKey == "" {
		meta.SessionKey = snake.SessionKey
	}
	if meta.Iteration == 0 {
		meta.Iteration = snake.Iteration
	}
	if meta.TracePath == "" {
		meta.TracePath = snake.TracePath
	}
	if meta.Source == "" {
		meta.Source = snake.Source
	}
	return nil
}
