package notetools

import (
	"strings"

	"gopkg.in/yaml.v3"
)

// Rewrite only the frontmatter. The Markdown suffix stays byte-for-byte intact.
func addTags(body, raw string) (string, error) {
	newline := "\n"
	if strings.HasPrefix(body, "---\r\n") {
		newline = "\r\n"
	}
	root := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	suffix := body
	if rest, ok := strings.CutPrefix(body, "---"+newline); ok {
		var header strings.Builder
		for {
			line, tail, more := strings.Cut(rest, newline)
			if line == "---" {
				suffix = tail
				break
			}
			if !more {
				return "", invalid
			}
			header.WriteString(line + "\n")
			rest = tail
		}
		var doc yaml.Node
		if err := yaml.Unmarshal([]byte(header.String()), &doc); err != nil {
			return "", invalid
		}
		if len(doc.Content) > 0 {
			root = doc.Content[0]
		}
		if root.Kind != yaml.MappingNode {
			return "", invalid
		}
	}
	var tags *yaml.Node
	for i := 0; i < len(root.Content); i += 2 {
		if root.Content[i].Value == "tags" {
			if tags != nil {
				return "", invalid
			}
			tags = root.Content[i+1]
		}
	}
	if tags == nil {
		tags = &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		root.Content = append(root.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "tags"}, tags)
	}
	if tags.Kind == yaml.ScalarNode {
		if tags.Tag != "!!str" && tags.Tag != "!!null" {
			return "", invalid
		}
		prev := tags.Value
		if tags.Tag == "!!null" {
			prev = ""
		}
		tags.Kind = yaml.SequenceNode
		tags.Tag = "!!seq"
		tags.Value = ""
		tags.Style = 0
		if prev != "" {
			raw = prev + "," + raw
		}
	}
	if tags.Kind != yaml.SequenceNode {
		return "", invalid
	}
	seen := map[string]bool{}
	for _, v := range tags.Content {
		if v.Kind != yaml.ScalarNode {
			return "", invalid
		}
		seen[strings.ToLower(v.Value)] = true
	}
	changed := false
	for _, t := range strings.Split(raw, ",") {
		t = strings.TrimSpace(t)
		if t == "" || strings.ContainsAny(t, "\r\n") {
			return "", invalid
		}
		key := strings.ToLower(t)
		if !seen[key] {
			tags.Content = append(tags.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: t})
			seen[key] = true
			changed = true
		}
	}
	if !changed {
		return body, nil
	}
	data, err := yaml.Marshal(root)
	if err != nil {
		return "", err
	}
	return "---" + newline + strings.ReplaceAll(string(data), "\n", newline) + "---" + newline + suffix, nil
}
