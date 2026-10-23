// Package organize задаёт общие правила групп и тегов для данных контура.
package organize

import (
	"sort"
	"strings"
)

type Group struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type Labels struct {
	GroupID string   `json:"group_id,omitempty"`
	Tags    []string `json:"tags,omitempty"`
}

// Tags убирает пустые значения и дубли без учёта регистра, сохраняя первое написание.
func Tags(values []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, value := range values {
		value = strings.TrimSpace(value)
		key := strings.ToLower(value)
		if value != "" && !seen[key] {
			out = append(out, value)
			seen[key] = true
		}
	}
	return out
}

func ParseTags(value string) []string { return Tags(strings.Split(value, ",")) }
func SortedTags(values []string) []string {
	out := Tags(values)
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i]) < strings.ToLower(out[j]) })
	return out
}

func GroupName(groups []Group, id string) string {
	for _, group := range groups {
		if group.ID == id {
			return group.Name
		}
	}
	return ""
}

// EffectiveGroup трактует ссылки на удалённую группу как отсутствие группы.
// Новый ID никогда не зависит от имени: повторное создание группы не возвращает записи в неё.
func EffectiveGroup(groups []Group, id string) string {
	if GroupName(groups, id) == "" {
		return ""
	}
	return id
}

// Match объединяет группу и все выбранные теги через И. "-" означает «без группы».
func Match(groups []Group, labels Labels, group string, tags []string) bool {
	current := EffectiveGroup(groups, labels.GroupID)
	if group == "-" {
		if current != "" {
			return false
		}
	} else if group != "" && current != group {
		return false
	}
	for _, wanted := range Tags(tags) {
		found := false
		for _, tag := range labels.Tags {
			if strings.EqualFold(strings.TrimSpace(tag), wanted) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}
