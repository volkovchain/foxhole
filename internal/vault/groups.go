package vault

import (
	"errors"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"foxhole/internal/organize"
)

// Groups возвращает копию общего справочника групп контура.
func (v *Vault) Groups() []organize.Group {
	out := append([]organize.Group(nil), v.groups...)
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) })
	return out
}

func (v *Vault) ValidGroup(id string) bool { return id == "" || organize.GroupName(v.groups, id) != "" }

func (v *Vault) SaveGroup(id, name string) error {
	name = strings.TrimSpace(name)
	if name == "" || utf8.RuneCountInString(name) > 80 || strings.ContainsFunc(name, unicode.IsControl) {
		return errors.New("название группы должно содержать от 1 до 80 символов без управляющих символов")
	}
	next := append([]organize.Group(nil), v.groups...)
	index := -1
	for i, g := range next {
		if g.ID == id {
			index = i
		}
		if g.ID != id && strings.EqualFold(g.Name, name) {
			return errors.New("группа с таким названием уже существует")
		}
	}
	if id == "" {
		var err error
		id, err = newID()
		if err != nil {
			return err
		}
		next = append(next, organize.Group{ID: id, Name: name})
	} else {
		if index < 0 {
			return ErrNotFound
		}
		next[index].Name = name
	}
	return v.saveGroups(next)
}

// DeleteGroup атомарно удаляет определение. Ссылки на ID становятся «без группы»
// во всех разделах без частичной перезаписи нескольких зашифрованных файлов.
func (v *Vault) DeleteGroup(id string) error {
	next := append([]organize.Group(nil), v.groups...)
	for i, g := range next {
		if g.ID == id {
			return v.saveGroups(append(next[:i], next[i+1:]...))
		}
	}
	return ErrNotFound
}

func (v *Vault) saveGroups(groups []organize.Group) error {
	if err := v.saveModel(fileModel{SchemaVersion: 2, Records: v.Records, Groups: groups}); err != nil {
		return err
	}
	v.groups = groups
	return nil
}

func validateGroups(groups []organize.Group) error {
	ids, names := map[string]bool{}, map[string]bool{}
	for _, g := range groups {
		name := strings.TrimSpace(g.Name)
		if g.ID == "" || g.ID == "-" || ids[g.ID] || names[strings.ToLower(name)] || name == "" || name != g.Name || utf8.RuneCountInString(name) > 80 || strings.ContainsFunc(name, unicode.IsControl) {
			return errors.New("vault: invalid groups")
		}
		ids[g.ID], names[strings.ToLower(name)] = true, true
	}
	return nil
}

// FilterLabels объединяет текстовый поиск, группу и все выбранные теги.
func (v *Vault) FilterLabels(query, group string, tags []string) []Record {
	var out []Record
	for _, r := range v.Filter(query, "") {
		if organize.Match(v.groups, organize.Labels{GroupID: r.GroupID, Tags: r.Tags}, group, tags) {
			out = append(out, r)
		}
	}
	return out
}
