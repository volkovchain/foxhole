package links

import (
	"os"
	"path/filepath"
	"testing"

	"foxhole/internal/crypto"
	"foxhole/internal/organize"
)

func TestGroupsPersistenceAndWriteFailure(t *testing.T) {
	path, key := tmpLinks(t), newDEK(t)
	s, err := Create(path, key)
	if err != nil {
		t.Fatal(err)
	}
	l, err := s.Add(Link{Title: "Link", URL: "https://example.test", GroupID: "g", Tags: []string{" Work ", "work", "prod"}})
	if err != nil {
		t.Fatal(err)
	}
	s, err = Open(path, key)
	if err != nil {
		t.Fatal(err)
	}
	groups := []organize.Group{{ID: "g", Name: "Работа"}}
	if len(s.FilterLabels("example", "g", []string{"work", "prod"}, groups)) != 1 || len(s.FilterLabels("", "g", []string{"work", "missing"}, groups)) != 0 {
		t.Fatal("неверный фильтр")
	}
	if len(s.FilterLabels("", "-", nil, nil)) != 1 {
		t.Fatal("удалённая группа не стала отсутствующей")
	}
	s.path = filepath.Join(t.TempDir(), "missing", "links.dat")
	l.GroupID = "other"
	if s.Update(l) == nil {
		t.Fatal("ожидалась ошибка записи")
	}
	if s.List()[0].GroupID != "g" {
		t.Fatal("update изменил RAM после ошибки")
	}
	if s.Delete(l.ID) == nil || len(s.List()) != 1 {
		t.Fatal("delete изменил RAM после ошибки")
	}
	if _, err = s.Add(Link{Title: "new"}); err == nil || len(s.List()) != 1 {
		t.Fatal("add изменил RAM после ошибки")
	}
}

func TestGroupsSchemaCompatibility(t *testing.T) {
	for _, tc := range []struct {
		plain string
		valid bool
	}{
		{`{"links":[{"id":"old","title":"old","url":"https://example.test","tags":["legacy"]}]}`, true},
		{`{"schema_version":99,"links":[]}`, false},
		{`{"schema_version":2,"links":[{"group_id":[]}]}`, false},
	} {
		path, key := tmpLinks(t), newDEK(t)
		blob, err := crypto.EncryptDomain(key, "links-v1", []byte(tc.plain))
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(path, blob, 0600); err != nil {
			t.Fatal(err)
		}
		s, err := Open(path, key)
		if (err == nil) != tc.valid {
			t.Fatalf("valid=%v err=%v", tc.valid, err)
		}
		if tc.valid && len(s.FilterLabels("", "-", []string{"legacy"}, nil)) != 1 {
			t.Fatal("legacy изменился")
		}
	}
}
