package vault

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"foxhole/internal/crypto"
)

func TestGroupsLifecycleAndPersistence(t *testing.T) {
	path, key := tmpVault(t), newDEK(t)
	v, err := Create(path, key)
	if err != nil {
		t.Fatal(err)
	}
	if err = v.SaveGroup("", " Работа "); err != nil {
		t.Fatal(err)
	}
	id := v.Groups()[0].ID
	for _, name := range []string{"работа", " ", "bad\nname"} {
		if v.SaveGroup("", name) == nil {
			t.Fatalf("принято имя %q", name)
		}
	}
	if v.SaveGroup("missing", "x") == nil {
		t.Fatal("переименована неизвестная группа")
	}
	r, err := v.Add(Record{Title: "Account", Secret: "private", GroupID: id, Tags: []string{" Work ", "work", "prod"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Tags) != 2 {
		t.Fatal(r.Tags)
	}
	if len(v.FilterLabels("account", id, []string{"WORK", "prod"})) != 1 || len(v.FilterLabels("private", id, nil)) != 0 || len(v.FilterLabels("", id, []string{"work", "absent"})) != 0 {
		t.Fatal("неверная фильтрация")
	}
	if err = v.SaveGroup(id, "Проекты"); err != nil {
		t.Fatal(err)
	}
	v, err = Open(path, key)
	if err != nil {
		t.Fatal(err)
	}
	if v.Groups()[0].Name != "Проекты" || len(v.FilterLabels("", id, nil)) != 1 {
		t.Fatal("не сохранились привязки")
	}
	cp := v.Groups()
	cp[0].Name = "bad"
	if v.Groups()[0].Name == "bad" {
		t.Fatal("утечка ссылки на справочник")
	}
	if err = v.DeleteGroup(id); err != nil {
		t.Fatal(err)
	}
	if len(v.FilterLabels("", "-", []string{"prod"})) != 1 || len(v.List()) != 1 {
		t.Fatal("удаление группы затронуло запись")
	}
	if err = v.SaveGroup("", "Проекты"); err != nil {
		t.Fatal(err)
	}
	if len(v.FilterLabels("", v.Groups()[0].ID, nil)) != 0 {
		t.Fatal("повторное имя восстановило старую привязку")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte("Проекты")) || bytes.Contains(data, []byte("private")) {
		t.Fatal("plaintext на диске")
	}
	if _, err = Open(path, newDEK(t)); err == nil {
		t.Fatal("неверный DEK принят")
	}
}

func TestGroupsWriteFailure(t *testing.T) {
	v, err := Create(tmpVault(t), newDEK(t))
	if err != nil {
		t.Fatal(err)
	}
	if err = v.SaveGroup("", "original"); err != nil {
		t.Fatal(err)
	}
	id := v.Groups()[0].ID
	v.path = filepath.Join(t.TempDir(), "missing", "vault.dat")
	if v.SaveGroup(id, "changed") == nil || v.Groups()[0].Name != "original" {
		t.Fatal("rename изменил RAM при сбое записи")
	}
	if v.DeleteGroup(id) == nil || len(v.Groups()) != 1 {
		t.Fatal("delete изменил RAM при сбое записи")
	}
}

func TestGroupsSchemaCompatibility(t *testing.T) {
	for _, tc := range []struct {
		plain string
		valid bool
	}{
		{`{"records":[{"id":"old","title":"old","tags":["legacy"]}]}`, true},
		{`{"schema_version":99,"records":[]}`, false},
		{`{"schema_version":2,"records":[],"groups":[{"id":"a","name":"A"},{"id":"a","name":"B"}]}`, false},
		{`{"schema_version":2,"records":[],"groups":[{"id":"a","name":"A"},{"id":"b","name":"a"}]}`, false},
		{`{"schema_version":2,"records":[],"groups":[{"id":"a","name":"A","unexpected":true}]}`, false},
	} {
		key, path := newDEK(t), tmpVault(t)
		blob, err := crypto.EncryptDomain(key, "vault-v1", []byte(tc.plain))
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(path, blob, 0600); err != nil {
			t.Fatal(err)
		}
		v, err := Open(path, key)
		if (err == nil) != tc.valid {
			t.Fatalf("valid=%v err=%v", tc.valid, err)
		}
		if tc.valid {
			if len(v.Groups()) != 0 || len(v.FilterLabels("", "-", []string{"legacy"})) != 1 {
				t.Fatal("legacy изменился")
			}
			if err = v.Save(); err != nil {
				t.Fatal(err)
			}
			if _, err = Open(path, key); err != nil {
				t.Fatal(err)
			}
		}
	}
}
