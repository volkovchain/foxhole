package contour

import (
	"path/filepath"
	"testing"

	"foxhole/internal/links"
	"foxhole/internal/organize"
	"foxhole/internal/vault"
	"foxhole/internal/wallet"
)

func TestGroupsBackupAndDuressIsolation(t *testing.T) {
	c := newContour(t)
	if err := c.Init([]byte("login"), []byte("duress")); err != nil {
		t.Fatal(err)
	}
	s, _, err := c.Unlock([]byte("login"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err = s.Vault().SaveGroup("", "Private group"); err != nil {
		t.Fatal(err)
	}
	id := s.Vault().Groups()[0].ID
	if _, err = s.Vault().Add(vault.Record{Title: "Access", Secret: "private", GroupID: id, Tags: []string{"secret-tag"}}); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Links().Add(links.Link{Title: "Link", URL: "https://example.test", GroupID: id, Tags: []string{"secret-tag"}}); err != nil {
		t.Fatal(err)
	}
	if err = s.Wallet().SetBTC(wallet.BTCWallet{Network: "testnet", Mnemonic: "test-only"}); err != nil {
		t.Fatal(err)
	}
	if err = s.Wallet().SetLabels("btc", organize.Labels{GroupID: id, Tags: []string{"secret-tag"}}); err != nil {
		t.Fatal(err)
	}
	backup := filepath.Join(t.TempDir(), "backup.foxbak")
	if err = s.ExportBackup(backup, []byte("backup")); err != nil {
		t.Fatal(err)
	}
	// Подставной контур имеет собственный справочник и собственный DEK.
	decoy, err := s.OpenDecoy()
	if err != nil {
		t.Fatal(err)
	}
	if err = decoy.Vault().SaveGroup("", "Public group"); err != nil {
		t.Fatal(err)
	}
	did := decoy.Vault().Groups()[0].ID
	if _, err = decoy.Vault().Add(vault.Record{Title: "Public", Secret: "public", GroupID: did}); err != nil {
		t.Fatal(err)
	}
	decoy.Close()
	s.Close()
	restored := newContour(t)
	if err = restored.Restore(backup, []byte("backup"), []byte("new-login"), []byte("new-duress")); err != nil {
		t.Fatal(err)
	}
	rs, outcome, err := restored.Unlock([]byte("new-login"))
	if err != nil || outcome != Normal {
		t.Fatalf("restore unlock: %v %v", outcome, err)
	}
	defer rs.Close()
	if len(rs.Vault().FilterLabels("", id, []string{"secret-tag"})) != 1 || len(rs.Links().FilterLabels("", id, []string{"secret-tag"}, rs.Vault().Groups())) != 1 || rs.Wallet().Labels("btc").GroupID != id {
		t.Fatal("бэкап потерял группы или привязки")
	}
	ds, outcome, err := c.Unlock([]byte("duress"))
	if err != nil || outcome != Duress {
		t.Fatalf("duress: %v %v", outcome, err)
	}
	defer ds.Close()
	if groups := ds.Vault().Groups(); len(groups) != 1 || groups[0].Name != "Public group" {
		t.Fatal("реальный справочник просочился в decoy")
	}
	if len(ds.Vault().FilterLabels("", did, nil)) != 1 || len(ds.Links().List()) != 0 || len(ds.Wallet().Labels("btc").Tags) != 0 {
		t.Fatal("классификация не изолирована между контурами")
	}
}
