package crypto

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// testParams — дешёвый Argon2id для быстрых тестов (не для прода).
var testParams = KDFParams{Time: 1, Memory: 8 * 1024, Threads: 1, KeyLen: dekLen}

func tmpKS(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "keystore.bin")
}

func TestCreateUnlockNormal(t *testing.T) {
	path := tmpKS(t)
	ks, dek, err := Create(path, []byte("login-pass"), []byte("duress-pass"), testParams)
	if err != nil {
		t.Fatal(err)
	}
	if len(dek) != dekLen {
		t.Fatalf("dek len = %d", len(dek))
	}

	res, got := ks.Unlock([]byte("login-pass"))
	if res != Normal {
		t.Fatalf("result = %v, want Normal", res)
	}
	if !bytes.Equal(got, dek) {
		t.Fatal("unlocked DEK != created DEK")
	}
}

func TestUnlockWrong(t *testing.T) {
	path := tmpKS(t)
	ks, _, err := Create(path, []byte("login"), []byte("duress"), testParams)
	if err != nil {
		t.Fatal(err)
	}
	for _, pw := range []string{"nope", "Login", "duresss", ""} {
		if res, _ := ks.Unlock([]byte(pw)); res != Wrong {
			t.Fatalf("pw %q: result = %v, want Wrong", pw, res)
		}
	}
}

func TestUnlockDuress(t *testing.T) {
	path := tmpKS(t)
	ks, _, err := Create(path, []byte("login"), []byte("duress"), testParams)
	if err != nil {
		t.Fatal(err)
	}
	res, dek := ks.Unlock([]byte("duress"))
	if res != Duress {
		t.Fatalf("result = %v, want Duress", res)
	}
	if dek != nil {
		t.Fatal("duress unlock must not return a DEK")
	}
}

func TestSamePasswordRejected(t *testing.T) {
	_, _, err := Create(tmpKS(t), []byte("same"), []byte("same"), testParams)
	if err != ErrSamePassword {
		t.Fatalf("err = %v, want ErrSamePassword", err)
	}
}

func TestPersistAcrossLoad(t *testing.T) {
	path := tmpKS(t)
	_, dek, err := Create(path, []byte("login"), []byte("duress"), testParams)
	if err != nil {
		t.Fatal(err)
	}
	ks2, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	res, got := ks2.Unlock([]byte("login"))
	if res != Normal || !bytes.Equal(got, dek) {
		t.Fatalf("after reload: res=%v dekEqual=%v", res, bytes.Equal(got, dek))
	}
	if res2, _ := ks2.Unlock([]byte("duress")); res2 != Duress {
		t.Fatalf("after reload: duress res = %v", res2)
	}
}

func TestDestroy(t *testing.T) {
	path := tmpKS(t)
	ks, _, err := Create(path, []byte("login"), []byte("duress"), testParams)
	if err != nil {
		t.Fatal(err)
	}
	if err := ks.Destroy(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("keystore still exists after Destroy: %v", err)
	}
	if _, err := Load(path); !os.IsNotExist(err) {
		t.Fatalf("Load after Destroy err = %v, want not-exist", err)
	}
}

func TestChangeLoginPassword(t *testing.T) {
	path := tmpKS(t)
	ks, dek, err := Create(path, []byte("old"), []byte("duress"), testParams)
	if err != nil {
		t.Fatal(err)
	}
	if err := ks.ChangeLoginPassword(dek, []byte("new")); err != nil {
		t.Fatal(err)
	}
	if res, _ := ks.Unlock([]byte("old")); res != Wrong {
		t.Fatalf("old pw still works: %v", res)
	}
	res, got := ks.Unlock([]byte("new"))
	if res != Normal || !bytes.Equal(got, dek) {
		t.Fatalf("new pw: res=%v dekEqual=%v (DEK must be preserved)", res, bytes.Equal(got, dek))
	}
	// duress не затронут
	if res, _ := ks.Unlock([]byte("duress")); res != Duress {
		t.Fatalf("duress after passwd change: %v", res)
	}
}

func TestChangeLoginToDuressRejected(t *testing.T) {
	path := tmpKS(t)
	ks, dek, err := Create(path, []byte("login"), []byte("duress"), testParams)
	if err != nil {
		t.Fatal(err)
	}
	if err := ks.ChangeLoginPassword(dek, []byte("duress")); err != ErrSamePassword {
		t.Fatalf("err = %v, want ErrSamePassword", err)
	}
}

func TestSetDuressPassword(t *testing.T) {
	path := tmpKS(t)
	ks, _, err := Create(path, []byte("login"), []byte("duress-old"), testParams)
	if err != nil {
		t.Fatal(err)
	}
	if err := ks.SetDuressPassword([]byte("duress-new")); err != nil {
		t.Fatal(err)
	}
	if res, _ := ks.Unlock([]byte("duress-old")); res != Wrong {
		t.Fatalf("old duress still triggers: %v", res)
	}
	if res, _ := ks.Unlock([]byte("duress-new")); res != Duress {
		t.Fatalf("new duress: %v", res)
	}
	if res, _ := ks.Unlock([]byte("login")); res != Normal {
		t.Fatalf("login after set-duress: %v", res)
	}
}

func TestSetDuressToLoginRejected(t *testing.T) {
	path := tmpKS(t)
	ks, _, err := Create(path, []byte("login"), []byte("duress"), testParams)
	if err != nil {
		t.Fatal(err)
	}
	if err := ks.SetDuressPassword([]byte("login")); err != ErrSamePassword {
		t.Fatalf("err = %v, want ErrSamePassword", err)
	}
}

// TestDuressNeverFalseTriggers: ни один из множества неверных паролей не должен дать Duress.
func TestDuressNeverFalseTriggers(t *testing.T) {
	path := tmpKS(t)
	ks, _, err := Create(path, []byte("correct-login"), []byte("correct-duress"), testParams)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 200; i++ {
		pw := []byte("wrong-" + string(rune('a'+i%26)) + string(rune('0'+i%10)))
		if res, _ := ks.Unlock(pw); res == Duress {
			t.Fatalf("ложное срабатывание duress на %q", pw)
		}
	}
}

func TestBadFormat(t *testing.T) {
	path := tmpKS(t)
	if err := os.WriteFile(path, []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err != ErrBadFormat {
		t.Fatalf("err = %v, want ErrBadFormat", err)
	}
}

func TestInvalidKDFParamsRejectedBeforeUnlock(t *testing.T) {
	path := tmpKS(t)
	if _, _, err := Create(path, []byte("login"), []byte("duress"), testParams); err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	tests := map[string]func([]byte){
		"zero time":        func(b []byte) { binary.LittleEndian.PutUint32(b[9:13], 0) },
		"huge time":        func(b []byte) { binary.LittleEndian.PutUint32(b[9:13], maxKDFTime+1) },
		"huge memory":      func(b []byte) { binary.LittleEndian.PutUint32(b[13:17], maxKDFMemory+1) },
		"zero threads":     func(b []byte) { b[17] = 0 },
		"wrong key length": func(b []byte) { binary.LittleEndian.PutUint32(b[18:22], 64) },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			bad := append([]byte(nil), original...)
			mutate(bad)
			if err := os.WriteFile(path, bad, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := Load(path); !errors.Is(err, ErrInvalidKDFParams) {
				t.Fatalf("Load err = %v, want ErrInvalidKDFParams", err)
			}
		})
	}
}
