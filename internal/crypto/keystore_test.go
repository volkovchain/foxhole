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

func TestInvalidKDFParamsRejectedBeforeUnlock(t *testing.T) {
	path := tmpKS(t)
	if _, _, err := Create(path, []byte("login"), []byte("duress"), testParams); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name   string
		mutate func([]byte)
	}{
		{"zero time", func(b []byte) { binary.LittleEndian.PutUint32(b[9:13], 0) }},
		{"huge time", func(b []byte) { binary.LittleEndian.PutUint32(b[9:13], maxKeystoreKDFTime+1) }},
		{"huge memory", func(b []byte) { binary.LittleEndian.PutUint32(b[13:17], maxKeystoreKDFMemory+1) }},
		{"zero threads", func(b []byte) { b[17] = 0 }},
		{"bad key length", func(b []byte) { binary.LittleEndian.PutUint32(b[18:22], 64) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			bad := append([]byte(nil), data...)
			tt.mutate(bad)
			_, err := parseKeystore(path, bad)
			if !errors.Is(err, ErrBadFormat) || !errors.Is(err, ErrInvalidKDFParams) {
				t.Fatalf("err = %v, want ErrBadFormat + ErrInvalidKDFParams", err)
			}
		})
	}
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

func TestPasswordUpdateWriteFailureRestoresInMemoryState(t *testing.T) {
	path := tmpKS(t)
	ks, dek, err := Create(path, []byte("old"), []byte("duress"), testParams)
	if err != nil {
		t.Fatal(err)
	}
	ks.path = filepath.Join(t.TempDir(), "missing", "keystore.bin")
	if err := ks.ChangeLoginPassword(dek, []byte("new")); err == nil {
		t.Fatal("expected write failure")
	}
	if res, _ := ks.Unlock([]byte("old")); res != Normal {
		t.Fatalf("old password lost in memory after failed write: %v", res)
	}
	if res, _ := ks.Unlock([]byte("new")); res != Wrong {
		t.Fatalf("unpersisted password became active in memory: %v", res)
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

// --- decoy (формат v2) ---

func TestCreateWithDecoyUnlock(t *testing.T) {
	path := tmpKS(t)
	ks, realDEK, decoyDEK, err := CreateWithDecoy(path, []byte("login"), []byte("duress"), testParams)
	if err != nil {
		t.Fatal(err)
	}
	if len(realDEK) != dekLen || len(decoyDEK) != dekLen {
		t.Fatalf("ключи не 32 байта: real=%d decoy=%d", len(realDEK), len(decoyDEK))
	}
	if bytes.Equal(realDEK, decoyDEK) {
		t.Fatal("realDEK == decoyDEK")
	}
	if !ks.HasDecoy() || ks.Version() != formatVerDecoy {
		t.Fatalf("ожидался v2: version=%d hasDecoy=%v", ks.Version(), ks.HasDecoy())
	}

	if res, got := ks.Unlock([]byte("login")); res != Normal || !bytes.Equal(got, realDEK) {
		t.Fatalf("login: res=%v dekEqual=%v", res, bytes.Equal(got, realDEK))
	}
	// Вход duress-паролём → Duress + decoyDEK (НЕ nil, в отличие от legacy v1).
	res, got := ks.Unlock([]byte("duress"))
	if res != Duress {
		t.Fatalf("duress: res=%v, want Duress", res)
	}
	if !bytes.Equal(got, decoyDEK) {
		t.Fatal("v2 duress не вернул decoyDEK")
	}
}

func TestDecoyPersistAcrossLoad(t *testing.T) {
	path := tmpKS(t)
	_, realDEK, decoyDEK, err := CreateWithDecoy(path, []byte("login"), []byte("duress"), testParams)
	if err != nil {
		t.Fatal(err)
	}
	ks2, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !ks2.HasDecoy() {
		t.Fatal("после Load потеряна версия v2")
	}
	if res, got := ks2.Unlock([]byte("login")); res != Normal || !bytes.Equal(got, realDEK) {
		t.Fatalf("после Load login: res=%v eq=%v", res, bytes.Equal(got, realDEK))
	}
	if res, got := ks2.Unlock([]byte("duress")); res != Duress || !bytes.Equal(got, decoyDEK) {
		t.Fatalf("после Load duress: res=%v eq=%v", res, bytes.Equal(got, decoyDEK))
	}
}

// TestSetDecoySlotEnables: v1-контур (marker) → SetDecoySlot переводит в v2 с настоящим decoy-DEK.
func TestSetDecoySlotEnables(t *testing.T) {
	path := tmpKS(t)
	ks, _, err := Create(path, []byte("login"), []byte("duress"), testParams)
	if err != nil {
		t.Fatal(err)
	}
	if ks.HasDecoy() {
		t.Fatal("свежесозданный Create не должен иметь decoy")
	}
	decoyDEK := make([]byte, dekLen)
	decoyDEK[0], decoyDEK[31] = 0xAB, 0xCD
	if err := ks.SetDecoySlot(decoyDEK, []byte("duress")); err != nil {
		t.Fatal(err)
	}
	if !ks.HasDecoy() || ks.Version() != formatVerDecoy {
		t.Fatal("SetDecoySlot не перевёл в v2")
	}
	if res, got := ks.Unlock([]byte("duress")); res != Duress || !bytes.Equal(got, decoyDEK) {
		t.Fatalf("duress после enable: res=%v eq=%v", res, bytes.Equal(got, decoyDEK))
	}
	if res, _ := ks.Unlock([]byte("login")); res != Normal {
		t.Fatalf("login после enable: res=%v", res)
	}
	ks2, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if res, got := ks2.Unlock([]byte("duress")); res != Duress || !bytes.Equal(got, decoyDEK) {
		t.Fatalf("duress после Load: res=%v eq=%v", res, bytes.Equal(got, decoyDEK))
	}
}

// TestSetDecoySlotChangeDuressPreservesDecoy: смена duress-пароля с тем же decoy-DEK сохраняет decoy.
func TestSetDecoySlotChangeDuressPreservesDecoy(t *testing.T) {
	path := tmpKS(t)
	ks, _, decoyDEK, err := CreateWithDecoy(path, []byte("login"), []byte("duress-old"), testParams)
	if err != nil {
		t.Fatal(err)
	}
	if err := ks.SetDecoySlot(decoyDEK, []byte("duress-new")); err != nil {
		t.Fatal(err)
	}
	if res, _ := ks.Unlock([]byte("duress-old")); res != Wrong {
		t.Fatalf("старый duress ещё срабатывает: %v", res)
	}
	if res, got := ks.Unlock([]byte("duress-new")); res != Duress || !bytes.Equal(got, decoyDEK) {
		t.Fatalf("новый duress: res=%v eq=%v (decoy должен сохраниться)", res, bytes.Equal(got, decoyDEK))
	}
	if res, _ := ks.Unlock([]byte("login")); res != Normal {
		t.Fatalf("login после смены duress: %v", res)
	}
}

func TestSetDecoySlotSameAsLoginRejected(t *testing.T) {
	path := tmpKS(t)
	ks, _, err := Create(path, []byte("login"), []byte("duress"), testParams)
	if err != nil {
		t.Fatal(err)
	}
	if err := ks.SetDecoySlot(make([]byte, dekLen), []byte("login")); err != ErrSamePassword {
		t.Fatalf("err = %v, want ErrSamePassword", err)
	}
}

func TestSetDecoySlotBadDEKLen(t *testing.T) {
	path := tmpKS(t)
	ks, _, err := Create(path, []byte("login"), []byte("duress"), testParams)
	if err != nil {
		t.Fatal(err)
	}
	if err := ks.SetDecoySlot(make([]byte, 16), []byte("duress")); err == nil {
		t.Fatal("ожидалась ошибка на короткий decoy-DEK")
	}
}

func TestCreateWithDecoySamePasswordRejected(t *testing.T) {
	_, _, _, err := CreateWithDecoy(tmpKS(t), []byte("same"), []byte("same"), testParams)
	if err != ErrSamePassword {
		t.Fatalf("err = %v, want ErrSamePassword", err)
	}
}

// TestDuressNeverFalseTriggersV2: на v2-контуре ни один неверный пароль не даёт Duress.
func TestDuressNeverFalseTriggersV2(t *testing.T) {
	path := tmpKS(t)
	ks, _, _, err := CreateWithDecoy(path, []byte("correct-login"), []byte("correct-duress"), testParams)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 200; i++ {
		pw := []byte("wrong-" + string(rune('a'+i%26)) + string(rune('0'+i%10)))
		if res, _ := ks.Unlock(pw); res != Wrong {
			t.Fatalf("на %q ожидался Wrong, получен %v", pw, res)
		}
	}
}

// TestVersionRoundTrip: v2 пишет байт версии 2; версии вне {1,2} отвергаются (fail closed).
func TestVersionRoundTrip(t *testing.T) {
	path := tmpKS(t)
	if _, _, _, err := CreateWithDecoy(path, []byte("login"), []byte("duress"), testParams); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if data[8] != formatVerDecoy {
		t.Fatalf("байт версии = %d, want %d", data[8], formatVerDecoy)
	}
	for _, v := range []byte{0, 3, 255} {
		bad := append([]byte(nil), data...)
		bad[8] = v
		if _, err := parseKeystore("x", bad); err != ErrUnsupportedVersion {
			t.Fatalf("версия %d: err = %v, want ErrUnsupportedVersion", v, err)
		}
	}
	for _, v := range []byte{formatVer, formatVerDecoy} {
		ok := append([]byte(nil), data...)
		ok[8] = v
		if _, err := parseKeystore("x", ok); err != nil {
			t.Fatalf("версия %d: неожиданная ошибка %v", v, err)
		}
	}
}
