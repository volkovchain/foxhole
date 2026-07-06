package btc

import "testing"

// Официальный тест-вектор BIP84 (https://github.com/bitcoin/bips/blob/master/bip-0084.mediawiki).
// Мнемоника-«abandon…about» — общеизвестная нулевая энтропия; используется только как KAT.
const bip84Mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"

// TestBIP84Vectors — золотой якорь деривации: адреса приёма/change для mainnet обязаны совпадать
// с официальными векторами BIP84. Любое расхождение = деривация сломана (потеря средств).
func TestBIP84Vectors(t *testing.T) {
	xpub, err := AccountXPub(bip84Mnemonic, Mainnet)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		change bool
		index  uint32
		want   string
	}{
		{"receive 0", false, 0, "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"},
		{"receive 1", false, 1, "bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g"},
		{"change 0", true, 0, "bc1q8c6fshw2dlwun7ekn9qwf37cu2rn755upcp6el"},
	}
	for _, c := range cases {
		got, err := Address(xpub, Mainnet, c.change, c.index)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got != c.want {
			t.Fatalf("%s: got %s, want %s", c.name, got, c.want)
		}
	}
}

// TestTestnetRegression — регрессионный якорь для testnet (не спец-вектор, а фиксация текущей
// корректной деривации): защищает от случайного изменения сети/пути. Адреса — tb1… (testnet bech32).
func TestTestnetRegression(t *testing.T) {
	xpub, err := AccountXPub(bip84Mnemonic, Testnet)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Address(xpub, Testnet, false, 0)
	if err != nil {
		t.Fatal(err)
	}
	const want = "tb1q6rz28mcfaxtmd6v789l9rrlrusdprr9pqcpvkl"
	if got != want {
		t.Fatalf("testnet receive 0: got %s, want %s", got, want)
	}
}

func TestValidateMnemonic(t *testing.T) {
	if !ValidateMnemonic(bip84Mnemonic) {
		t.Fatal("валидная мнемоника отвергнута")
	}
	if ValidateMnemonic("abandon abandon abandon") {
		t.Fatal("невалидная мнемоника принята")
	}
	if _, err := AccountXPub("not a real mnemonic at all", Mainnet); err != ErrInvalidMnemonic {
		t.Fatalf("AccountXPub на мусоре: err=%v, want ErrInvalidMnemonic", err)
	}
}

func TestValidateAddress(t *testing.T) {
	// mainnet-адрес из BIP84 не должен приниматься в testnet-кошельке и наоборот.
	const mainAddr = "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"
	if err := ValidateAddress(mainAddr, Mainnet); err != nil {
		t.Fatalf("mainnet-адрес в mainnet отвергнут: %v", err)
	}
	if err := ValidateAddress(mainAddr, Testnet); err == nil {
		t.Fatal("mainnet-адрес принят в testnet-сети")
	}
	if err := ValidateAddress("garbage", Mainnet); err == nil {
		t.Fatal("мусорный адрес принят")
	}
}

// TestNewMnemonicRoundTrip — сгенерированная фраза валидна и даёт рабочую деривацию.
func TestNewMnemonicRoundTrip(t *testing.T) {
	m, err := NewMnemonic(128)
	if err != nil {
		t.Fatal(err)
	}
	if !ValidateMnemonic(m) {
		t.Fatal("сгенерированная мнемоника невалидна")
	}
	if _, err := AccountXPub(m, Testnet); err != nil {
		t.Fatalf("деривация из сгенерированной мнемоники: %v", err)
	}
}
