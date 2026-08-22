package pwgen

import (
	_ "embed"
	"strings"
)

// eff_large_wordlist.txt — очищенный вариант EFF large diceware-словаря (© EFF,
// лицензия CC-BY 3.0), взятый из поставки KeePassXC: уникальные строчные ASCII-слова,
// по одному на строку. ~7772 слова (log2 ≈ 12.92 бита/слово). Встроен через go:embed —
// НИКОГДА не качается из сети; вся логика self-contained.
//
//go:embed eff_large_wordlist.txt
var wordlistRaw string

// wordlist — разобранный словарь. Строится один раз при инициализации пакета.
var wordlist = parseWordlist(wordlistRaw)

func parseWordlist(raw string) []string {
	lines := strings.Split(raw, "\n")
	out := make([]string, 0, len(lines))
	for _, l := range lines {
		if w := strings.TrimSpace(l); w != "" {
			out = append(out, w)
		}
	}
	return out
}

// WordlistSize возвращает число слов во встроенном diceware-словаре.
func WordlistSize() int { return len(wordlist) }
