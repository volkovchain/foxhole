package nickgen

import (
	"embed"
	"strings"
)

// data/*.txt — встроенные лексиконы и корпуса (по одному токену на строку,
// строчный ASCII; строки с '#' и пустые игнорируются). Встроены через go:embed,
// НИКОГДА не качаются из сети — весь генератор self-contained.
//
//go:embed data/*.txt
var dataFS embed.FS

// parseList разбирает файл лексикона: тримминг, нижний регистр, без дублей,
// без комментариев/пустых строк.
func parseList(raw string) []string {
	lines := strings.Split(raw, "\n")
	out := make([]string, 0, len(lines))
	seen := make(map[string]bool, len(lines))
	for _, l := range lines {
		w := strings.ToLower(strings.TrimSpace(l))
		if w == "" || strings.HasPrefix(w, "#") || seen[w] {
			continue
		}
		seen[w] = true
		out = append(out, w)
	}
	return out
}

// mustLoad читает встроенный лексикон или паникует (сборка без данных — баг,
// а не рантайм-условие; ловится тестом целостности).
func mustLoad(name string) []string {
	raw, err := dataFS.ReadFile("data/" + name)
	if err != nil {
		panic("nickgen: не читается встроенный лексикон " + name + ": " + err.Error())
	}
	return parseList(string(raw))
}

// Лексиконы загружаются один раз при инициализации пакета.
var (
	namesEN   = mustLoad("names_en.txt")
	namesRU   = mustLoad("names_ru.txt")
	namesINTL = mustLoad("names_intl.txt")

	adjectives  = mustLoad("adjectives.txt")
	nounsNature = mustLoad("nouns_nature.txt")
	nounsTech   = mustLoad("nouns_tech.txt")
	nounsMyth   = mustLoad("nouns_myth.txt")
	nounsCity   = mustLoad("nouns_city.txt")
	nounsMusic  = mustLoad("nouns_music.txt")
	nounsFood   = mustLoad("nouns_food.txt")
	aestheticW  = mustLoad("aesthetic.txt")

	techJargon = mustLoad("tech_jargon.txt")
	gamerWords = mustLoad("gamer_words.txt")
	verbsAgent = mustLoad("verbs_agent.txt")

	profanity = mustLoad("profanity.txt")
)

// stoplistSet — бренды/известные хэндлы, которые нельзя выдавать (импперсонация).
var stoplistSet = toSet(mustLoad("stoplist.txt"))

// nameCorpus — объединённый корпус имён (для name-based и как часть обучения).
var nameCorpus = concat(namesEN, namesRU, namesINTL)

// markovCorpus — широкий произносимый корпус для обучения марковской модели:
// имена + существительные + прилагательные + эстетичные/игровые слова. Обучение
// на РАЗНОРОДНОМ корпусе (а не только на именах) даёт новые «слитые» основы, а не
// дословное воспроизведение реальных слов.
var markovCorpus = concat(nameCorpus, allNouns, adjectives, aestheticW, gamerWords, verbsAgent)

// knownWords — все слова обучающего корпуса: invented-стиль отвергает основы,
// дословно совпадающие с ними, чтобы «выдуманное» не оказывалось настоящим словом.
var knownWords = toSet(markovCorpus)

// markovModel — модель произносимых основ, обученная на широком корпусе.
var markovModel = trainMarkov(markovCorpus)

// cultures связывает тег культуры со списком имён (для name-based + Options.Culture).
var cultures = map[string][]string{
	"en":   namesEN,
	"ru":   namesRU,
	"intl": namesINTL,
}

// themeOrder — детерминированный порядок тем (для UI и стабильности).
var themeOrder = []string{"nature", "tech", "myth", "city", "music", "food"}

// themeNouns связывает тему с тематическим лексиконом существительных.
var themeNouns = map[string][]string{
	"nature": nounsNature,
	"tech":   nounsTech,
	"myth":   nounsMyth,
	"city":   nounsCity,
	"music":  nounsMusic,
	"food":   nounsFood,
}

// allNouns — общий пул существительных для compound/word+number (все темы).
var allNouns = concat(nounsNature, nounsTech, nounsMyth, nounsCity, nounsMusic, nounsFood)

func toSet(ss []string) map[string]bool {
	m := make(map[string]bool, len(ss))
	for _, s := range ss {
		m[s] = true
	}
	return m
}

func concat(lists ...[]string) []string {
	n := 0
	for _, l := range lists {
		n += len(l)
	}
	out := make([]string, 0, n)
	for _, l := range lists {
		out = append(out, l...)
	}
	return out
}

// LexiconStats возвращает размеры ключевых лексиконов (для теста целостности/доков).
func LexiconStats() map[string]int {
	return map[string]int{
		"names":      len(nameCorpus),
		"adjectives": len(adjectives),
		"nouns":      len(allNouns),
		"tech":       len(techJargon),
		"gamer":      len(gamerWords),
		"aesthetic":  len(aestheticW),
		"verbs":      len(verbsAgent),
		"stoplist":   len(stoplistSet),
		"profanity":  len(profanity),
	}
}
