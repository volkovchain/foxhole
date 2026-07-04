package nickgen

// markov — символьная марковская модель порядка 2 для выдуманных, но
// произносимых основ. Обучается один раз на встроенном корпусе имён (никакой
// сети). Частотность кодируется кратностью байтов в слайсе переходов, поэтому
// равномерный выбор из слайса даёт частотно-взвешенный сэмплинг «бесплатно».
type markov struct {
	// trans: ключ из 2 «символов» (с маркером начала '^') → возможные следующие
	// байты (включая маркер конца '$'), с повторами по частоте.
	trans map[string][]byte
}

const (
	markovStart = '^'
	markovEnd   = '$'
)

// trainMarkov строит модель по словам корпуса (слишком короткие пропускаются).
func trainMarkov(words []string) *markov {
	m := &markov{trans: make(map[string][]byte)}
	for _, w := range words {
		if len(w) < 3 {
			continue
		}
		s := string([]byte{markovStart, markovStart}) + w + string(markovEnd)
		for i := 0; i+2 < len(s); i++ {
			key := s[i : i+2]
			m.trans[key] = append(m.trans[key], s[i+2])
		}
	}
	return m
}

// gen строит основу длиной [minLen, maxLen]. Каждый шаг — частотно-взвешенный
// выбор следующего символа (учитывается в энтропии через intn). Слишком раннее
// завершение ('$' до minLen) игнорируется, пока не достигнута минимальная длина.
func (m *markov) gen(c *genCtx, minLen, maxLen int) string {
	if len(m.trans) == 0 {
		return ""
	}
	out := make([]byte, 0, maxLen)
	key := string([]byte{markovStart, markovStart})
	// steps ограничивает число шагов: если ключ упорно отдаёт '$' ниже minLen,
	// out не растёт — счётчик гарантирует останов вместо зацикливания.
	for steps := 0; len(out) < maxLen && steps < 4*maxLen; steps++ {
		nexts := m.trans[key]
		if len(nexts) == 0 {
			break
		}
		ch := nexts[c.intn(len(nexts))]
		if c.err != nil {
			return ""
		}
		if ch == markovEnd {
			if len(out) >= minLen {
				break
			}
			// Слишком коротко — пробуем другой переход из того же ключа.
			continue
		}
		out = append(out, ch)
		key = string([]byte{key[1], ch})
	}
	return string(out)
}
