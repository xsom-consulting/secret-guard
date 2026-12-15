// SPDX-License-Identifier: Apache-2.0

// Suite en prose après une valeur (v0.17.0, relecture adverse du 2026-12-15). La valeur seule d'une affectation n'est
// remplacée (secretrange.go), et le Substitut ainsi posé n'est reconnu à la nouvelle analyse (contextual.go), que si la
// suite sur la ligne ne peut pas être la suite du secret : séparée de la valeur par une espace, sans guillemet ni signe,
// et faite de mots ordinaires (isProseWords) ou d'un commentaire de fin de ligne fait de tels mots. « HasSecretShape »
// ne suffit pas : il rate les mots courts, les suites de lettres seules et les phrases de passe. Dans le doute, faux :
// l'étendue entière est remplacée, comme dans l'origine.

package detect

import (
	"bytes"
	"strings"
	"unicode"
	"unicode/utf8"
)

// proseFunctionWords : mots-outils français et anglais. Une phrase ordinaire en a ; une phrase de passe de quatre
// mots (« correct horse battery staple ») n'en a pas.
var proseFunctionWords = map[string]bool{
	"et": true, "ou": true, "le": true, "la": true, "les": true, "un": true, "une": true, "des": true, "de": true,
	"du": true, "à": true, "au": true, "aux": true, "en": true, "puis": true, "on": true, "il": true, "elle": true,
	"est": true, "sont": true, "pour": true, "par": true, "avec": true, "sans": true, "sur": true, "dans": true,
	"que": true, "qui": true, "ne": true, "pas": true, "plus": true, "se": true, "sa": true, "son": true, "ses": true,
	"ce": true, "cette": true, "mais": true, "donc": true, "car": true, "si": true, "y": true, "a": true, "ensuite": true,
	"and": true, "or": true, "the": true, "an": true, "of": true, "to": true, "in": true, "for": true, "with": true,
	"is": true, "are": true, "was": true, "be": true, "it": true, "this": true, "that": true, "then": true, "not": true,
	"no": true, "by": true, "at": true, "as": true, "from": true,
}

// proseMaxContentRun : mots de contenu (hors mots-outils) au plus à la suite.
const proseMaxContentRun = 3

// proseMaxWordRunes : longueur la plus grande d'un mot de prose.
const proseMaxWordRunes = 24

// isProseTail dit si tail, ce qui suit une valeur sur sa ligne, ne peut pas être la suite du secret : une espace ou une
// tabulation d'abord (jamais un caractère collé, jamais « \ »), puis des mots ordinaires (isProseWords), ou un
// commentaire de fin de ligne (« # », « // ») vide ou fait de mots ordinaires.
func isProseTail(tail []byte) bool {
	if len(tail) == 0 || (tail[0] != ' ' && tail[0] != '\t') || !utf8.Valid(tail) {
		return false
	}
	rest := bytes.TrimLeft(tail, " \t")
	switch {
	case len(rest) == 0:
		return false
	case rest[0] == '#':
		rest = rest[1:]
	case bytes.HasPrefix(rest, []byte("//")):
		rest = rest[2:]
	default:
		return isProseWords(rest)
	}
	return len(bytes.TrimSpace(rest)) == 0 || isProseWords(rest)
}

// isProseWords dit si text n'est fait que de mots ordinaires : lettres (apostrophes et tirets admis, ponctuation finale
// « . , ; : ! ? » retirée), en minuscules ou avec une majuscule initiale, prononçables (une voyelle, moins de quatre
// consonnes de suite), de 24 lettres au plus, au plus trois mots de contenu à la suite (proseFunctionWords) ; un mot au
// moins. Ni chiffre, ni guillemet, ni signe : faux.
func isProseWords(text []byte) bool {
	words, run := 0, 0
	for _, field := range strings.Fields(string(text)) {
		word := strings.TrimRight(field, ".,;:!?")
		if word == "" {
			if strings.Trim(field, ".,;:!?") == "" {
				continue
			}
			return false
		}
		if !isProseWord(word) {
			return false
		}
		words++
		if proseFunctionWords[strings.ToLower(word)] {
			run = 0
		} else if run++; run > proseMaxContentRun {
			return false
		}
	}
	return words > 0
}

func isProseWord(word string) bool {
	if utf8.RuneCountInString(word) > proseMaxWordRunes {
		return false
	}
	vowel, consonants := false, 0
	for i, r := range word {
		switch {
		case r == '\'' || r == '’' || r == '-':
			consonants = 0
			continue
		case !unicode.IsLetter(r):
			return false
		case unicode.IsUpper(r) && i > 0:
			return false
		}
		if strings.ContainsRune("aeiouyàâäéèêëîïôöùûüÿœæAEIOUYÀÂÄÉÈÊËÎÏÔÖÙÛÜŸŒÆ", r) {
			vowel, consonants = true, 0
		} else if consonants++; consonants >= 4 {
			return false
		}
	}
	return vowel
}
