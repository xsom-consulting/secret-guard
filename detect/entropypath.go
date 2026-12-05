// SPDX-License-Identifier: Apache-2.0

// Chemins et noms en tirets écartés de l'entropie : faux positifs relevés sur un Poste réel (xSOM Fleet, novembre
// 2026), qui bloquaient des commandes de développeur ordinaires.
//
// Écart avec Secret Guard (UPSTREAM.md) : la suite de caractères base64 de scanEntropy (« [A-Za-z0-9+/_-] ») ne
// contient pas le point ; dans « ~/.claude/projects/… » ou « …/claude-code-2.1.318-darwin-arm64/resources/… », elle
// commence après un point et n'a donc plus la forme d'un chemin (rePathLike exige « / » en tête). De même, un dossier
// de projet de Claude Code (« -Users-nom-Documents-… ») est un nom en tirets de forte entropie. Le moteur les écarte :
// moins de constats d'entropie, jamais moins de constats d'une règle ancrée.
//
// Chemins d'URL (mesure du 15 novembre 2026, tools/bruit) : dans « https://www.legifrance.gouv.fr/codes/article_lc/
// LEGIARTI… », la suite commence après le dernier point de l'hôte, et un segment porte un identifiant public long :
// référence d'un texte (des majuscules puis des chiffres), numéro d'article d'un centre d'aide (des chiffres seuls),
// identifiant de page à la fin d'un titre en tirets (32 chiffres hexadécimaux). isShortWords les admet (isPublicID) ;
// un jeton dans le chemin d'une URL, qui mêle majuscules, minuscules et chiffres, reste détecté.
//
// Score de mot (Story 40.4) : ces règles de chemin sont gardées, et le score de mot (wordscore.go) s'y ajoute. Sur les
// chemins, il fait moins bien qu'elles au banc de bruit (UPSTREAM.md) : un segment fait de petits morceaux qui mêlent
// lettres et chiffres (nom de modèle « llama-v3p1-70b-instruct », identifiant « GHSA-q5qq-mvfm-j35x », UUID d'une
// route) a pour lui la forme d'un morceau aléatoire. Un chemin est admis si l'une ou l'autre le dit.

package detect

import "bytes"

// isPathContinuation dit si la suite [start, start+len(value)) de la vue est un chemin : elle contient une barre
// oblique et n'a que des caractères de chemin, et
//   - précédée d'un point ou d'une barre oblique (suite d'un chemin coupé par un point), chacun de ses segments de 16
//     unités ou plus est fait de mots courts (isShortWords), a la forme d'un nom (score de mot : wordName, comparé à
//     l'alphabet du candidat entier, identifiants publics admis) ou est écarté de l'entropie ;
//   - sinon (chemin relatif, « DEV/site/frontend/public »), chacun de ses mots est un mot de nom de dossier
//     (isNameWord) ; sinon, scanEntropy juge le candidat entier par le score de mot (isWordName).
//
// Un jeton dans le chemin d'une URL reste détecté.
func isPathContinuation(v *view, start int, value []byte) bool {
	text := v.text
	if !bytes.Contains(value, []byte("/")) {
		return false
	}
	for _, c := range value {
		if !isASCIIAlphanumeric(c) && c != '/' && c != '-' && c != '_' {
			return false
		}
	}
	if start == 0 || (text[start-1] != '.' && text[start-1] != '/') {
		for _, word := range bytes.FieldsFunc(value, func(r rune) bool { return r == '/' || r == '-' || r == '_' }) {
			if !isNameWord(word) {
				return false
			}
		}
		return true
	}
	for _, segment := range bytes.Split(value, []byte("/")) {
		if utf16Units(segment) >= 16 && !isNamedSegment(segment) {
			return false
		}
	}
	return true
}

// isNamedSegment dit si un segment de 16 unités ou plus de la suite d'un chemin est un nom : exclu de l'entropie, fait
// de mots courts (isShortWords), ou nom pour le score de mot. Le modèle aléatoire du score prend l'alphabet du segment
// seul : un jeton tiré dans un alphabet plus petit que celui du chemin (minuscules et chiffres dans un chemin à
// majuscules et tirets) n'en reçoit aucune avance, et la borne du score vaut pour chaque segment.
func isNamedSegment(segment []byte) bool {
	return entropyExcluded(segment) || isShortWords(segment) || wordName(segment, true)
}

// isNameWord dit si word est un mot de nom de dossier : 12 caractères au plus, en minuscules (« frontend »), avec une
// majuscule initiale (« Documents », et après des chiffres : « 42Exemple »), en majuscules (« DEV »), chiffres admis
// dans ces trois formes ; ou un nom en casse mêlée (isCamelName : « xSOM », « GitHub »). Une suite aléatoire de jeton mêle majuscules et minuscules au
// hasard et n'a presque jamais l'une de ces formes. Un mot plus long n'est admis que fait de lettres seules
// (isLongNameWord).
func isNameWord(word []byte) bool {
	if len(word) > shortWordMax {
		return isLongNameWord(word)
	}
	if len(word) == 0 {
		return false
	}
	var letter, upperAfterFirst, lower bool
	for _, c := range word {
		switch {
		case c >= 'A' && c <= 'Z':
			if letter {
				upperAfterFirst = true
			}
			letter = true
		case c >= 'a' && c <= 'z':
			lower, letter = true, true
		}
	}
	// Majuscules après la première lettre : un mot tout en majuscules, ou un nom en casse mêlée.
	return !upperAfterFirst || !lower || isCamelName(word)
}

// isCamelName dit si word, de 12 caractères au plus, est un nom en casse mêlée : des lettres seules, où une majuscule
// suit une minuscule une fois, et une seule. Ce sont les noms de sociétés, de produits et de composants : minuscules
// puis sigle (« xSOM », « macOS »), deux mots accolés (« GitHub », « MyPaddock », « iPhone »), mot puis sigle
// (« PostgreSQL »). Faux positif relevé sur un Poste réel (décembre 2026) : un seul nom de cette forme faisait de tout
// un chemin relatif (« Documents/PRO/…/xSOM ») un candidat d'entropie.
//
// Un morceau de jeton alterne les casses (« aBcDeFgH ») ou porte un chiffre : il n'a pas cette forme. Un sigle suivi
// de minuscules (« VSCode ») ne l'a pas non plus : Secret Guard garde ce candidat (parité, vectors/detection). Mesure
// du 3 décembre 2026, 5 millions de suites aléatoires en base64 par longueur : parmi celles que l'entropie signalait,
// 1,2 sur 10 000 ne l'est plus à 20 caractères, 2 sur 100 000 à 24, 1 sur un million à 32, aucune à 40 (chiffres
// en tête d'un nom compris).
func isCamelName(word []byte) bool {
	resumes := 0
	for i, c := range word {
		switch {
		case c >= 'A' && c <= 'Z':
			if i > 0 && word[i-1] >= 'a' && word[i-1] <= 'z' {
				resumes++
			}
		case c >= 'a' && c <= 'z':
		default:
			return false
		}
	}
	return resumes == 1
}

// shortWordMax : longueur la plus grande d'un mot d'un segment de chemin (« native-binary », « darwin-arm64 »).
const shortWordMax = 12

// longWordMax : longueur la plus grande d'un mot long de nom de dossier (« brainstorming », « autoprotection »,
// « telechargements »).
const longWordMax = 24

// isLongNameWord dit si word, de 13 à 24 caractères, est un mot de nom de dossier fait de lettres seules : en
// minuscules, avec une majuscule initiale, ou en majuscules. Faux positifs relevés sur un Poste réel (xSOM Fleet,
// novembre 2026) : un seul mot de plus de 12 lettres (« brainstorming », « implementation ») faisait de tout le chemin
// un candidat d'entropie. Une suite aléatoire en base64 n'a cette forme qu'avec une probabilité de l'ordre de 10⁻⁵ par
// mot (chaque caractère une lettre de la même casse), et chaque mot du chemin doit l'avoir.
func isLongNameWord(word []byte) bool {
	if len(word) <= shortWordMax || len(word) > longWordMax {
		return false
	}
	var upper, lower int
	for i, c := range word {
		switch {
		case c >= 'A' && c <= 'Z':
			if i > 0 {
				upper++
			}
		case c >= 'a' && c <= 'z':
			lower++
		default:
			return false
		}
	}
	return upper == 0 || lower == 0
}

// isShortWords dit si segment n'est fait que de mots courts séparés par « - » ou « _ » : un nom de dossier
// (« 318-darwin-arm64 », « -Users-nom-Documents-… »), jamais un jeton, dont les suites aléatoires sont plus longues.
// Un mot de plus de 12 caractères n'est admis que fait de lettres seules (isLongNameWord) ou s'il est un identifiant
// public (isPublicID).
func isShortWords(segment []byte) bool {
	for _, word := range bytes.FieldsFunc(segment, func(r rune) bool { return r == '-' || r == '_' }) {
		if len(word) > shortWordMax {
			if !isLongNameWord(word) && !isPublicID(word) {
				return false
			}
			continue
		}
		if isMixedToken(word) {
			return false
		}
	}
	return true
}

// Bornes d'un identifiant public dans un segment de chemin (isPublicID).
const (
	// publicIDDigitsMax : chiffres au plus d'un identifiant numérique (« 24373653275165 »).
	publicIDDigitsMax = 20
	// publicIDPrefixMin, publicIDPrefixMax : majuscules du préfixe d'une référence (« LEGIARTI », « JORFTEXT »).
	publicIDPrefixMin, publicIDPrefixMax = 2, 12
	// publicIDSuffixMin : chiffres au moins après le préfixe d'une référence.
	publicIDSuffixMin = 4
)

// isPublicID dit si word, mot de plus de 12 caractères d'un segment de chemin, est un identifiant public et non un
// jeton :
//
//   - des chiffres seuls, 20 au plus : numéro d'article, de ticket, d'objet (« 24373653275165 ») ;
//   - une référence : 2 à 12 majuscules puis 4 à 20 chiffres (« LEGIARTI000028345220 », « JORFARTI000047915060 ») ;
//   - une empreinte ou un identifiant de page : 32, 40 ou 64 chiffres hexadécimaux d'une même casse (« titre-de-la-
//     page-0123…cdef »), longueurs que entropyExcluded écarte déjà quand le segment entier en est fait.
//
// Un jeton alphanumérique aléatoire de 16 caractères n'a l'une de ces formes qu'avec une probabilité inférieure à
// 10⁻⁹ (chaque caractère un chiffre, ou un chiffre hexadécimal d'une même casse). Ce qui n'est plus signalé : un
// secret fait de chiffres seuls dans un chemin, et une clé hexadécimale de 32, 40 ou 64 chiffres accolée à des mots
// par un tiret ou un souligné (seule dans son segment, elle ne l'était déjà pas).
func isPublicID(word []byte) bool {
	letters := 0
	for letters < len(word) && isUpper(word[letters]) {
		letters++
	}
	digits := letters
	for digits < len(word) && word[digits] >= '0' && word[digits] <= '9' {
		digits++
	}
	if digits == len(word) {
		count := digits - letters
		if letters == 0 {
			return count <= publicIDDigitsMax
		}
		return letters >= publicIDPrefixMin && letters <= publicIDPrefixMax && count >= publicIDSuffixMin && count <= publicIDDigitsMax
	}
	switch len(word) {
	case 32, 40, 64:
		return isHexCandidate(string(word))
	}
	return false
}

// isMixedToken dit si word, de 5 caractères au moins, mêle majuscules, minuscules et chiffres : forme d'un morceau de
// jeton (« aB3xK9Lm »), jamais d'un mot de nom de dossier (« Documents », « arm64 »).
func isMixedToken(word []byte) bool {
	if len(word) < 5 {
		return false
	}
	var upper, lower, digit bool
	for _, c := range word {
		switch {
		case c >= 'A' && c <= 'Z':
			upper = true
		case c >= 'a' && c <= 'z':
			lower = true
		case c >= '0' && c <= '9':
			digit = true
		}
	}
	return upper && lower && digit
}
