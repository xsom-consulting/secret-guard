// SPDX-License-Identifier: Apache-2.0

// Mot de passe annoncé dans une phrase (écart d'analyse ajouté en v0.8.1, absent de Secret Guard) : un indice de mot de
// passe, en français ou en anglais, suivi, sur la même ligne, d'une liaison facultative puis d'un seul mot qui a la
// forme d'un mot de passe. « check mon api avec mon mdp <valeur> », « le mot de passe est <valeur> », « my password is
// <valeur> », « mot de passe : <valeur> ». Constat de la règle contextual_password, étendue réduite à la valeur.
//
// Relevé sur un Poste réel le 2026-11-12 : un prompt « … avec mon mdp <valeur> » passait sans constat. L'affectation
// ordinaire (scanAssignmentPattern) ne connaît que des noms de variables anglais reliés par « = » ou « : », et
// l'entropie demande 20 caractères de la classe base64 : un mot de passe court qui mêle symboles et accents échappait
// aux deux.
//
//   - Indices (sans la casse) : « mdp », « mot de passe », « mot-de-passe », « code d'accès » (apostrophe droite ou
//     typographique), « pass », et les noms anglais que typeForSensitiveKey classe « password » tels quels
//     (« password », « passwd », « pwd », « passphrase » ; test TestPasswordPhraseHintsFollowSensitiveKeys). L'indice
//     est un mot entier : ni lettre, chiffre, « _ », « - », « . », « / », « \ », « $ », « @ » juste avant (nom de
//     variable, option, propriété), et une espace (ou, pour un indice français et « pass », « : » ou « = ») juste
//     après.
//   - Liaison, facultative, sur la même ligne (espaces et tabulations seulement) : « est », « is », « c'est », puis,
//     pour un indice que l'affectation ordinaire ne connaît pas (français, « pass »), « : » ou « = ». Un indice anglais
//     suivi de « : » ou « = » est laissé à l'affectation ordinaire et à ses filtres (expressions, références de code) ;
//     « pass » exige une liaison (« we pass Config-V2 to » n'est pas une annonce).
//   - Valeur : un mot sans espace, guillemets d'ouverture (« " ' ` « “ ‘ ») et de fermeture assortis retirés, ponctuation
//     finale « . , ; : ? » et « ) » sans « ( » retirées ; de 8 à 256 points de code ; au moins trois classes parmi
//     minuscules, majuscules (lettres de toute écriture, par leur casse : « Réinitialisé » n'en a que deux), chiffres et
//     autres caractères (symboles, ponctuation, lettres sans casse) ; ni valeur fictive, ni Substitut, ni référence de
//     code ou d'environnement, ni substitution de commande, ni « ${ », « $( », « {{ », « % … % », ni adresse « :// ».
//   - Valeur tout en lettres (v0.17.0) : après « : » ou « = » seulement, 10 à 64 lettres ASCII qui n'ont rien d'un mot
//     (isRandomLetters : « mot de passe : obligatoire » n'est pas lu).
//   - Complément, facultatif (v0.10.3) : entre l'indice et la valeur, un complément qui commence par une préposition
//     (« de », « du », « des », « d' », « pour », « sur », « à », « au », « aux », « chez » ; « for », « of », « on »,
//     « to », « at ») et compte au plus cinq mots de lettres, chiffres, « _ », « - », « . » ou apostrophe, sur la même
//     ligne, suivi de « : », « = », « est » ou « is ». « mot de passe de la base : <valeur> », « the password for the
//     admin account is <valeur> ». Sans ce signe de liaison après le complément, rien n'est lu (« le mot de passe de
//     l'utilisateur doit contenir 12 caractères »). Relevé sur deux Postes réels le 2026-11-19.
//   - Un constat qui chevauche un constat de l'affectation ordinaire, des cookies ou de « -u » dans la même vue n'est pas
//     ajouté : les résultats de l'origine restent ceux de l'origine (corpus de parité inchangé).
//
// Linéaire : une seule recherche RE2 des indices ; chaque indice lit au plus une liaison et 256 points de code.

package detect

import (
	"bytes"
	"regexp"
	"unicode"
	"unicode/utf8"
)

// rePasswordHint : indices, du plus long au plus court à préfixe commun (RE2 prend la première alternative qui
// correspond). Les noms anglais sont ceux que typeForSensitiveKey classe « password ».
const rePasswordHint = `(?i)(?:mot[ \t-]+de[ \t-]+passe|code[ \t]+d['’]acc[eè]s|mdp|passphrase|password|passwd|pwd|pass)`

var passwordHint = regexp.MustCompile(rePasswordHint)

// englishPasswordHints : indices que l'affectation ordinaire reconnaît déjà comme noms de variables (« : », « = »
// lui sont laissés).
var englishPasswordHints = map[string]bool{"password": true, "passwd": true, "pwd": true, "passphrase": true}

// Bornes de la valeur, en points de code.
const (
	passwordPhraseMinRunes = 8
	passwordPhraseMaxRunes = 256
)

// scanPasswordPhrases ajoute à findings les mots de passe annoncés dans une phrase de la vue v, sauf ceux qui
// chevauchent un constat déjà présent (assignment : constats de l'affectation ordinaire de cette vue).
func (r *Rules) scanPasswordPhrases(v *view, assignment []finding, findings []finding) []finding {
	password := r.contextualRuleFor("password")
	if password == nil {
		return findings
	}
	text := v.text
	for _, m := range passwordHint.FindAllIndex(text, -1) {
		// Marque de résultat d'un lanceur de tests (testrunner.go) : l'indice est un résultat, pas une annonce.
		if isTestRunnerResult(text, m[0], m[1]) {
			continue
		}
		start, end, ok := passwordPhraseValue(text, m[0], m[1])
		if !ok {
			continue
		}
		f := contextualFinding(v, password, start, end, "password_in_sentence")
		if overlapsAny(f, assignment) {
			continue
		}
		findings = append(findings, f)
	}
	return r.scanCommandPasswords(v, assignment, findings)
}

// overlapsAny dit si f chevauche l'un des constats (étendues de la source).
func overlapsAny(f finding, others []finding) bool {
	for _, o := range others {
		if o.start < f.end && f.start < o.end {
			return true
		}
	}
	return false
}

// withoutOverlaps rend les constats de phrases qui ne chevauchent aucun de others (chemin parallèle de detectors.go).
func withoutOverlaps(phrases, others []finding) []finding {
	kept := phrases[:0]
	for _, f := range phrases {
		if !overlapsAny(f, others) {
			kept = append(kept, f)
		}
	}
	return kept
}

// passwordPhraseValue rend l'étendue [start, end) de la valeur annoncée par l'indice text[hintStart:hintEnd], dans
// text, si l'annonce et la valeur ont la forme attendue.
func passwordPhraseValue(text []byte, hintStart, hintEnd int) (int, int, bool) {
	if hintStart > 0 {
		previous, _ := utf8.DecodeLastRune(text[:hintStart])
		if !hintMayFollow(previous) {
			return 0, 0, false
		}
	}
	hint := bytes.ToLower(text[hintStart:hintEnd])
	english := englishPasswordHints[string(hint)]
	bare := string(hint) == "pass"
	i := hintEnd
	if i >= len(text) {
		return 0, 0, false
	}
	next, _ := utf8.DecodeRune(text[i:])
	if !isPhraseSpace(next) && (english || (next != ':' && next != '=')) {
		return 0, 0, false
	}
	i = skipPhraseSpaces(text, i)
	if j, ok := phraseQualifier(text, i); ok {
		return phraseValueSpan(text, j, hintStart)
	}
	linked := false
	if j, ok := phraseWordLink(text, i); ok {
		i, linked = skipPhraseSpaces(text, j), true
	}
	if i < len(text) && (text[i] == ':' || text[i] == '=') {
		if english {
			return 0, 0, false
		}
		i, linked = skipPhraseSpaces(text, i+1), true
	}
	if bare && !linked {
		return 0, 0, false
	}
	return phraseValueSpan(text, i, hintStart)
}

// hintMayFollow dit si un indice peut suivre le caractère r (début de mot hors nom de variable, option, propriété).
func hintMayFollow(r rune) bool {
	if unicode.IsLetter(r) || unicode.IsDigit(r) {
		return false
	}
	switch r {
	case '_', '-', '.', '/', '\\', '$', '@':
		return false
	}
	return true
}

// isPhraseSpace : espace d'une même ligne (pas de fin de ligne entre l'indice et la valeur).
func isPhraseSpace(r rune) bool { return isJSWhitespace(r) && !isJSLineTerminator(r) }

func skipPhraseSpaces(text []byte, i int) int {
	for i < len(text) {
		r, width := utf8.DecodeRune(text[i:])
		if !isPhraseSpace(r) {
			break
		}
		i += width
	}
	return i
}

// phraseWordLinks : liaisons en mots, sans la casse, suivies d'une espace.
var phraseWordLinks = [][]byte{[]byte("est"), []byte("is"), []byte("c'est"), []byte("c’est")}

// phraseWordLink rend la fin d'une liaison en mot qui commence en i et qu'une espace suit.
func phraseWordLink(text []byte, i int) (int, bool) {
	for _, link := range phraseWordLinks {
		end := i + len(link)
		if end < len(text) && bytes.EqualFold(text[i:end], link) {
			if r, _ := utf8.DecodeRune(text[end:]); isPhraseSpace(r) {
				return end, true
			}
		}
	}
	return 0, false
}

// phraseQualifierStarts : prépositions qui ouvrent un complément de l'indice, sans la casse.
var phraseQualifierStarts = map[string]bool{
	"de": true, "du": true, "des": true, "pour": true, "sur": true, "à": true, "au": true, "aux": true, "chez": true,
	"for": true, "of": true, "on": true, "to": true, "at": true,
}

// phraseQualifierMaxWords borne le complément (préposition comprise).
const phraseQualifierMaxWords = 5

// phraseQualifier lit, à partir de i, un complément de l'indice (préposition puis au plus quatre mots, même ligne)
// suivi de « : », « = » ou d'une liaison en mot, et rend la position de la valeur qui suit ; faux sinon.
func phraseQualifier(text []byte, i int) (int, bool) {
	words := 0
	for words < phraseQualifierMaxWords {
		start := i
		for i < len(text) {
			r, width := utf8.DecodeRune(text[i:])
			if !isQualifierRune(r) {
				break
			}
			i += width
		}
		if i == start {
			return 0, false
		}
		word := bytes.ToLower(text[start:i])
		if words == 0 {
			// « d'… » : l'élision ouvre le complément et porte le premier mot (« d'accès », « d’administration »).
			elided := bytes.HasPrefix(word, []byte("d'")) || bytes.HasPrefix(word, []byte("d’"))
			if !phraseQualifierStarts[string(word)] && !elided {
				return 0, false
			}
		}
		words++
		j := skipPhraseSpaces(text, i)
		if j < len(text) && (text[j] == ':' || text[j] == '=') {
			return skipPhraseSpaces(text, j+1), true
		}
		if k, ok := phraseWordLink(text, j); ok && words > 1 {
			return skipPhraseSpaces(text, k), true
		}
		if j == i {
			return 0, false
		}
		i = j
	}
	return 0, false
}

// isQualifierRune : caractère d'un mot du complément (lettre, chiffre, « _ », « - », « . », apostrophes).
func isQualifierRune(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' || r == '-' || r == '.' || r == '\'' || r == '’'
}

// phraseQuotes : guillemet d'ouverture → guillemet de fermeture.
var phraseQuotes = map[rune]rune{'"': '"', '\'': '\'', '`': '`', '«': '»', '“': '”', '‘': '’'}

// phraseValueSpan lit, à partir de i, un mot sans espace et rend l'étendue de la valeur s'il a la forme d'un mot de
// passe.
func phraseValueSpan(text []byte, i, hintStart int) (int, int, bool) {
	start := i
	closing := rune(-1)
	if i < len(text) {
		if r, width := utf8.DecodeRune(text[i:]); phraseQuotes[r] != 0 {
			closing = phraseQuotes[r]
			start = i + width
			if r == '«' {
				start = skipPhraseSpaces(text, start)
			}
		}
	}
	end, runes := start, 0
	for end < len(text) {
		r, width := utf8.DecodeRune(text[end:])
		if isJSWhitespace(r) {
			break
		}
		if runes++; runes > passwordPhraseMaxRunes+2 {
			return 0, 0, false
		}
		end += width
	}
	for end > start {
		r, width := utf8.DecodeLastRune(text[start:end])
		// « ) » fermante d'un appel (« getPassword(…) ») gardée : la référence de code est alors reconnue.
		if r != '.' && r != ',' && r != ';' && r != ':' && r != '?' && (r != ')' || bytes.IndexByte(text[start:end], '(') >= 0) {
			break
		}
		end -= width
	}
	if closing >= 0 && end > start {
		if r, width := utf8.DecodeLastRune(text[start:end]); r == closing {
			end -= width
		}
	}
	if closing < 0 && end > start {
		// Annonce écrite dans une chaîne déjà ouverte (« echo "mot de passe : <valeur>" ») : le guillemet qui ferme la
		// chaîne n'est pas dans la valeur. Lu seulement quand la valeur finit par un guillemet droit.
		if r, width := utf8.DecodeLastRune(text[start:end]); (r == '"' || r == '\'' || r == '`') && lineOpenQuote(text, hintStart, byte(r)) {
			end -= width
		}
	}
	if closing == '»' {
		// « valeur » : espace avant le guillemet fermant, mot suivant hors de la valeur.
		end = trimRightPhraseSpaces(text, start, end)
	}
	if isSubstituteFragment(text, start, end) {
		return 0, 0, false
	}
	if !passwordPhraseShape(text[start:end]) && (!followsPhraseSign(text, i) || !isRandomLetters(text[start:end])) {
		return 0, 0, false
	}
	return start, end, true
}

// followsPhraseSign dit si la valeur lue en i suit « : » ou « = » (espaces de la ligne passées).
func followsPhraseSign(text []byte, i int) bool {
	for i > 0 && (text[i-1] == ' ' || text[i-1] == '\t') {
		i--
	}
	return i > 0 && (text[i-1] == ':' || text[i-1] == '=')
}

// Bornes d'un mot de passe tout en lettres (isRandomLetters), en octets.
const (
	randomLettersMin = 10
	randomLettersMax = 64
)

// isRandomLetters dit si value, annoncée par un indice suivi de « : » ou « = », est un mot de passe tout en lettres
// (v0.17.0 ; relevé le 2026-12-14 : « mot de passe : <douze minuscules> » passait sans constat, faute de trois classes
// de caractères). Un mot de la langue suit souvent une telle annonce (« mot de passe : obligatoire ») : la valeur doit
// n'avoir rien d'un mot. Elle est faite de 10 à 64 lettres ASCII, le modèle de nom la juge plus coûteuse qu'un tirage
// au hasard (wordGap : sous son plancher), et elle n'est pas prononçable : cinq consonnes de suite, ou une voyelle sur
// cinq lettres au plus. Mesure (dictionnaire anglais et mots sans accent des documents du dépôt, 23 714 mots de 10
// lettres ou plus) : 0,3 % ont cette forme, des mots rares ; deux tiers des tirages de 10 minuscules l'ont.
func isRandomLetters(value []byte) bool {
	if len(value) < randomLettersMin || len(value) > randomLettersMax {
		return false
	}
	run, longest, vowels := 0, 0, 0
	for _, c := range value {
		switch {
		case !isASCIILower(c) && !isASCIIUpper(c):
			return false
		case bytes.IndexByte([]byte("aeiouyAEIOUY"), c) >= 0:
			vowels++
			run = 0
		default:
			run++
			longest = max(longest, run)
		}
	}
	if longest < 5 && vowels*5 > len(value) {
		return false
	}
	// Suite de l'alphabet (« abcdefghijklmn ») : un exemple, pas un mot de passe.
	consecutive := 0
	for i := 1; i < len(value); i++ {
		if value[i] == value[i-1]+1 {
			consecutive++
		}
	}
	if 2*consecutive >= len(value) {
		return false
	}
	_, name := wordGap(value, false)
	return !name && !safeLiteral(value)
}

// lineQuoteLookBehind borne la lecture de la ligne avant l'indice (coût linéaire même pour une ligne d'indices).
const lineQuoteLookBehind = 512

// lineOpenQuote dit si le guillemet quote est resté ouvert sur la ligne avant at (nombre impair d'occurrences dans
// les lineQuoteLookBehind octets qui précèdent).
func lineOpenQuote(text []byte, at int, quote byte) bool {
	from := max(0, at-lineQuoteLookBehind)
	from += bytes.LastIndexByte(text[from:at], '\n') + 1
	return bytes.Count(text[from:at], []byte{quote})%2 == 1
}

func trimRightPhraseSpaces(text []byte, start, end int) int {
	for end > start {
		r, width := utf8.DecodeLastRune(text[start:end])
		if !isPhraseSpace(r) {
			break
		}
		end -= width
	}
	return end
}

// passwordPhraseShape dit si value a la forme d'un mot de passe annoncé : longueur, trois classes, et rien qui en fasse
// une valeur fictive, un Substitut, une référence ou une adresse.
func passwordPhraseShape(value []byte) bool {
	if !utf8.Valid(value) {
		return false
	}
	runes := utf8.RuneCount(value)
	if runes < passwordPhraseMinRunes || runes > passwordPhraseMaxRunes {
		return false
	}
	var lower, upper, digit, other bool
	for _, r := range string(value) {
		switch {
		case isJSWhitespace(r) || unicode.IsControl(r):
			return false
		case unicode.IsLower(r):
			lower = true
		case unicode.IsUpper(r) || unicode.IsTitle(r):
			upper = true
		case '0' <= r && r <= '9':
			digit = true
		default:
			other = true
		}
	}
	classes := 0
	for _, present := range []bool{lower, upper, digit, other} {
		if present {
			classes++
		}
	}
	if classes < 3 {
		return false
	}
	if bytes.HasPrefix(value, []byte("${")) || bytes.HasPrefix(value, []byte("$(")) ||
		bytes.HasPrefix(value, []byte("{{")) || bytes.Contains(value, []byte("://")) ||
		(len(value) > 2 && value[0] == '%' && value[len(value)-1] == '%') || isFilePath(value) {
		return false
	}
	return !safeLiteral(value) && !isSafeReference(value) && !isShellCommandSubstitution(value)
}

// isFilePath dit si value est un chemin de fichier plutôt qu'un mot de passe : « ~/ », « ./ » ou « ../ » en tête, ou
// « / » en tête suivi d'au moins une autre barre (« grep PASSWORD ~/projet/compose.yaml », relevé sur un Poste réel le
// 2026-12-10). Un mot de passe qui contient des barres sans commencer ainsi (« Kx9/rT2/pq ») reste lu, de même qu'une
// seule barre en tête (« /Kx9#rT2pq »).
func isFilePath(value []byte) bool {
	if bytes.HasPrefix(value, []byte("~/")) || bytes.HasPrefix(value, []byte("./")) || bytes.HasPrefix(value, []byte("../")) {
		return true
	}
	return len(value) > 1 && value[0] == '/' && bytes.IndexByte(value[1:], '/') > 0
}
