// SPDX-License-Identifier: Apache-2.0

// URL à identifiants abîmée : « postgres://admin:< motdepasse@hôte » (chevron, espace ou guillemet collés entre le
// « : » de l'information utilisateur et le mot de passe, en général par un copier-coller ou un gabarit mal rempli).
//
// Écart avec Secret Guard (UPSTREAM.md) : scanCredentialUrls s'arrête au premier caractère qui ne peut pas être dans
// une URL (« [^\s"'<>] ») ; l'URL « postgres://admin: » n'a alors pas d'identifiants et le mot de passe qui suit passe
// en clair. Le moteur recolle les morceaux : un secret de plus détecté, jamais un secret manqué.

package detect

import (
	"bytes"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// brokenURLNoiseMax : nombre de caractères parasites admis entre deux morceaux.
	brokenURLNoiseMax = 4
	// brokenURLRounds : nombre de morceaux recollés au plus après « utilisateur: » : le mot de passe, puis « @hôte »
	// s'il en est séparé.
	brokenURLRounds = 2
)

// isBrokenURLNoise dit si c est un caractère parasite d'une URL abîmée : espace, tabulation, chevron ou guillemet,
// jamais une fin de ligne.
func isBrokenURLNoise(c byte) bool {
	switch c {
	case ' ', '\t', '<', '>', '"', '\'':
		return true
	}
	return false
}

// endsWithBareUserinfo dit si candidate est « schéma://utilisateur: » : information utilisateur ouverte par un « : »
// final, sans « @ » ni fin d'autorité après « :// ».
func endsWithBareUserinfo(candidate []byte) bool {
	if len(candidate) == 0 || candidate[len(candidate)-1] != ':' {
		return false
	}
	sep := bytes.Index(candidate, []byte("://"))
	if sep <= 0 {
		return false
	}
	userinfo := candidate[sep+3 : len(candidate)-1]
	if len(userinfo) == 0 {
		return false
	}
	return !bytes.ContainsAny(userinfo, "@/?#\\:")
}

// brokenCredentialURL recolle l'URL abîmée qui commence à start et dont la partie lisible, « schéma://utilisateur: »,
// finit à candEnd. Elle saute au plus brokenURLNoiseMax caractères parasites, lit un morceau de queue d'URL, et
// recommence au plus brokenURLRounds fois, jusqu'à obtenir une URL dont le mot de passe est non vide. Elle rend la fin
// de l'URL dans text (ponctuation finale exclue), l'étendue du mot de passe dans text (parasites exclus) et le mot de
// passe encodé lu par urlPassword.
func brokenCredentialURL(text []byte, start, candEnd int) (end, passwordStart, passwordEnd int, password string, ok bool) {
	if candEnd <= start || candEnd > len(text) || !endsWithBareUserinfo(text[start:candEnd]) {
		return 0, 0, 0, "", false
	}
	repaired := append([]byte(nil), text[start:candEnd]...)
	firstPiece := -1
	cur := candEnd
	for round := 0; round < brokenURLRounds; round++ {
		p := cur
		for noise := 0; p < len(text) && noise < brokenURLNoiseMax && isBrokenURLNoise(text[p]); noise++ {
			p++
		}
		if p == cur || p == len(text) || isBrokenURLNoise(text[p]) {
			return 0, 0, 0, "", false
		}
		if round > 0 && text[p] != '@' {
			// Second morceau : seulement la suite « @hôte » d'un mot de passe entouré (« <motdepasse>@hôte ») ; le mot de
			// passe est toujours un seul morceau, jamais une phrase recollée.
			return 0, 0, 0, "", false
		}
		q := p
		for units := 0; q < len(text); {
			c, width := utf8.DecodeRune(text[q:])
			u := 1
			if c > 0xFFFF {
				u = 2
			}
			if !isCredentialURLTail(c) || units+u > credentialURLTailMax {
				break
			}
			units += u
			q += width
		}
		if q == p {
			return 0, 0, 0, "", false
		}
		if firstPiece < 0 {
			firstPiece = p
		}
		repaired = append(repaired, text[p:q]...)
		stripped := stripTrailingURLPunctuation(repaired)
		if pw, parsed := urlPassword(stripped); parsed && pw != "" {
			end = q - (len(repaired) - len(stripped))
			at := bytes.LastIndexByte(text[firstPiece:end], '@')
			if at < 0 {
				return 0, 0, 0, "", false
			}
			passwordEnd = firstPiece + at
			for passwordEnd > firstPiece && isBrokenURLNoise(text[passwordEnd-1]) {
				passwordEnd--
			}
			if passwordEnd <= firstPiece {
				return 0, 0, 0, "", false
			}
			// Gabarit de documentation (« schéma://utilisateur:<password>@hôte ») : la valeur fictive se juge avec ses
			// chevrons, comme Secret Guard juge « <password> ».
			if text[firstPiece-1] == '<' && passwordEnd < len(text) && text[passwordEnd] == '>' &&
				safeLiteral(text[firstPiece-1:passwordEnd+1]) {
				return 0, 0, 0, "", false
			}
			return end, firstPiece, passwordEnd, pw, true
		}
		cur = q
	}
	return 0, 0, 0, "", false
}

// brokenURLPasswordRange rend l'étendue du mot de passe d'une étendue qui est exactement une URL abîmée trouvée par
// scanCredentialURLs.
func brokenURLPasswordRange(span []byte) (int, int, bool) {
	candEnd := 0
	for candEnd < len(span) && !isBrokenURLNoise(span[candEnd]) {
		candEnd++
	}
	end, start, passwordEnd, _, ok := brokenCredentialURL(span, 0, candEnd)
	if !ok || end != len(span) {
		return 0, 0, false
	}
	return start, passwordEnd, true
}

// slashPasswordRange rend, dans candidate (URL candidate de scanCredentialURLs), l'étendue d'un mot de passe qui
// contient une barre oblique écrite telle quelle (v0.17.0) : « schéma://utilisateur:mot/de/passe@hôte/chemin ». La
// norme arrête l'autorité à la première barre : « utilisateur:mot » y est alors un hôte et un port invalide, et l'URL
// est refusée ; relevé le 2026-12-14, le mot de passe passait sans constat. Il est lu quand :
//   - ce qui précède la première barre est « utilisateur:début », sans « @ », le début n'étant pas un port (pas que
//     des chiffres) ;
//   - un « @ » suit, avant « ? » ou « # », lui-même suivi d'un hôte valide ;
//   - le mot de passe, du « : » au dernier « @ », a la forme d'un mot de passe annoncé (passwordPhraseShape sans le
//     refus des chemins : 8 points de code, trois classes de caractères) : « dépôt:organisation/projet@version » n'en
//     a que deux.
func slashPasswordRange(candidate []byte) (int, int, bool) {
	sep := bytes.Index(candidate, []byte("://"))
	if sep <= 0 {
		return 0, 0, false
	}
	special := specialSchemes[strings.ToLower(string(candidate[:sep]))]
	restStart := sep + 3
	slash := bytes.IndexByte(candidate[restStart:], '/')
	if slash <= 0 {
		return 0, 0, false
	}
	first := candidate[restStart : restStart+slash]
	colon := bytes.IndexByte(first, ':')
	if colon <= 0 || colon == len(first)-1 || bytes.ContainsAny(first, "@?#\\") {
		return 0, 0, false
	}
	digits := true
	for _, c := range first[colon+1:] {
		digits = digits && isASCIIDigit(c)
	}
	if digits {
		return 0, 0, false
	}
	end := len(candidate)
	if stop := bytes.IndexAny(candidate[restStart:], "?#"); stop >= 0 {
		end = restStart + stop
	}
	at := bytes.LastIndexByte(candidate[restStart:end], '@')
	if at < 0 {
		return 0, 0, false
	}
	at += restStart
	hostEnd := len(candidate)
	if stop := bytes.IndexAny(candidate[at+1:], "/?#"); stop >= 0 {
		hostEnd = at + 1 + stop
	}
	if hostEnd == at+1 || !validHostAndPort(candidate[at+1:hostEnd], special) {
		return 0, 0, false
	}
	passwordStart := restStart + colon + 1
	password := candidate[passwordStart:at]
	if bytes.IndexByte(password, '@') >= 0 || !threeClassPassword(password) || safeLiteral(password) {
		return 0, 0, false
	}
	return passwordStart, at, true
}

// threeClassPassword dit si value a 8 à 256 points de code et trois classes de caractères au moins (minuscules,
// majuscules, chiffres, autres), sans blanc ni caractère de commande.
func threeClassPassword(value []byte) bool {
	if !utf8.Valid(value) {
		return false
	}
	if runes := utf8.RuneCount(value); runes < passwordPhraseMinRunes || runes > passwordPhraseMaxRunes {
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
	return classes >= 3
}
