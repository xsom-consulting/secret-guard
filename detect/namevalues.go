// SPDX-License-Identifier: Apache-2.0

// Noms pris pour des valeurs (écart d'analyse ajouté en v0.17.0, absent de Secret Guard). Relevé le 2026-12-14 sur des
// fichiers de code passés à l'expurgation avant indexation : six étendues sur des noms, aucune sur une valeur.
//
//   - Nom d'en-tête HTTP affecté à un nom sensible (« "Authorization": "Content-Type" » ; « API_KEY_HEADER =
//     "X-Api-Key" » quand la clé dit « header ») : la valeur est le nom de l'en-tête, pas son contenu (isHeaderName).
//   - Variable de trois lettres au plus en minuscules, sans guillemets, dans une affectation de code, dont le nom
//     figure ailleurs dans le texte (« cle = lire() » puis « secret = cle ») : une référence à une variable ; un
//     fichier .env ou une affectation de shell (« A=cle », sans espace) la garde (isShortCodeReference).
//   - Instruction après « nom: » sur une ligne qui ouvre un bloc (« if not token: raise JWTError(…) ») : le « : » ferme
//     une condition Python, ce n'est pas un séparateur d'affectation (isStatementValue).
//   - Empreinte nommée comme telle (« sha256 = <base64 de 32 octets> », « checksum_sha256: <64 hexadécimaux> ») :
//     candidat d'entropie de la longueur exacte d'une empreinte, dans l'alphabet de son écriture, après un nom dont le
//     dernier mot annonce une empreinte et dont aucun mot n'annonce un secret (« hmac_key_sha256 » reste lu)
//     (isNamedDigest).
//
// Une valeur qui n'a que la forme décrite est écartée ; toute autre reste un constat (TestNamesAreNotSecrets).

package detect

import (
	"bytes"
	"regexp"
	"strings"
)

// headerNames : noms d'en-têtes HTTP courants, sans la casse. Un nom en « X-… » fait de mots est aussi un nom d'en-tête.
var headerNames = map[string]bool{
	"accept": true, "accept-encoding": true, "accept-language": true, "authorization": true, "cache-control": true,
	"content-disposition": true, "content-encoding": true, "content-length": true, "content-type": true, "cookie": true,
	"host": true, "origin": true, "proxy-authorization": true, "referer": true, "set-cookie": true, "user-agent": true,
	"www-authenticate": true, "if-none-match": true, "etag": true, "location": true,
}

// xHeaderName : « X- » suivi de mots de lettres séparés par « - » (« X-Api-Key », « x-auth-token »).
var xHeaderName = regexp.MustCompile(`^(?i)x(?:-[a-z]{2,24}){1,5}$`)

// isHeaderName dit si value (sans guillemets) est un nom d'en-tête HTTP : un nom courant (headerNames), ou un nom en
// « X-… » quand la clé elle-même dit qu'elle porte un nom d'en-tête (« API_KEY_HEADER », « auth_header »).
func isHeaderName(key, value []byte) bool {
	v := strings.ToLower(string(jsTrim(value)))
	if headerNames[v] {
		return true
	}
	return xHeaderName.MatchString(v) && strings.Contains(strings.ToLower(string(key)), "header")
}

// isShortCodeReference dit si la valeur sans guillemets value (1 à 3 minuscules ou « _ ») est une variable de code :
// le même nom figure ailleurs dans le texte, comme mot entier, à moins de shortReferenceReach octets (sa définition ou
// un autre usage), et l'affectation est de code : séparateur avec une espace (« secret = cle » ; une affectation de
// shell n'en a pas), ou valeur suivie, sur la ligne, de « , », « ) » ou « } » (argument, entrée de dictionnaire).
// Jamais dans un fichier .env ni une affectation d'environnement nue (bare : isBareEnvironmentAssignment).
func isShortCodeReference(text []byte, separator, value []byte, valueStart, valueEnd int, bare bool) bool {
	if bare || len(value) == 0 || len(value) > 3 {
		return false
	}
	for _, c := range value {
		if !isASCIILower(c) && c != '_' {
			return false
		}
	}
	if !usedElsewhere(text, value, valueStart) {
		return false
	}
	if bytes.ContainsAny(separator, " \t") && bytes.IndexByte(separator, '=') >= 0 {
		return true
	}
	next := skipSpacesAndTabs(text, valueEnd)
	return next < len(text) && (text[next] == ',' || text[next] == ')' || text[next] == '}')
}

// shortReferenceReach : octets lus de part et d'autre d'une variable courte pour y trouver un autre usage du nom.
const shortReferenceReach = 4_096

// usedElsewhere dit si name figure comme mot entier (ni lettre, ni chiffre, ni « _ » autour) dans text à moins de
// shortReferenceReach octets de at, ailleurs qu'en at.
func usedElsewhere(text, name []byte, at int) bool {
	from, to := max(0, at-shortReferenceReach), min(len(text), at+len(name)+shortReferenceReach)
	for i := from; i < to; {
		j := bytes.Index(text[i:to], name)
		if j < 0 {
			return false
		}
		p := i + j
		end := p + len(name)
		if p != at && (p == 0 || !isWordByte(text[p-1])) && (end == len(text) || !isWordByte(text[end])) {
			return true
		}
		i = p + 1
	}
	return false
}

// statementKeywords : mots qui ouvrent une instruction (Python surtout), jamais une valeur.
var statementKeywords = []string{"raise", "return", "yield", "await", "assert", "del", "pass", "continue", "break",
	"throw", "lambda", "print"}

// blockOpener : ligne qui ouvre un bloc Python avant le nom (« if not token: », « elif secret: »).
var blockOpener = regexp.MustCompile(`^[ \t]*(?:if|elif|while|else|except|for|with)\b`)

// isStatementValue dit si la valeur sans guillemets qui commence en start est une instruction : un mot-clé, suivi
// d'une espace, de « ( », ou de la fin de ligne, sur une ligne qui ouvre un bloc (blockOpener) : le « : » ferme alors
// la condition, ce n'est pas un séparateur d'affectation.
func isStatementValue(text []byte, start int) bool {
	lineStart := bytes.LastIndexByte(text[:start], '\n') + 1
	if !blockOpener.Match(text[lineStart:start]) {
		return false
	}
	for _, keyword := range statementKeywords {
		end := start + len(keyword)
		if end > len(text) || string(text[start:end]) != keyword {
			continue
		}
		if end == len(text) {
			return true
		}
		switch text[end] {
		case ' ', '\t', '(', '\r', '\n':
			return true
		}
	}
	return false
}

// digestNames : mots qui annoncent une empreinte, en dernier mot du nom (coupé aux « _ », « - », « . »).
var digestNames = map[string]bool{
	"md5": true, "sha1": true, "sha224": true, "sha256": true, "sha384": true, "sha512": true, "checksum": true,
	"digest": true, "hash": true, "integrity": true, "etag": true, "fingerprint": true, "empreinte": true,
}

// digestLengths : longueurs, en caractères, d'une empreinte MD5, SHA-1, SHA-224, SHA-256, SHA-384, SHA-512 écrite en
// hexadécimal ou en base64 (avec ou sans remplissage).
var digestLengths = map[int]bool{
	32: true, 40: true, 56: true, 64: true, 96: true, 128: true, // hexadécimal
	22: true, 24: true, 27: true, 28: true, 38: true, 43: true, 44: true, 86: true, 88: true, // base64
}

// digestNameBefore : nom (mots, chiffres, « _ », « - », « . », guillemets facultatifs) suivi de « : » ou « = » juste
// avant la valeur, sur la même ligne.
var digestNameBefore = regexp.MustCompile(`([A-Za-z0-9_.\-]{2,64})["']?[ \t]*[:=][ \t]*["']?$`)

// isNamedDigest dit si le candidat d'entropie value, qui commence en start, est une empreinte annoncée par son nom :
// longueur exacte d'une empreinte, et un nom d'empreinte juste avant sur la ligne.
func isNamedDigest(text []byte, start int, value []byte) bool {
	length := len(value)
	for length > 0 && value[length-1] == '=' {
		length--
	}
	if !digestLengths[len(value)] && !digestLengths[length] {
		return false
	}
	lineStart := bytes.LastIndexByte(text[:start], '\n') + 1
	from := max(lineStart, start-96)
	m := digestNameBefore.FindSubmatch(text[from:start])
	if m == nil {
		return false
	}
	words := strings.FieldsFunc(strings.ToLower(string(m[1])), func(r rune) bool { return r == '_' || r == '-' || r == '.' })
	if len(words) == 0 || !digestNames[words[len(words)-1]] {
		return false
	}
	// Un nom qui dit aussi un secret (« hmac_key_sha256 », « api_secret_hash ») : la valeur peut être une clé.
	for _, word := range words {
		if secretNameWords[word] {
			return false
		}
	}
	return isDigestAlphabet(value)
}

// secretNameWords : mots d'un nom qui annoncent un secret, même à côté d'un mot d'empreinte.
var secretNameWords = map[string]bool{
	"secret": true, "key": true, "salt": true, "pepper": true, "token": true, "password": true, "passwd": true,
	"pwd": true, "signing": true, "hmac": true, "private": true, "api": true, "auth": true, "credential": true,
	"credentials": true, "mdp": true, "cle": true,
}

// isDigestAlphabet dit si value est écrite tout en hexadécimal, ou tout en base64 (standard ou URL), remplissage
// compris.
func isDigestAlphabet(value []byte) bool {
	hex := true
	for _, c := range value {
		if !isASCIIDigit(c) && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			hex = false
		}
		if !isASCIIAlphanumeric(c) && c != '+' && c != '/' && c != '-' && c != '_' && c != '=' {
			return false
		}
	}
	return hex || len(value) != 32 && len(value) != 40 && len(value) != 56 && len(value) != 64 && len(value) != 96 && len(value) != 128
}
