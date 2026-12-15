// SPDX-License-Identifier: Apache-2.0

// Noms pris pour des valeurs (écart d'analyse ajouté en v0.17.0, absent de Secret Guard). Relevé le 2026-12-14 sur des
// fichiers de code passés à l'expurgation avant indexation : six étendues sur des noms, aucune sur une valeur.
//
//   - Nom d'en-tête HTTP affecté à un nom sensible (« API_KEY_HEADER = "X-Api-Key" », « "Authorization":
//     "Content-Type" ») : la valeur est le nom de l'en-tête, pas son contenu (isHeaderName).
//   - Variable de trois lettres au plus en minuscules, sans guillemets, dans une affectation de code (« secret = cle »,
//     « {"secret": cle, … } ») : une référence à une variable ; un fichier .env ou une affectation de shell (« A=cle »,
//     sans espace) la garde (isShortCodeReference).
//   - Instruction après « nom: » (« if not token: raise JWTError(…) », « if not secret: return None ») : le « : » est
//     celui d'un bloc Python, pas d'une affectation (isStatementValue).
//   - Empreinte nommée comme telle (« sha256 = <base64 de 32 octets> », « checksum_sha256: <64 hexadécimaux> ») : un
//     candidat d'entropie de la longueur exacte d'une empreinte, après un nom d'empreinte, n'est pas un secret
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

// isHeaderName dit si value (sans guillemets) est un nom d'en-tête HTTP.
func isHeaderName(value []byte) bool {
	v := strings.ToLower(string(jsTrim(value)))
	return headerNames[v] || xHeaderName.MatchString(v)
}

// isShortCodeReference dit si la valeur sans guillemets value (1 à 3 minuscules ou « _ ») est une variable de code :
// affectation dont le séparateur porte une espace (« secret = cle » ; une affectation de shell n'en a pas), ou
// valeur suivie, sur la ligne, de « , », « ) » ou « } » (argument, entrée de dictionnaire). Jamais dans un fichier
// .env ni une affectation d'environnement nue (bare : isBareEnvironmentAssignment).
func isShortCodeReference(text []byte, separator, value []byte, valueEnd int, bare bool) bool {
	if bare || len(value) == 0 || len(value) > 3 {
		return false
	}
	for _, c := range value {
		if !isASCIILower(c) && c != '_' {
			return false
		}
	}
	if bytes.ContainsAny(separator, " \t") && bytes.IndexByte(separator, '=') >= 0 {
		return true
	}
	next := skipSpacesAndTabs(text, valueEnd)
	return next < len(text) && (text[next] == ',' || text[next] == ')' || text[next] == '}')
}

// statementKeywords : mots qui ouvrent une instruction (Python surtout), jamais une valeur.
var statementKeywords = []string{"raise", "return", "yield", "await", "assert", "del", "pass", "continue", "break",
	"throw", "lambda", "print"}

// isStatementValue dit si la valeur sans guillemets qui commence en start est une instruction : un mot-clé, suivi
// d'une espace, de « ( », ou de la fin de ligne.
func isStatementValue(text []byte, start int) bool {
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

// digestNames : mots d'un nom qui annoncent une empreinte (le nom en contient un, coupé aux « _ », « - », « . »).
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
	for _, word := range strings.FieldsFunc(strings.ToLower(string(m[1])), func(r rune) bool { return r == '_' || r == '-' || r == '.' }) {
		if digestNames[word] {
			return true
		}
	}
	return false
}
