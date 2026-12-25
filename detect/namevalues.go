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

// valueEndsExpression dit si rien ne suit la valeur p dans son expression : ni texte après le guillemet fermant
// (hasExpressionTail), ni, pour une valeur sans guillemets, autre chose que des blancs et « , ; ) } ] » jusqu'à la fin de
// la ligne. Une exclusion de nom ne vaut que pour une valeur seule (relecture du 2026-12-15 : « "Cookie" + <secret> »).
func valueEndsExpression(text []byte, p *parsedValue) bool {
	if p.kind == kindQuoted || p.kind == kindPlaceholder {
		return !hasExpressionTail(text, p)
	}
	return restOfLineIsStructure(p.scope(text), p.valueEnd)
}

// restOfLineIsStructure dit si la ligne, à partir de from, n'a que des blancs et « , ; ) } ] ».
func restOfLineIsStructure(text []byte, from int) bool {
	for i := from; i < len(text) && text[i] != '\n' && text[i] != '\r'; i++ {
		if !strings.ContainsRune(" \t,;)}]", rune(text[i])) {
			return false
		}
	}
	return true
}

// nextKeyAfterComma : après une virgule, le nom de l'entrée suivante d'un dictionnaire (« , "id": », « , id= »).
var nextKeyAfterComma = regexp.MustCompile(`^[ \t]*,[ \t]*["']?[A-Za-z_][A-Za-z0-9_]*["']?[ \t]*[:=]`)

// isShortCodeReference dit si la valeur sans guillemets value (1 à 3 minuscules ou « _ ») est une variable de code :
// le même nom figure ailleurs dans le texte, comme mot entier, à moins de shortReferenceReach octets (sa définition ou
// un autre usage) ; rien ne suit sur la ligne que de la structure (« , ; ) } ] ») ou, dans un dictionnaire dont la clé
// est entre guillemets ou après « ( » ou « { » sur la ligne, la clé de l'entrée suivante ; et l'affectation est de
// code : séparateur avec une espace (« secret = cle » ; une affectation de shell n'en a pas), ou clé de dictionnaire.
// Jamais dans un fichier .env ni une affectation d'environnement nue (bare : isBareEnvironmentAssignment).
func isShortCodeReference(text []byte, keyStart int, separator, value []byte, valueStart, valueEnd int, bare bool) bool {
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
	lineStart := bytes.LastIndexByte(text[:keyStart], '\n') + 1
	dictionary := (keyStart > 0 && (text[keyStart-1] == '"' || text[keyStart-1] == '\'')) ||
		bytes.ContainsAny(text[lineStart:keyStart], "({")
	if !restOfLineIsStructure(text, valueEnd) && (!dictionary || !nextKeyAfterComma.Match(text[valueEnd:])) {
		return false
	}
	return dictionary || (bytes.ContainsAny(separator, " \t") && bytes.IndexByte(separator, '=') >= 0)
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
	if !blockOpener.Match(text[lineStart:start]) || !statementLiteralsAreProse(text, start) {
		return false
	}
	for _, keyword := range statementKeywords {
		end := start + len(keyword)
		if end > len(text) || string(text[start:end]) != keyword {
			continue
		}
		rest := end
		for rest < len(text) && text[rest] != '\n' && text[rest] != '\r' {
			rest++
		}
		tail := bytes.TrimSpace(text[end:rest])
		if len(tail) == 0 {
			return true
		}
		if bareStatements[keyword] || (text[end] != ' ' && text[end] != '\t' && text[end] != '(') {
			// « pass », « continue », « break » n'ont rien après eux.
			return false
		}
		return isPlainCodeTail(tail)
	}
	return false
}

// bareStatements : instructions qui ne prennent rien après elles.
var bareStatements = map[string]bool{"pass": true, "continue": true, "break": true}

// isPlainCodeTail dit si tail, ce qui suit le mot-clé d'une instruction, n'est que du code ordinaire : hors des
// littéraux entre guillemets (jugés par statementLiteralsAreProse), seulement des identifiants, des nombres et la
// ponctuation d'un appel (« ( ) [ ] , . : = »), chaque identifiant étant un nom (nameTokenLetters : « JWTError »,
// isWordName) ou un mot ordinaire
// (isProseWord), en un mot au plus de « _ », jamais un mot à la forme d'un secret. Un autre signe (« ! », « $ »…) :
// faux.
func isPlainCodeTail(tail []byte) bool {
	code := make([]byte, 0, len(tail))
	for i := 0; i < len(tail); i++ {
		if quote := tail[i]; quote == '"' || quote == '\'' || quote == '`' {
			closing := bytes.IndexByte(tail[i+1:], quote)
			if closing < 0 {
				return false
			}
			i += closing + 1
			code = append(code, ' ')
			continue
		}
		code = append(code, tail[i])
	}
	for _, c := range code {
		if !isASCIIAlphanumeric(c) && !strings.ContainsRune(" \t()[],.:=_", rune(c)) {
			return false
		}
	}
	for _, token := range bytes.FieldsFunc(code, func(r rune) bool { return strings.ContainsRune(" \t()[],.:=", r) }) {
		digits := true
		for _, c := range token {
			digits = digits && isASCIIDigit(c)
		}
		if digits {
			continue
		}
		if HasSecretShape(token) {
			return false
		}
		plain := true
		for _, part := range bytes.Split(token, []byte("_")) {
			if _, name := nameTokenLetters(part); len(part) > 0 && !name && !isWordName(part) && !isProseWord(string(part)) {
				plain = false
			}
		}
		if !plain {
			return false
		}
	}
	return true
}

// statementLiteralsAreProse dit si chaque littéral entre guillemets de la ligne, à partir de start, est un message en
// prose (isProseWords, deux mots au moins : « "Token invalide ou expiré" ») ; un littéral d'un seul mot, ou qui a
// chiffres ou signes, peut être un secret (« return "<valeur>" », « os.environ.get("DB", "<valeur>") ») : faux.
func statementLiteralsAreProse(text []byte, start int) bool {
	end := start
	for end < len(text) && text[end] != '\n' && text[end] != '\r' {
		end++
	}
	line := text[start:end]
	for i := 0; i < len(line); i++ {
		quote := line[i]
		if quote != '"' && quote != '\'' && quote != '`' {
			continue
		}
		closing := bytes.IndexByte(line[i+1:], quote)
		if closing < 0 {
			return false
		}
		literal := line[i+1 : i+1+closing]
		if len(bytes.Fields(literal)) < 2 || !isProseWords(literal) {
			return false
		}
		i += closing + 1
	}
	return true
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
	words := nameWords(m[1])
	if len(words) == 0 || !digestNames[words[len(words)-1]] {
		return false
	}
	// Longueurs base64 d'un SHA-256 (43, 44) : seulement sous un nom d'algorithme ou d'intégrité, jamais « hash ».
	if !isDigestHex(value) && !strings.HasPrefix(words[len(words)-1], "sha") && words[len(words)-1] != "digest" &&
		words[len(words)-1] != "integrity" {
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
	"pwd": true, "signing": true, "hmac": true, "private": true, "api": true, "apikey": true, "auth": true,
	"credential": true, "credentials": true, "mdp": true, "cle": true, "passphrase": true, "pin": true, "session": true,
	"cookie": true, "webhook": true, "refresh": true, "access": true, "bearer": true, "jwt": true, "otp": true,
	"totp": true, "seed": true, "cache": true,
}

// nameWords coupe un nom en mots, en minuscules : aux « _ », « - », « . », et entre une minuscule ou un chiffre et une
// majuscule (« apiKey.hash » : api, key, hash).
func nameWords(name []byte) []string {
	var words []string
	start := 0
	flush := func(end int) {
		if end > start {
			words = append(words, strings.ToLower(string(name[start:end])))
		}
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c == '_' || c == '-' || c == '.':
			flush(i)
			start = i + 1
		case isASCIIUpper(c) && i > start && (isASCIILower(name[i-1]) || isASCIIDigit(name[i-1])):
			flush(i)
			start = i
		}
	}
	flush(len(name))
	return words
}

// isDigestHex dit si value n'est faite que de chiffres hexadécimaux.
func isDigestHex(value []byte) bool {
	for _, c := range value {
		if !isASCIIDigit(c) && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return true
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
