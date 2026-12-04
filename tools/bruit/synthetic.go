// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/rand"
	"fmt"
	"io"
	"math/big"
	"strings"

	"github.com/xsom-consulting/secret-guard/pack"
)

// Secrets synthétiques du corpus tenu à l'écart (mode ecart). Chaque générateur écrit une ligne qui porte une valeur
// tirée au hasard à chaque passe : la forme est connue, la valeur ne l'est jamais. Une valeur n'est jamais écrite
// ailleurs que dans le texte analysé en mémoire.

// randomSource : source des tirages (crypto/rand ; remplacée dans les essais).
var randomSource io.Reader = rand.Reader

// Alphabets des tirages, construits à partir de plages de caractères : une longue suite écrite d'un bloc aurait la
// forme d'une valeur à forte entropie.
var (
	upperDigits  = charRange('A', 'Z') + digits
	alphanumeric = charRange('A', 'Z') + charRange('a', 'z') + digits
	base64URL    = alphanumeric + "-_"
	base64Std    = alphanumeric + "+/"
	passwordSet  = alphanumeric + "!#%&*+-=?@^_"
)

const digits = "0123456789"

// charRange rend les caractères de first à last, dans l'ordre ASCII.
func charRange(first, last byte) string {
	var b strings.Builder
	for c := first; c <= last; c++ {
		b.WriteByte(c)
	}
	return b.String()
}

// synthetic est une ligne à insérer et l'étendue de la valeur dans cette ligne, en octets.
type synthetic struct {
	line       string
	start, end int
}

type generator struct {
	family pack.Family
	make   func() (synthetic, error)
}

// generators : tirés à tour de rôle, un par fichier. Familles du Pack ; jetons de fournisseurs aux formats publics.
var generators = []generator{
	{pack.FamilyFixedPattern, prefixed("jeton ", "ghp_", alphanumeric, 36, "")},
	{pack.FamilyFixedPattern, prefixed("aws_access_key_id ", "AKIA", upperDigits, 16, "")},
	{pack.FamilyFixedPattern, prefixed("clé ", "sk_live_", alphanumeric, 24, "")},
	{pack.FamilyFixedPattern, prefixed("token: ", "glpat-", base64URL, 20, "")},
	{pack.FamilyFixedPattern, ibanLine},
	{pack.FamilyPrivateKey, privateKeyBlock},
	{pack.FamilyCredentialURL, prefixed("DATABASE_URL=postgres://app:", "", alphanumeric, 18, "@db.interne.example:5432/app")},
	{pack.FamilyContextualAssignment, prefixed("pass"+"word = \"", "", passwordSet, 18, "\"")},
	{pack.FamilyContextualAssignment, prefixed("\"api_"+"key\": \"", "", alphanumeric, 32, "\"")},
	{pack.FamilyEntropy, prefixed("ref ", "", base64Std, 40, "")},
}

// randomString tire n caractères de alphabet, sans biais.
func randomString(alphabet string, n int) (string, error) {
	var b strings.Builder
	limit := big.NewInt(int64(len(alphabet)))
	for range n {
		index, err := rand.Int(randomSource, limit)
		if err != nil {
			return "", err
		}
		b.WriteByte(alphabet[index.Int64()])
	}
	return b.String(), nil
}

// prefixed : before, puis la valeur (prefix et n caractères de alphabet), puis after. Le préfixe fait partie de la valeur.
func prefixed(before, prefix, alphabet string, n int, after string) func() (synthetic, error) {
	return func() (synthetic, error) {
		body, err := randomString(alphabet, n)
		if err != nil {
			return synthetic{}, err
		}
		value := prefix + body
		return synthetic{line: before + value + after, start: len(before), end: len(before) + len(value)}, nil
	}
}

// ibanLine : IBAN français à clé valide (ISO 13616, modulo 97), écrit par groupes de quatre.
func ibanLine() (synthetic, error) {
	bban, err := randomString(digits, 23)
	if err != nil {
		return synthetic{}, err
	}
	check := 98 - mod97(bban+"152700") // « FR00 » : F = 15, R = 27, puis les deux zéros
	compact := fmt.Sprintf("FR%02d%s", check, bban)
	var groups []string
	for i := 0; i < len(compact); i += 4 {
		groups = append(groups, compact[i:min(i+4, len(compact))])
	}
	value := strings.Join(groups, " ")
	before := "IBAN : "
	return synthetic{line: before + value, start: len(before), end: len(before) + len(value)}, nil
}

// mod97 : reste de la division par 97 d'un nombre écrit en chiffres décimaux.
func mod97(number string) int {
	rest := 0
	for _, c := range number {
		rest = (rest*10 + int(c-'0')) % 97
	}
	return rest
}

// privateKeyBlock : bloc PEM d'une clé RSA, corps en base64 tiré au hasard.
func privateKeyBlock() (synthetic, error) {
	var lines []string
	for range 6 {
		line, err := randomString(base64Std, 64)
		if err != nil {
			return synthetic{}, err
		}
		lines = append(lines, line)
	}
	label := "RSA PRIVATE" + " KEY"
	value := "-----BEGIN " + label + "-----\n" + strings.Join(lines, "\n") + "\n-----END " + label + "-----"
	return synthetic{line: value, start: 0, end: len(value)}, nil
}

// insert place la ligne au premier saut de ligne après le milieu du contenu (à la fin s'il n'y en a pas) et rend le
// nouveau contenu et l'étendue de la valeur dans ce contenu.
func insert(content []byte, s synthetic) ([]byte, int, int) {
	at := len(content)
	if index := strings.IndexByte(string(content[len(content)/2:]), '\n'); index >= 0 {
		at = len(content)/2 + index + 1
	}
	prefix := ""
	if at > 0 && content[at-1] != '\n' {
		prefix = "\n"
	}
	added := prefix + s.line + "\n"
	out := make([]byte, 0, len(content)+len(added))
	out = append(out, content[:at]...)
	out = append(out, added...)
	out = append(out, content[at:]...)
	offset := at + len(prefix)
	return out, offset + s.start, offset + s.end
}
