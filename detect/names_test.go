// SPDX-License-Identifier: Apache-2.0

package detect

import (
	"strings"
	"testing"
)

// Noms pris pour des valeurs (relevé du 2026-12-14 sur des fichiers de code, v0.16.1) : un nom d'en-tête HTTP, une
// variable de trois lettres, une instruction Python après « token: », une empreinte nommée comme telle. v0.17.0.
func TestNamesAreNotSecrets(t *testing.T) {
	rules := loadInitialRules(t)
	digest := "MV9b23bQeMQ7isAGTkoBZGErH853yGk0W/yUx1iU7dM" // 43 caractères : SHA-256 en base64
	hex := strings.Repeat("3ce98b4f13cea0e7", 4)
	for _, content := range []string{
		`api_key = "Content-Type"`,
		`"Authorization": "Content-Type"`,
		`token: "Content-Type"`,
		`API_KEY_HEADER = "X-Api-Key"`,
		`auth_token_header: "x-auth-token"`,
		"cle = lire_cle()\nsecret = cle",
		"cle = lire_cle()\npassword = cle",
		"cle = lire_cle()\nheaders = {\"secret\": cle, \"id\": 3}",
		"token = jwt.decode(x)\nif not token: raise JWTError(\"Token invalide ou expiré\")",
		"if not secret: return None",
		"while not password: raise ValueError(\"vide\")",
		`sha256 = "` + digest + `="`,
		`sha256: ` + digest,
		`"sha256": "` + digest + `"`,
		`checksum_sha256 = ` + hex,
		`integrity: sha256-` + digest + `=`,
	} {
		if got := maskFindings(t, rules, content); got != content {
			t.Errorf("%q : constat inattendu, %q", content, got)
		}
	}
	// Une vraie valeur reste trouvée.
	value := "Xq7" + "Lm2Pz9" + "Wr4Tn5"
	for _, c := range []struct{ content, want string }{
		{`api_key = "` + value + `"`, `api_key = "█"`},
		{`password = ` + value, `password = █`},
		{`token: "Bearer ` + value + `"`, `token: "Bearer █"`},
		{"password=adm\n", "password=█\n"},
		{`password = cle`, `password = █`},                               // nom utilisé nulle part ailleurs : valeur
		{`API_KEY = "X-Api-Key"`, `API_KEY = "█"`},                       // la clé ne dit pas « header »
		{"[base]\npassword: return", "[base]\npassword: █"},              // aucune ligne de bloc
		{`hmac_key_sha256 = "` + digest + `="`, `hmac_key_sha256 = "█"`}, // le nom dit un secret
		{`sha256_secret = "` + digest + `="`, `sha256_secret = "█"`},     // le dernier mot n'est pas une empreinte
		{`DB_PASSWORD=cle`, `DB_PASSWORD=█`},
		{`secret_key: ` + value, `secret_key: █`},
		{`sha256 = "` + value + value + `"`, `sha256 = "` + value + value + `"`}, // longueur d'aucune empreinte : hors règle d'entropie ici aussi
		{`password: "Content-Type-` + value + `"`, `password: "█"`},
	} {
		if got := maskFindings(t, rules, c.content); got != c.want {
			t.Errorf("%q, attendu %q", strings.ReplaceAll(got, value, "<valeur>"), c.want)
		}
	}
}
