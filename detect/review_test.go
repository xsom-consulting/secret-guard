// SPDX-License-Identifier: Apache-2.0

package detect

import (
	"strings"
	"testing"
	"time"
)

// Relecture adverse du 2026-12-15 (v0.17.0 avant fusion) : entrées où la v0.16.1 masquait le secret et où les
// exclusions de noms ou la valeur seule l'auraient laissé en clair. Valeurs construites à l'exécution.
func TestReviewNoLeak(t *testing.T) {
	rules := loadInitialRules(t)
	p := "Spr" + "ing2026" + "!x"
	leaks := func(content string) bool {
		out := maskFindings(t, rules, content)
		return strings.Contains(out, p) || strings.Contains(out, "hunter2") || strings.Contains(out, "yBMWXaS") ||
			strings.Contains(out, "FWCEPyY") || strings.Contains(out, "kqzvhtrmwpxlb") || strings.Contains(out, "battery staple") ||
			strings.Contains(out, "ngFb51") || strings.Contains(out, "g5ubbb") || strings.Contains(out, "ma61eqjom") ||
			strings.Contains(out, "x6MEOLe")
	}
	for _, content := range []string{
		// Instruction : la ligne porte un littéral qui a la forme d'un secret.
		`    if not password: return "` + p + `"`,
		`    if not db_password: return os.environ.get("DB", "` + p + `")`,
		// Nom d'en-tête suivi d'une autre valeur.
		`password = "Cookie" + "` + p + `"`,
		`password: "Authorization" ` + p,
		`# password: "Cookie" ` + p,
		// Variable courte suivie d'une autre valeur.
		"login: bob\npassword: bob, " + p,
		"abc = 1\npassword: abc, " + p,
		// Valeur seule : suite collée, échappée, ou qui peut porter un secret.
		`PASSWORD="Ab1!"ma61eqjom`,
		`export PASSWORD="` + p + `"x6MEOLe`,
		`password = "` + p + `"\ x6MEOLe`,
		// « "x" # commentaire » : le commentaire n'a jamais fait partie de l'étendue (hasExpressionTail de l'origine
		// s'arrête au « # ») ; un secret écrit en commentaire y reste en clair, comme en v0.16.1 (limite connue).
		`password = "` + p + `" and the old one was FWCEPyY`,
		`password = "` + p + `" or kqzvhtrmwpxlb`,
		`password = "` + p + `" or correct horse battery staple`,
		`password = "` + p + `" + ngFb51`,
		`password = "` + p + `" // second half g5ubbb`,
		`password = ` + p + ` # old was hunter2`,
		// Arguments après une option longue, et valeur sans guillemets après une instruction.
		`mysql --password=` + p + ` ma61eqjom`,
		`run --password=` + p + ` extra x6MEOLe`,
		`if token: return ` + p,
		`if not password: print ` + p,
		`with password: pass ` + p,
		`if token: return Spring` + "C3J2x",
	} {
		if leaks(content) {
			t.Errorf("fuite : %q", strings.ReplaceAll(maskFindings(t, rules, content), p, "<valeur>"))
		}
	}
	// Empreintes nommées : un nom qui dit aussi un secret garde le constat d'entropie.
	digest := "MV9b23bQeMQ7isAGTkoBZGErH853yGk0W/yUx1iU7dM="
	for _, content := range []string{
		`apiKey.hash = "` + digest + `"`, `session_hash = "` + digest + `"`, `webhook_digest = "` + digest + `"`,
		`refresh_fingerprint = "` + digest + `"`, `passphrase_sha256 = "` + digest + `"`, `pin_hash = "` + digest + `"`,
		`cache.hash = "` + digest + `"`,
	} {
		if maskFindings(t, rules, content) == content {
			t.Errorf("%q : empreinte écartée à tort", content)
		}
	}
}

// TestReviewProseTailKept : la suite d'une phrase ordinaire reste après la valeur seule.
func TestReviewProseTailKept(t *testing.T) {
	rules := loadInitialRules(t)
	p := "OBH" + "aA5pTy" + "12rN7"
	for _, c := range []struct{ content, want string }{
		{`password = "` + p + `" et la suite du texte`, `password = "█" et la suite du texte`},
		{`password = "` + p + `" puis on relance le service.`, `password = "█" puis on relance le service.`},
		{`password = "` + p + `" # mot de passe de la base`, `password = "█" # mot de passe de la base`},
		{`password = "` + p + `", autre = 3`, `password = "█", autre = 3`},
	} {
		if got := maskFindings(t, rules, c.content); got != c.want {
			t.Errorf("%q, attendu %q", strings.ReplaceAll(got, p, "<valeur>"), c.want)
		}
	}
}

// TestReviewJoinedWindowsLinear : des lignes jamais décodables ne rendent pas l'analyse quadratique.
func TestReviewJoinedWindowsLinear(t *testing.T) {
	rules := loadInitialRules(t)
	content := []byte(strings.Repeat("ab-cd/ef9\n", 100_000))
	start := time.Now()
	Scan(content, rules, Options{})
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("1 Mio de lignes courtes analysé en %v", elapsed)
	}
}
