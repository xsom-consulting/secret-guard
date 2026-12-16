// SPDX-License-Identifier: Apache-2.0

package detect

import (
	"strings"
	"testing"
)

// TestSecretRangeBounds : une étendue hors du contenu est rendue telle quelle, sans lecture ; FirstLineSecretEnd
// refuse des règles absentes, un constat du client et une étendue hors du contenu.
func TestSecretRangeBounds(t *testing.T) {
	content := []byte("TOKEN=" + syntheticGitHubToken())
	for _, f := range []Finding{
		{RuleID: ruleDatabaseURL, ByteStart: -1, ByteEnd: 3},
		{RuleID: ruleDatabaseURL, ByteStart: 4, ByteEnd: 2},
		{RuleID: rulePrivateKeyComplete, ByteStart: 0, ByteEnd: len(content) + 1},
	} {
		if start, end := SecretRange(content, f); start != f.ByteStart || end != f.ByteEnd {
			t.Errorf("%+v : %d..%d", f, start, end)
		}
	}
	rules := loadInitialRules(t)
	result := Scan(content, rules, Options{})
	if !result.Complete || len(result.Findings) != 1 {
		t.Fatalf("%+v", result)
	}
	f := result.Findings[0]
	if start, end := SecretRange(content, f); start != f.ByteStart || end != f.ByteEnd {
		t.Errorf("jeton : %d..%d, étendue entière attendue", start, end)
	}
	var none *Rules
	for _, c := range []struct {
		rules *Rules
		f     Finding
	}{
		{none, f}, {&Rules{}, f}, {rules, Finding{RuleID: f.RuleID, ByteStart: 0, ByteEnd: len(content) + 1}},
		{rules, Finding{RuleID: f.RuleID, ByteStart: -1, ByteEnd: 1}},
		{rules, Finding{RuleID: customRulePrefix + "interne", ByteStart: f.ByteStart, ByteEnd: f.ByteEnd}},
	} {
		if end, ok := c.rules.FirstLineSecretEnd(content, c.f); ok || end != 0 {
			t.Errorf("%+v : %d %t", c.f, end, ok)
		}
	}
}

// TestSecretRangeValueOnly (v0.17.0) : l'étendue d'une affectation dont la valeur est suivie d'un texte sur la même
// ligne (« password = "x" et la suite ») est ramenée à la valeur ; la suite, qui ne porte aucun littéral, est gardée.
func TestSecretRangeValueOnly(t *testing.T) {
	rules := loadInitialRules(t)
	value := "OBH" + "aA5pTy" + "12rN7"
	stripe := "sk_" + "test_" + "abcDEF123456ghiJKL7890"
	cases := []struct{ content, want string }{
		{`password = "` + value + `" et la suite du texte`, `password = "█" et la suite du texte`},
		{`password = '` + value + `', autre = 3`, `password = '█', autre = 3`},
		{`password = ` + value + ` # commentaire`, `password = █ # commentaire`},
		{`password = ` + value + ` // commentaire`, `password = █ // commentaire`},
		{`api_key="` + stripe + `" et encore du texte`, `api_key="█" et encore du texte`},
		{`le token = "abcDEF` + `123456ghiJKL" puis la suite`, `le token = "█" puis la suite`},
		// La suite porte un autre littéral, ou n'est pas faite de mots : étendue entière, rien n'est laissé au hasard.
		{`password = "` + value + `" + "` + value + `x"`, `password = █`},
		{`password = "` + value + `" && envoie ` + value + `Z9`, `password = █`},
		// Sans guillemets, des mots peuvent être la suite d'une phrase de passe : étendue entière.
		{`password: ` + value + ` et la suite du texte`, `password: █`},
		{`password = ` + value + ` # avant : ` + value + `Z9`, `password = █`},
		// Valeur seule : inchangée.
		{`password = "` + value + `"`, `password = "█"`},
		{`password: ` + value, `password: █`},
	}
	for _, c := range cases {
		content := []byte(c.content)
		result := Scan(content, rules, Options{})
		if !result.Complete || len(result.Findings) != 1 {
			t.Fatalf("%q : %+v", c.want, result)
		}
		start, end := SecretRange(content, result.Findings[0])
		if got := string(content[:start]) + "█" + string(content[end:]); got != c.want {
			t.Errorf("%q, attendu %q", strings.ReplaceAll(got, value, "<valeur>"), c.want)
		}
	}
}
