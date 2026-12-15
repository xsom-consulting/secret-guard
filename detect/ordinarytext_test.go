// SPDX-License-Identifier: Apache-2.0

package detect

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// Texte ordinaire (relevé du 2026-12-14, expurgation de transcriptions avant indexation) : des identifiants de
// requête, des UUID et de la prose mêlée à du code épuisaient les budgets de l'origine (128 décodages, 128 fenêtres)
// et rendaient l'analyse incomplète, donc un refus. Ces textes ne portent aucune charge base64 : rien n'y est ignoré
// quand ils sont analysés en entier.

// ordinaryID rend un identifiant de n caractères tirés de l'alphabet base64 URL, déterministe (jamais un secret).
func ordinaryID(seed, n int) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	out := make([]byte, n)
	state := uint32(seed)*2654435761 + 12345
	for i := range out {
		state = state*1664525 + 1013904223
		out[i] = alphabet[(state>>16)%uint32(len(alphabet))]
	}
	return string(out)
}

func ordinaryUUID(seed int) string {
	h := fmt.Sprintf("%08x%08x%08x%08x", uint32(seed)*2654435761, uint32(seed)*40503+7, uint32(seed)*97+13, uint32(seed)*7919+1)
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

func TestOrdinaryTextStaysComplete(t *testing.T) {
	rules := loadInitialRules(t)
	cases := map[string]func() string{
		"300 lignes d'UUID": func() string {
			var b strings.Builder
			for i := 0; i < 300; i++ {
				fmt.Fprintf(&b, "2026-12-14 ligne %d id=%s ok\n", i, ordinaryUUID(i))
			}
			return b.String()
		},
		"journal de 180 Ko aux identifiants de requête": func() string {
			var b strings.Builder
			for i := 0; b.Len() < 180_000; i++ {
				fmt.Fprintf(&b, "2026-12-14T10:00:%02dZ INFO api req_id=%s trace=%s GET /v1/items/%d 200 %dms\n", i%60, ordinaryID(i, 24), ordinaryUUID(i), i, i%900)
			}
			return b.String()
		},
		"code aux lignes de commentaire en barres obliques": func() string {
			var b strings.Builder
			for i := 0; i < 150; i++ {
				fmt.Fprintf(&b, "%s\n%s\n// Section %d\nexport const valeur%d = %d;\n\n", strings.Repeat("/", 80), strings.Repeat("/", 80), i, i, i)
			}
			return b.String()
		},
		"605 Kio de prose et de code aux lignes coupées": func() string {
			unit := "La configuration est lue au démarrage puis la connexion\nprochaine attend les requêtes des clients distants.\n\n" +
				"```go\nfunc lastSearchKind(prefixInterval int) int {\n\treturn assignmentPattern\n\t\t+ lineStartCache\n}\n```\n\n"
			var b strings.Builder
			for i := 0; b.Len() < 605<<10; i++ {
				// Mots de longueur variée de part et d'autre du saut de ligne : chaque passage forme une autre fenêtre.
				fmt.Fprintf(&b, "%sidentifiantLocal%s\ndeclarations%s suite\n", unit, strings.Repeat("x", i%11), strings.Repeat("y", i%7))
			}
			return b.String()[:605<<10]
		},
	}
	for name, build := range cases {
		t.Run(name, func(t *testing.T) {
			content := []byte(build())
			if _, err := collect(rules, content, language{}); err != nil {
				t.Fatalf("analyse incomplète : %v", err)
			}
			// Les identifiants aléatoires du journal restent des constats d'entropie : seule la complétude est jugée.
			result := Scan(content, rules, Options{})
			if !result.Complete || (len(result.Findings) != 0 && !strings.HasPrefix(name, "journal")) {
				t.Fatalf("%v, %d constats", result.Failure, len(result.Findings))
			}
		})
	}
}

// Le principe « incomplet = refus » tient : ce qui est décodé en texte, donc analysé de nouveau, reste borné.
func TestOrdinaryTextKeepsBudgets(t *testing.T) {
	rules := loadInitialRules(t)
	t.Run("129 charges base64 décodées en texte : analyse incomplète", func(t *testing.T) {
		var b strings.Builder
		for i := 0; i < maxDecodeAttempts+1; i++ {
			b.WriteString(base64.StdEncoding.EncodeToString([]byte(fmt.Sprintf("ligne de texte ordinaire numero %04d", i))) + "\n")
		}
		if _, err := collect(rules, []byte(b.String()), language{}); !errors.Is(err, errDecodeBudgetExhausted) {
			t.Fatalf("%v", err)
		}
	})
	t.Run("un secret en base64 après 500 identifiants reste trouvé", func(t *testing.T) {
		var b strings.Builder
		for i := 0; i < 500; i++ {
			b.WriteString("req=" + ordinaryID(i, 28) + "\n")
		}
		token := "ghp_" + randomToken(t, 36)
		b.WriteString("data: " + base64.StdEncoding.EncodeToString([]byte("token="+token)) + "\n")
		result := Scan([]byte(b.String()), rules, Options{})
		if !result.Complete || len(result.Findings) == 0 {
			t.Fatalf("%+v", result)
		}
	})
	t.Run("une charge base64 coupée par un saut de ligne reste trouvée parmi 300 lignes de prose coupées", func(t *testing.T) {
		var b strings.Builder
		for i := 0; i < 300; i++ {
			fmt.Fprintf(&b, "la configuration%s\nprochaine%s attend\n", strings.Repeat("x", i%9), strings.Repeat("y", i%5))
		}
		token := "ghp_" + randomToken(t, 36)
		encoded := base64.StdEncoding.EncodeToString([]byte("token=" + token + " fin du texte"))
		b.WriteString(encoded[:30] + "\n" + encoded[30:] + "\n")
		result := Scan([]byte(b.String()), rules, Options{})
		if !result.Complete || len(result.Findings) == 0 {
			t.Fatalf("%+v", result)
		}
	})
	t.Run("129 charges base64 coupées par un saut de ligne : fenêtres épuisées, analyse incomplète", func(t *testing.T) {
		var b strings.Builder
		for i := 0; i < maxJoinedWindows+1; i++ {
			encoded := base64.StdEncoding.EncodeToString([]byte(fmt.Sprintf("Texte numero %04d, assez long pour deux lignes.", i)))
			b.WriteString(encoded[:24] + "\n" + encoded[24:] + "\n\n")
		}
		_, err := collect(rules, []byte(b.String()), language{})
		if !errors.Is(err, errJoinedWindowBudgetExhausted) && !errors.Is(err, errDecodeBudgetExhausted) {
			t.Fatalf("%v", err)
		}
	})
}
