// SPDX-License-Identifier: Apache-2.0

package detect

import (
	"crypto/rand"
	"math"
	"strings"
	"testing"
)

// entropyFindings rend le nombre de constats high_entropy de content.
func entropyFindings(t *testing.T, rules *Rules, content string) int {
	t.Helper()
	result := Scan([]byte(content), rules, Options{})
	if !result.Complete {
		t.Fatalf("analyse incomplète : %v", result.Failure)
	}
	n := 0
	for _, f := range result.Findings {
		if f.RuleID == ruleHighEntropy {
			n++
		}
	}
	return n
}

// randomToken tire un jeton de n caractères alphanumériques (forme des jetons opaques des API) ; l'alphabet est
// assemblé à l'exécution.
func randomToken(t *testing.T, n int) string {
	t.Helper()
	var alphabet []byte
	for c := byte('A'); c <= 'Z'; c++ {
		alphabet = append(alphabet, c, c+'a'-'A')
	}
	for c := byte('0'); c <= '9'; c++ {
		alphabet = append(alphabet, c)
	}
	raw := make([]byte, n)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	for i := range raw {
		raw[i] = alphabet[int(raw[i])%len(alphabet)]
	}
	return string(raw)
}

// drawnEntropyMin : entropie de Shannon au moins, en bits, d'une suite tirée par strongDraw. Le moteur ne signale une
// suite qu'à partir de 4,3 bits (hasStrongEntropy), et un tirage passe parfois dessous sans que les formes écartées
// de l'entropie y soient pour rien : 4 suites alphanumériques de 32 caractères sur 100 et 12 suites de lettres sur 100
// (mesure du 15 novembre 2026, 40 000 tirages). TestEntropyKeepsTokens échouait alors une fois sur quarante environ,
// déjà en v0.9.0.
const drawnEntropyMin = 4.5

// shannonBits rend l'entropie de Shannon de value, en bits par caractère.
func shannonBits(value string) float64 {
	counts := map[rune]int{}
	for _, c := range value {
		counts[c]++
	}
	bits := 0.0
	for _, n := range counts {
		p := float64(n) / float64(len(value))
		bits -= p * math.Log2(p)
	}
	return bits
}

// strongDraw rend le premier tirage de draw dont l'entropie de Shannon atteint drawnEntropyMin et qui n'a pas la forme
// d'un nom : un essai « un jeton reste détecté » porte sur les chemins et les noms accolés, pas sur le seuil de
// l'entropie ni sur la forme de nom d'une suite aléatoire, que bornent TestEntropyNameRarelyMatchesTokens et
// TestEntropyNameRarelyMatchesLetters (3 suites de 32 lettres sur 10 000).
func strongDraw(t *testing.T, draw func() string) string {
	t.Helper()
	for range 1000 {
		value := draw()
		if shannonBits(value) >= drawnEntropyMin && !isWordName([]byte(value)) {
			return value
		}
	}
	t.Fatal("aucun tirage d'entropie suffisante et sans forme de nom en 1 000 essais")
	return ""
}

func TestEntropyIgnoresPaths(t *testing.T) {
	rules := loadInitialRules(t)
	project := "-Users-jdupont-Documents-PRO-02-COMPANIES-Exemple-Conseil-DEV-exemple-fleet"
	for name, content := range map[string]string{
		"dossier de projet de Claude Code": "ls ~/.claude/projects/" + project + "/",
		"fichier d'une session":            "/Users/jdupont/.claude/projects/" + project + "/88ed6807-bc07-4e5b-b33b-494065655130/tool-results/bqc0i47ng.txt",
		"binaire d'une extension":          "/Users/jdupont/.vscode/extensions/anthropic.claude-code-2.1.318-darwin-arm64/resources/native-binary/claude",
		"nom en tirets seul":               project,
		"chemin relatif":                   "cd DEV/ai-website/frontend/public/signal-media && ls",
		"chemin relatif en majuscules":     "ls PRO/02-COMPANIES/Exemple-Conseil/DEV/site-web",
		// Mots de plus de 12 lettres (faux positifs relevés sur un Poste réel, novembre 2026).
		"mot de 13 lettres":                  "ls _bmad-output/brainstorming/brainstorm-gamme-cyber-exemple-2026-10-23",
		"mot de 14 lettres":                  "ls _bmad-output/brainstorming/brainstorm-autoprotection-fleet-guard-2026-11-06",
		"mot de 14 lettres sous docs":        "cat docs/implementation/spec-10-8-purge-journaux-chaines.md",
		"chemin absolu coupé par une espace": "cd /Users/jdupont/Documents/PRO/02-COMPANIES/Exemple Conseil/DEV/exemple-fleet-wt-capture-telechargements/agent/internal/domain/hook",
		"suite après un point":               "cat .agents/skills/bmad-retrospective/SKILL.md",
		"mot long en majuscules":             "ls DEV/DOCUMENTATIONS/ARCHITECTURES/exemple-fleet",
		// Noms en casse mêlée dans un chemin relatif (faux positifs relevés sur un Poste réel, décembre 2026).
		"nom de société en casse mêlée":        "cd Documents/PRO/02-COMPANIES/xSOM Conseil/DEV/exemple-fleet",
		"chemin coupé avant un nom de société": "…/Users/jdupont/\nDocuments/PRO/02-COMPANIES/xSOM",
		"nom qui commence par des chiffres":    "ls Documents/PRO/01-CLIENTS/42Exemple/DEV/site-vitrine",
		// Identifiants publics dans le chemin d'une URL (15 novembre 2026).
		"référence d'un article de loi":         "Source : https://www.legifrance.gouv.fr/codes/article_lc/LEGIARTI000028345220 (version en vigueur)",
		"références d'un code et d'une section": "https://www.legifrance.gouv.fr/codes/section_lc/LEGITEXT000006070719/LEGISCTA000006149839/",
		"référence et date":                     "<a href=\"https://www.legifrance.gouv.fr/codes/id/LEGISCTA000006149839/2026-02-02\">",
		"numéro d'article d'un centre d'aide":   "https://aide.exemple.fr/hc/fr/articles/24373653275165-Configurer-les-restrictions-par-locataire-pour-les-applications-SaaS",
		"identifiant de page après un titre":    "https://notes.exemple.fr/p/Politique-restreindre-le-reseau-sortant-dans-les-reglages-" + publicPageID,
	} {
		t.Run(name, func(t *testing.T) {
			if n := entropyFindings(t, rules, content); n != 0 {
				t.Fatalf("%d constat(s) d'entropie sur un chemin", n)
			}
		})
	}
}

func TestEntropyKeepsTokens(t *testing.T) {
	rules := loadInitialRules(t)
	for i := 0; i < 20; i++ {
		token := strongDraw(t, func() string { return randomToken(t, 40) })
		for name, content := range map[string]string{
			"jeton seul":                                     token,
			"jeton dans le chemin d'URL":                     "curl https://api.exemple.fr/v1/" + token + "/status",
			"jeton après un point":                           "valeur." + token,
			"jeton dans un chemin relatif":                   "cp out/" + token + "/build .",
			"jeton de lettres en casse mêlée dans un chemin": "cp out/" + strongDraw(t, func() string { return randomLetters(t, 32) }) + "/build .",
			"jeton après un titre dans le chemin d'URL":      "https://notes.exemple.fr/p/Politique-de-securite-" + token,
			"jeton après un numéro dans le chemin d'URL":     "https://support.exemple.fr/hc/fr/articles/24373653275165-" + token,
			"jeton à côté d'une référence":                   "https://www.exemple.fr/codes/LEGIARTI000028345220/" + token,
		} {
			if n := entropyFindings(t, rules, content); n == 0 {
				t.Fatalf("%s : jeton aléatoire non détecté", name)
			}
		}
	}
}

// publicPageID : identifiant de page synthétique, 32 chiffres hexadécimaux assemblés à l'exécution.
var publicPageID = strings.Repeat("0a1b2c3d", 4)

func TestIsPublicID(t *testing.T) {
	for word, want := range map[string]bool{
		"24373653275165":              true,  // numéro d'article
		"12345678901234567890":        true,  // 20 chiffres
		"123456789012345678901":       false, // 21 chiffres
		"LEGIARTI000028345220":        true,  // référence : 8 majuscules, 12 chiffres
		"JORFARTI000047915060":        true,
		"RFC000009110":                true,
		"A000028345220":               false, // une seule majuscule
		"ABCDEFGHIJKLM0000":           false, // 13 majuscules
		"LEGIARTIXXXXX123":            false, // 3 chiffres
		"legiarti000028345220":        false, // minuscules
		"LEGIARTI00002834522A":        false, // lettre après les chiffres
		publicPageID:                  true,  // 32 chiffres hexadécimaux
		strings.ToUpper(publicPageID): true,
		publicPageID[:31] + "A":       false, // casse mêlée
		publicPageID[:30]:             false, // 30 chiffres hexadécimaux
		strings.Repeat("abcdefab", 4): false, // aucun chiffre décimal
		"0a1b2c3d4e5f6071":            false, // 16 chiffres hexadécimaux : reste un candidat
		"prodview3ao52s7pq45py":       false,
		"Xk7Pq2Rm9Tz4Lw8Nb3Vc6H":      false,
	} {
		if got := isPublicID([]byte(word)); got != want {
			t.Errorf("isPublicID(%q) = %v, attendu %v", word, got, want)
		}
	}
}

// randomLetters tire n lettres en casse mêlée au hasard, avec au moins une majuscule et une minuscule après la
// première lettre : ce n'est donc pas un tirage uniforme (uniformLetters).
func randomLetters(t *testing.T, n int) string {
	t.Helper()
	raw := []byte(uniformLetters(t, n))
	raw[1], raw[2] = 'Q', 'q'
	return string(raw)
}

// uniformLetters tire n lettres, chacune en majuscule ou en minuscule une fois sur deux : un jeton sans aucun chiffre.
func uniformLetters(t *testing.T, n int) string {
	t.Helper()
	raw := make([]byte, n)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	for i := range raw {
		c := byte('a' + int(raw[i])%26)
		if raw[i]&0x80 != 0 {
			c -= 'a' - 'A'
		}
		raw[i] = c
	}
	return string(raw)
}

func TestEntropyIgnoresClaudeResourceLinks(t *testing.T) {
	rules := loadInitialRules(t)
	for i := 0; i < 20; i++ {
		id := randomToken(t, 22)
		for name, content := range map[string]string{
			"Artifact":                "https://claude.ai/artifact/" + id,
			"Artifact de Claude Code": "Lien : https://claude.ai/code/artifact/" + id + " (privé)",
			"conversation":            "https://claude.ai/chat/" + id,
			"projet":                  "voir https://claude.ai/project/" + id + ".",
			"session à distance":      "Session d'origine : https://claude.ai/code/session_01" + strings.Map(alnumOnly, id) + " (Windows)",
		} {
			if n := entropyFindings(t, rules, content); n != 0 {
				t.Fatalf("%s : %d constat(s) d'entropie sur un lien de ressource de claude.ai", name, n)
			}
		}
		// Suite plus longue que l'identifiant d'un Artifact : détectée sans dépendre du tirage.
		long := randomToken(t, 40)
		for name, content := range map[string]string{
			"lien de partage public":     "https://claude.ai/share/" + long,
			"autre hôte, même chemin":    "https://claude.ai.exemple.fr/artifact/" + long,
			"identifiant de connexion":   "https://user@claude.ai/artifact/" + long,
			"HTTP sans chiffrement":      "http://claude.ai/artifact/" + long,
			"jeton dans un chemin d'API": "https://api.exemple.fr/artifact/" + long,
			"session sans le préfixe":    "https://claude.ai/code/" + long,
			"session sur un autre hôte":  "https://claude.ai.exemple.fr/code/session_01" + strings.Map(alnumOnly, long),
		} {
			if n := entropyFindings(t, rules, content); n == 0 {
				t.Fatalf("%s : jeton aléatoire non détecté", name)
			}
		}
	}
}

// alnumOnly garde les lettres et chiffres ASCII d'un jeton tiré au hasard (forme d'un identifiant de session).
func alnumOnly(r rune) rune {
	if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
		return r
	}
	return -1
}

func TestIsNameWord(t *testing.T) {
	for value, want := range map[string]bool{
		"frontend":     true,
		"Documents":    true,
		"DEV":          true,
		"arm64":        true,
		"xSOM":         true, // minuscules puis sigle
		"iPhone":       true, // minuscule puis mot
		"GitHub":       true, // deux mots
		"MyPaddock":    true,
		"JavaScript":   true,
		"PostgreSQL":   true,  // mot puis sigle
		"VSCode":       false, // sigle puis mot : candidat gardé (parité avec Secret Guard)
		"aBcDeFgH":     false, // casse alternée : morceau de jeton
		"LaTeXiT":      false, // plus d'une reprise de majuscules
		"42Exemple":    true,  // chiffres en tête puis majuscule initiale
		"42EXEMPLE":    true,
		"xSOM2":        false, // casse mêlée et chiffre
		"qWeRtYuIoP":   false,
		"kJhGfDsAzXcV": false,
		"":             false,
	} {
		if got := isNameWord([]byte(value)); got != want {
			t.Errorf("isNameWord(%q) = %v, attendu %v", value, got, want)
		}
	}
}

func TestIsLongNameWord(t *testing.T) {
	letters := "abcdefghijklmnopqrstuvwxyz"
	for value, want := range map[string]bool{
		"brainstorming":      true,
		"Autoprotection":     true,
		"TELECHARGEMENTS":    true,
		letters[:24]:         true,  // 24 lettres
		letters[:25]:         false, // 25 lettres
		"frontend":           false, // 12 lettres au plus : isNameWord
		"implementation2":    false, // chiffre
		"providerCredential": false, // casse mêlée
		"brainStorming":      false,
	} {
		if got := isLongNameWord([]byte(value)); got != want {
			t.Errorf("isLongNameWord(%q) = %v, attendu %v", value, got, want)
		}
	}
}

// TestPathSegmentRarelyMatches : le score de mot ne fait d'un segment aléatoire de la suite d'un chemin (après un
// point) un nom que rarement, jugé sur l'alphabet du segment. Ce que les règles de chemin admettaient déjà (un mot de
// 13 à 24 lettres d'une même casse, isLongNameWord, v0.5.1) n'est pas compté.
func TestPathSegmentRarelyMatches(t *testing.T) {
	const samples = 100_000
	for _, alphabet := range []string{"abcdefghijklmnopqrstuvwxyz0123456789", "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"} {
		for _, n := range []int{16, 20, 24} {
			matched := 0
			for range samples {
				segment := []byte(randomFrom(t, alphabet, n))
				if isNamedSegment(segment) && !isShortWords(segment) && !entropyExcluded(segment) {
					matched++
				}
			}
			if matched > samples/100_000 {
				t.Errorf("%d caractères de %.3s… : %d segments aléatoires sur %d sont des noms", n, alphabet, matched, samples)
			}
		}
	}
}
