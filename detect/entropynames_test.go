// SPDX-License-Identifier: Apache-2.0

package detect

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	mathrand "math/rand/v2"
	"strings"
	"testing"
	"unicode"
)

// hashHex : empreinte hexadécimale de 32 chiffres, calculée à l'exécution (forme d'une clé hexadécimale réelle, et non
// une suite ordonnée « 0123…cdef », que le score lit comme des mots).
var hashHex = func() string {
	sum := sha256.Sum256([]byte("secret-guard"))
	return hex.EncodeToString(sum[:16])
}()

func TestIsWordName(t *testing.T) {
	for value, want := range map[string]bool{
		"SubscriptionOverviewLinesElemVerificationsElem":          true,
		"AdminLogPageEntriesElem_ActorKindUser":                   true,
		"LICENSE-PolyForm-Small-Business-1":                       true,
		"claude/worktrees/agent-a3f9c2e1b7d40568e/agent":          true,
		"exemple-fleet-4e7b19a0c2d5/9b31f04e6c87d2a5e01f/step-01": true,
		"USERPROFILE/Downloads/Install-VSCode-1":                  false, // sigle dans un mot : cas de l'origine
		"deadbeef-0123456789abcdef01234567":                       false, // hexadécimal coupé : aucun mot de nom
		"0123456789abcdef0123456789abcdef01":                      false, // hexadécimal seul
		"secrets/" + hashHex:                                      false, // hexadécimal de 32 : trop long
		"cp-out/Zq8Lr2Vx9Mn4Kp7Tw3Yb6Hc1Jd5":                      false,
		"aGVsbG8gd29ybGQgaGVsbG8gd29ybGQ":                         false,
		"PolyForm+Small":                                          false,
		// Identifiants générés longs, seuls ou dans un nom à soulignés.
		"JobFamilySubscriptionTemplateSetRequestItemsElemAiServiceMistralLeChat": true,
		"TestFR16LoopbackListenerIsExclusive":                                    true,
		"UsageBatchRecordsElemSizeBucketA2K":                                     true,
		"enumValues_SubscriptionFlowListFlowsElemOfferId":                        true,
		// Noms hors des formes des anciennes règles (Story 40.4) : sigle mêlé, mot long à chiffre, minuscules seules.
		"GetHTTPSClientIDForURLWithTimeout":        true,
		"docs/implementation2/brainstorming-notes": true,
		"subscriptionoverviewlineselem":            true,
		"countermeasure25-workshop-supercharging-ghidra-build-your-own-private-local-llm-re-stack-with-ghidramcp-ollama-and-openwebui": true, // mots accolés
		"toolu_0123456789abcdef":          false, // préfixe et alphabet : fausse clé, reste un candidat
		"VSCodeExtensionHostProcess":      true,  // sigle mêlé hors d'un chemin relatif
		"cd/VSCodeExtensionHost/frontend": false, // dans un chemin relatif : parité avec Secret Guard
		"qzkfjwmxvbtlrpsdhgqwnyxzkv":      false, // minuscules tirées au hasard
		"SubscriptionOverviewLinesElemCurrencyEUR_" + strings.Repeat("x7Kq9ZmLp4W8nR3t", 3)[:40]: false, // jeton porté
	} {
		if got := isWordName([]byte(value)); got != want {
			t.Errorf("isWordName(%q) = %v, attendu %v", value, got, want)
		}
	}
}

// TestEntropyNameRarelyMatchesTokens : une suite aléatoire (jeton alphanumérique, base64, base64url) n'a presque
// jamais la forme d'un nom ; un tel jeton garde son constat d'entropie.
func TestEntropyNameRarelyMatchesTokens(t *testing.T) {
	// 500 000 tirages de trois suites par longueur : assez pour que la borne ne dépende pas du tirage (taux mesuré le
	// 4 décembre 2026 sur un million de suites par alphabet : aucune à 20 caractères et au-delà, wordscore.go ; les
	// règles de forme d'avant en laissaient passer 1,4 pour 10 000 à 20 caractères).
	const samples = 500_000
	for _, n := range []int{20, 32, 48} {
		matched := 0
		for i := 0; i < samples; i++ {
			if isWordName([]byte(randomToken(t, n))) {
				matched++
			}
			raw := make([]byte, n*3/4)
			if _, err := rand.Read(raw); err != nil {
				t.Fatal(err)
			}
			for _, encoding := range []*base64.Encoding{base64.StdEncoding, base64.RawURLEncoding} {
				if isWordName([]byte(encoding.EncodeToString(raw))) {
					matched++
				}
			}
		}
		t.Logf("%d caractères : %d suites aléatoires sur %d ont la forme d'un nom", n, matched, 3*samples)
		// Au plus 1 pour 100 000 à 20 caractères, 1 pour un million à 32 et à 48 (bornes d'avant la Story 40.4 : 1 pour
		// 1 000, 1 pour 100 000, 1 pour 250 000).
		if limit := map[int]int{20: 3 * samples / 100_000, 32: 3 * samples / 1_000_000, 48: 3 * samples / 1_000_000}[n]; matched > limit {
			t.Fatalf("%d caractères : %d suites aléatoires sur %d ont la forme d'un nom", n, matched, 3*samples)
		}
	}
}

// TestEntropyNameRarelyMatchesLetters : une suite aléatoire de lettres seules en casse mêlée (un jeton sans aucun
// chiffre) n'a presque jamais la forme d'un nom : au plus 1 pour 100 000 par longueur (aucune sur un million à 24 et
// à 32 caractères, mesure du 4 décembre 2026). Les règles de forme d'avant la Story 40.4 en laissaient passer 1,1 pour
// 1 000 à 24 caractères et 3 pour 10 000 à 32 et à 40 (bornes : 2 pour 1 000, puis 1 pour 1 000).
func TestEntropyNameRarelyMatchesLetters(t *testing.T) {
	const samples = 200_000
	for _, n := range []int{24, 32, 40, 48} {
		matched := 0
		for i := 0; i < samples; i++ {
			if isWordName([]byte(uniformLetters(t, n))) {
				matched++
			}
		}
		t.Logf("%d lettres : %d suites aléatoires sur %d ont la forme d'un nom", n, matched, samples)
		if limit := samples / 100_000; matched > limit {
			t.Fatalf("%d lettres : %d suites aléatoires sur %d ont la forme d'un nom, %d au plus", n, matched, samples, limit)
		}
	}
}

// TestWordNameAdmitsDrawnNames : contrôle de l'autre côté des bornes de rareté. Un identifiant de code tiré de mots
// réels (casse de chameau, soulignés, tirets ou chemin) a la forme d'un nom dès qu'il atteint le seuil d'entropie de
// hasStrongEntropy (4,3 bits : en dessous, le moteur ne le juge pas) ; sinon une borne de rareté tiendrait pour un
// score qui refuse tout.
func TestWordNameAdmitsDrawnNames(t *testing.T) {
	words := strings.Fields("subscription overview lines elem verification admin page entries actor kind user license " +
		"policy small business worktree agent fleet step frontend public signal media brainstorming documents " +
		"companies projects extensions resources native binary output guard spec purge capture internal domain hook " +
		"service family template request items listener usage batch records bucket currency install profile trust")
	const draws = 100_000
	raw := make([]byte, 3*8)
	refused, judged := 0, 0
	for range draws {
		if _, err := rand.Read(raw); err != nil {
			t.Fatal(err)
		}
		count := 4 + int(raw[0])%5
		var b strings.Builder
		for i := range count {
			word := words[int(raw[1+i])%len(words)]
			switch raw[0] >> 6 {
			case 0: // casse de chameau
				word = strings.ToUpper(word[:1]) + word[1:]
			case 1:
				if i > 0 {
					b.WriteByte('_')
				}
			case 2:
				if i > 0 {
					b.WriteByte('-')
				}
			default:
				if i > 0 {
					b.WriteByte('/')
				}
				word = strings.ToUpper(word[:1]) + word[1:]
			}
			b.WriteString(word)
		}
		if shannonBits(b.String()) < 4.3 {
			continue
		}
		judged++
		if !isWordName([]byte(b.String())) {
			refused++
			t.Logf("refusé : %s", b.String())
		}
	}
	t.Logf("%d noms jugés sur %d tirages", judged, draws)
	if refused > 0 || judged < draws/100 {
		t.Fatalf("%d noms tirés de mots réels sur %d refusés (%d tirages)", refused, judged, draws)
	}
}

func TestEntropyIgnoresNames(t *testing.T) {
	rules := loadInitialRules(t)
	for name, content := range map[string]string{
		"type généré":                    "type SubscriptionOverviewLinesElemVerificationsElem struct {",
		"nom de fichier de licence":      "cp expurgation/LICENSE-PolyForm-Small-Business-1.0.0 deploy/licenses/",
		"dossier d'un agent de worktree": ".claude/worktrees/agent-a3f9c2e1b7d40568e/agent/internal/domain/hook/tool.go",
		"identifiant de clé d'API":       "apikey_01Xk7Pq2Rm9Tz4Lw8Nb3Vc6H",
		// Identifiants générés longs (15 novembre 2026).
		"constante générée à bosses courtes": "const JobFamilySubscriptionTemplateSetRequestItemsElemAiServiceMistralLeChat JobFamily = \"x\"",
		"nom d'essai à sigle et chiffres":    "func TestFR16LoopbackListenerIsExclusive(t *testing.T) {",
		"constante générée à suffixe A2K":    "const UsageBatchRecordsElemSizeBucketA2K UsageBatch = 1",
		"constante générée à sigle final":    "const SubscriptionOverviewLinesElemVerificationsElemCurrencyEUR Currency = \"EUR\"",
		"table générée à souligné":           "var enumValues_SubscriptionOverviewLinesElemReplacementTargetOfferId = []interface{}{",
	} {
		if n := entropyFindings(t, rules, content); n != 0 {
			t.Errorf("%s : %d constat(s) d'entropie", name, n)
		}
	}
}

func TestEntropyKeepsTokensBesideNames(t *testing.T) {
	rules := loadInitialRules(t)
	random := mathrand.New(mathrand.NewPCG(16, 12))
	for i := 0; i < 20; i++ {
		token := randomToken(t, 40)
		hex := strings.Repeat("0123456789abcdef", 3)[:40]
		for name, content := range map[string]string{
			"jeton dans un chemin de worktree":           ".claude/worktrees/agent-" + token + "/agent",
			"jeton après un nom de licence":              "LICENSE-PolyForm-" + token,
			"jeton préfixé comme un identifiant d'objet": "apikey_01" + token,
			"hexadécimal de 40 dans un chemin":           "secrets/" + hex + "/" + token,
			"jeton après un identifiant généré":          "SubscriptionOverviewLinesElemCurrencyEUR_" + token,
			"jeton devant un identifiant généré":         token + "_TestFR16LoopbackListenerIsExclusive",
			"clé hexadécimale de 32 après un identifiant généré": strongBeside(t, random, "",
				"SubscriptionOverviewLinesElemVerificationsElem_", "0123456789abcdef", 32),
			"clé hexadécimale de 40 après un nom": strongBeside(t, random, "", "BillingWebhookConfigurationItem_", "0123456789abcdef", 40),
			"jeton de minuscules et chiffres dans un chemin d'URL": strongBeside(t, random, "https://exemple.",
				"fr/Users/My-Docs_2/", "abcdefghijklmnopqrstuvwxyz0123456789", 20),
		} {
			if n := entropyFindings(t, rules, content); n == 0 {
				t.Fatalf("%s : jeton non détecté", name)
			}
		}
	}
}

// randomFrom rend une suite de n caractères tirés au hasard dans alphabet.
func randomFrom(t *testing.T, alphabet string, n int) string {
	t.Helper()
	raw := make([]byte, n)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	for i, b := range raw {
		raw[i] = alphabet[int(b)%len(alphabet)]
	}
	return string(raw)
}

// strongBeside rend lead + prefix + n caractères tirés dans alphabet par random, au premier tirage qui mêle lettres et
// chiffres et où prefix suivi du tirage (le candidat d'entropie) atteint le seuil de Shannon de l'entropie : l'essai
// porte sur le score de mot, pas sur ce seuil. Un tirage de lettres seules a la forme d'un mot long de nom de dossier
// (isLongNameWord), que le moteur écarte par construction.
//
// Tirages à graine fixe : le score de mot laisse passer, par construction, une petite part des jetons accolés à un nom
// (de l'ordre de 1 sur 10 000 pour 20 minuscules et chiffres après « fr/Users/My-Docs_2/ »), part que bornent
// TestEntropyNameRarelyMatchesTokens et TestEntropyNameRarelyMatchesLetters. Tirés au hasard à chaque passe, ces jetons
// faisaient échouer TestEntropyKeepsTokensBesideNames une fois sur cent environ (mesure du 16 décembre 2026 : 4 jetons
// manqués sur 30 000 tirages de chaque forme, plus les tirages de lettres seules) ; à graine fixe, l'essai rejoue
// toujours les mêmes jetons.
func strongBeside(t *testing.T, random *mathrand.Rand, lead, prefix, alphabet string, n int) string {
	t.Helper()
	for range 1000 {
		raw := make([]byte, n)
		for i := range raw {
			raw[i] = alphabet[random.IntN(len(alphabet))]
		}
		drawn := string(raw)
		mixed := strings.ContainsAny(drawn, "0123456789") && strings.IndexFunc(drawn, unicode.IsLetter) >= 0
		if candidate := prefix + drawn; mixed && shannonBits(candidate) >= drawnEntropyMin {
			return lead + candidate
		}
	}
	t.Fatal("aucun tirage d'entropie suffisante en 1 000 essais")
	return ""
}

func TestIsProviderObjectID(t *testing.T) {
	id := "apikey_01" + strings.Repeat("Xk7Pq2Rm9T", 3)[:22]
	for _, c := range []struct {
		text  string
		start int
		want  bool
	}{
		{id, 0, true},
		{"id: " + id, 4, true},
		{"x" + id, 1, false},   // fin d'un mot plus long
		{"_" + id, 1, false},   // suite d'entropie coupée
		{id + "Zz9", 0, false}, // 25 caractères après « 01 »
		{"apikey_02" + id[9:], 0, false},
		{"sk_live_01" + id[9:], 0, false},
	} {
		value := []byte(c.text[c.start:])
		if got := isProviderObjectID([]byte(c.text), c.start, value); got != c.want {
			t.Errorf("isProviderObjectID(%q) = %v, attendu %v", c.text, got, c.want)
		}
	}
}

func TestComparisonIsNotAssignment(t *testing.T) {
	rules := loadInitialRules(t)
	count := func(content, language string) int {
		result := Scan([]byte(content), rules, Options{LanguageID: language})
		if !result.Complete {
			t.Fatalf("analyse incomplète : %v", result.Failure)
		}
		return len(result.Findings)
	}
	for _, content := range []string{"token === undefined", "token==undefined", "apiKey == null", "token === expectedToken", "x && secret === undefined"} {
		for _, language := range []string{"", "typescript"} {
			if n := count(content, language); n != 0 {
				t.Errorf("comparaison %q (%q) : %d constat(s)", content, language, n)
			}
		}
	}
	// Une valeur littérale comparée, ou collée à l'opérateur, reste détectée.
	for i := 0; i < 10; i++ {
		token := randomToken(t, 32)
		for _, content := range []string{"token === \"" + token + "\"", "TOKEN==" + token, "if (x && token == '" + token + "')"} {
			if count(content, "") == 0 {
				t.Fatalf("littéral comparé non détecté")
			}
		}
	}
}

func TestAfterComparison(t *testing.T) {
	for _, c := range []struct {
		text       string
		end, want  int
		comparison bool
	}{
		{"t ===x", 3, 5, true},
		{"t ==x", 3, 4, true},
		{"t ====x", 3, 5, true},
		{"t =x", 3, 3, false},
		{"t := =x", 5, 5, false},
		{"t :==x", 4, 4, false},
		{"t =", 3, 3, false},
	} {
		got, comparison := afterComparison([]byte(c.text), 0, c.end)
		if got != c.want || comparison != c.comparison {
			t.Errorf("afterComparison(%q, %d) = %d, %v ; attendu %d, %v", c.text, c.end, got, comparison, c.want, c.comparison)
		}
	}
}
