// SPDX-License-Identifier: BUSL-1.1

package expurgation

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/xsom-consulting/secret-guard/detect"
)

// hexValue assemble à l'exécution une valeur hexadécimale synthétique de n caractères, différente pour chaque seed.
func hexValue(seed, n int) string {
	var b strings.Builder
	state := uint32(seed)*2_654_435_761 + 12_345
	for b.Len() < n {
		state = state*1_103_515_245 + 12_345
		fmt.Fprintf(&b, "%x", state>>28)
	}
	return b.String()
}

// TestExpurgateRevealedFindings : une règle à proximité ne rend que la première valeur qui suit le nom du fournisseur ;
// remplacée, elle laisse voir la suivante. Chaque valeur révélée est un constat ordinaire, remplacé à son tour et à sa
// seule étendue : une liste de clés s'expurge valeur par valeur, au lieu d'échouer au quatrième texte ou d'emporter le
// nom de la variable. (Une valeur au-delà de la portée du contexte n'est pas un constat, dans l'entrée non plus.)
func TestExpurgateRevealedFindings(t *testing.T) {
	rules := loadInitialRules(t)
	var values []string
	for i := range 4 {
		values = append(values, hexValue(i+1, 40))
	}
	for _, language := range []detect.SubstituteLanguage{detect.SubstituteFrench, detect.SubstituteEnglish} {
		for _, form := range []struct{ name, before, separator, after string }{
			{"une ligne", "CIRCLECI_TOKENS=", ",", "\nREGION=eu-west-3\n"},
			{"une valeur par ligne", "Accès CircleCI :\n- ", "\n- ", "\nfin de la liste\n"},
		} {
			content := []byte(form.before + strings.Join(values, form.separator) + form.after)
			var replaced []string
			for i := range values {
				short, err := detect.SubstituteShortText([]byte(values[i]), "circleci_api_project_token", i+1, language)
				if err != nil {
					t.Fatal(err)
				}
				replaced = append(replaced, short)
			}
			want := form.before + strings.Join(replaced, form.separator) + form.after
			next := map[string]int{}
			ordinal := func(f detect.Finding) (int, bool) {
				value := string(content[f.ByteStart:f.ByteEnd])
				for i := range values {
					if values[i] == value {
						next[value] = i + 1
					}
				}
				if next[value] == 0 {
					next[value] = 100 + len(next)
				}
				return next[value], true
			}
			text, _, result := ExpurgateAndRescan(content, rules, nil, Options{SubstituteLanguage: language, SubstituteShort: true}, ordinal)
			if result.Failure != detect.SanitizeNone || string(text) != want {
				t.Errorf("%s, %s : %s, %q", form.name, language, result.Failure, text)
			}
		}
	}
}

// useScan remplace l'analyse d'ExpurgateAndRescan le temps d'un essai.
func useScan(t *testing.T, scan func(text []byte) detect.Result) {
	t.Helper()
	t.Cleanup(swapExpurgateScan(func(text []byte, _ *detect.Rules, _ detect.Options, _ *detect.FingerprintKey) detect.Result {
		return scan(text)
	}))
}

// TestExpurgateLadderSteps : textes successifs que lit l'analyse quand un résidu revient toujours au même endroit : sa
// seule étendue, puis sa ligne, puis les lignes voisines, une de chaque côté, puis deux, jusqu'au texte entier ; ensuite
// l'échec, sans analyse de plus. Un résidu ailleurs a son propre élargissement.
func TestExpurgateLadderSteps(t *testing.T) {
	rules := loadInitialRules(t)
	lines := []string{"un", "deux", "trois", "x clé y", "cinq", "six", "sept", "huit"}
	content := strings.Join(lines, "\n")
	mask := func(text string) string { return strings.ReplaceAll(text, subFR("", 1, "secret"), "#") }
	t.Run("résidu permanent", func(t *testing.T) {
		var seen []string
		useScan(t, func(c []byte) detect.Result {
			seen = append(seen, mask(string(c)))
			at := strings.Index(string(c), "clé")
			end := at + len("clé")
			if at < 0 {
				at = strings.Index(string(c), "[secret")
				end = at + 1
			}
			return detect.Result{Complete: true, Failure: detect.FailureNone, Findings: []detect.Finding{{RuleID: "r", ByteStart: at, ByteEnd: end}}}
		})
		text, _, result := ExpurgateAndRescan([]byte(content), rules, nil, Options{}, fixedOrdinal(1))
		want := []string{
			content, "un\ndeux\ntrois\nx # y\ncinq\nsix\nsept\nhuit", "un\ndeux\ntrois\n#\ncinq\nsix\nsept\nhuit",
			"un\ndeux\n#\nsix\nsept\nhuit", "#\nhuit", "#",
		}
		if text != nil || result.Failure != detect.SanitizeResidual || !slices.Equal(seen, want) {
			t.Fatalf("%s\n%q\nattendu\n%q", result.Failure, seen, want)
		}
	})
	t.Run("deux endroits : l'un s'élargit, l'autre garde sa seule étendue", func(t *testing.T) {
		calls := 0
		useScan(t, func(c []byte) detect.Result {
			calls++
			r := detect.Result{Complete: true, Failure: detect.FailureNone}
			at := func(word string) {
				i := strings.Index(string(c), word)
				r.Findings = append(r.Findings, detect.Finding{RuleID: "r", ByteStart: i, ByteEnd: i + len(word)})
			}
			switch calls {
			case 1:
				at("clé")
			case 2:
				at("[secret")
				at("sept")
			}
			return r
		})
		text, substitutions, result := ExpurgateAndRescan([]byte(content), rules, nil, Options{}, fixedOrdinal(1))
		if want := "un\ndeux\ntrois\n#\ncinq\nsix\n#\nhuit"; result.Failure != detect.SanitizeNone || mask(string(text)) != want || len(substitutions) != 2 {
			t.Fatalf("%s %q", result.Failure, mask(string(text)))
		}
	})
	t.Run("borne : un constat révélé à chaque tour finit par un échec", func(t *testing.T) {
		calls := 0
		long := []byte(strings.Repeat("mot\n", 100))
		useScan(t, func(c []byte) detect.Result {
			calls++
			at := strings.LastIndex(string(c), "mot")
			return detect.Result{Complete: true, Failure: detect.FailureNone, Findings: []detect.Finding{{RuleID: "r", ByteStart: at, ByteEnd: at + 3}}}
		})
		text, _, result := ExpurgateAndRescan(long, rules, nil, Options{}, fixedOrdinal(1))
		if text != nil || result.Failure != detect.SanitizeResidual || calls != 1+maxExpurgatePasses {
			t.Fatalf("%s après %d analyses", result.Failure, calls)
		}
	})
	for name, span := range map[string][2]int{"résidu hors du texte": {0, 1 << 20}, "résidu qui coupe un caractère": {0, len("un\ndeux\ntrois\nx [secret masqu") + 1}} {
		t.Run(name+" : échec, copie effacée", func(t *testing.T) {
			var copied []byte
			useScan(t, func(c []byte) detect.Result {
				f := detect.Finding{RuleID: "r", ByteStart: strings.Index(content, "clé"), ByteEnd: strings.Index(content, "clé") + len("clé")}
				if len(c) != len(content) {
					copied, f = c, detect.Finding{RuleID: "r", ByteStart: span[0], ByteEnd: span[1]}
				}
				return detect.Result{Complete: true, Failure: detect.FailureNone, Findings: []detect.Finding{f}}
			})
			text, substitutions, result := ExpurgateAndRescan([]byte(content), rules, nil, Options{}, fixedOrdinal(1))
			if text != nil || substitutions != nil || result.Failure == detect.SanitizeNone || copied == nil || strings.Trim(string(copied), "\x00") != "" {
				t.Fatalf("%s, copie effacée : %v", result.Failure, strings.Trim(string(copied), "\x00") == "")
			}
		})
	}
}
