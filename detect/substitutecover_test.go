// SPDX-License-Identifier: Apache-2.0

package detect

import (
	"slices"
	"strings"
	"sync"
	"testing"
)

// ordinaryNeighbors : textes anodins qui ont la forme d'une valeur de fournisseur (longueur, alphabet) et que le moteur
// ne prend pas pour un secret quand aucun fournisseur n'est nommé à côté.
func ordinaryNeighbors() []string {
	return []string{
		"q3-2026-rapport-financier-consolide", "550e8400-e29b-41d4-a716-446655440000", strings.Repeat("0123456789abcdef", 2),
		strings.Repeat("0123456789", 4), strings.Repeat("0123456789abcdef", 4), "projet_alpha_2026_montage_final",
	}
}

// TestSubstituteWordsAreNotContext : le type écrit dans un Substitut (« clé d’API Alchemy », et le mot « secret ») n'est
// pas un contexte pour les règles à proximité ; sinon un nom de dossier, un UUID ou une empreinte posés après lui
// devenaient un constat, dont le Substitut en faisait un autre plus loin, et l'expurgation ne finissait pas.
func TestSubstituteWordsAreNotContext(t *testing.T) {
	rules := loadInitialRules(t)
	neighbors := ordinaryNeighbors()
	for _, neighbor := range neighbors {
		if r := Scan([]byte("note : "+neighbor), rules, Options{}); !r.Complete || len(r.Findings) != 0 {
			t.Fatalf("texte anodin de l'essai détecté seul : %q", neighbor)
		}
	}
	var group sync.WaitGroup
	limit := make(chan struct{}, 16)
	for _, label := range SubstituteLabels() {
		group.Go(func() {
			limit <- struct{}{}
			defer func() { <-limit }()
			for _, language := range []SubstituteLanguage{SubstituteFrench, SubstituteEnglish} {
				substitute, err := SubstituteText([]byte("x"), label.RuleID, 1, language)
				if err != nil {
					t.Error(err)
					return
				}
				for _, neighbor := range neighbors {
					for _, text := range []string{substitute + "\n" + neighbor, "\"" + substitute + "\", \"" + neighbor + "\"", neighbor + " " + substitute} {
						if r := Scan([]byte(text), rules, Options{}); !r.Complete || len(r.Findings) != 0 {
							t.Errorf("%s (%s) : %d constats dans %q", label.RuleID, language, len(r.Findings), text)
						}
					}
				}
			}
		})
	}
	group.Wait()
}

// TestSubstituteKeepsSurroundingContext : seuls les mots du Substitut sont écartés. Un contexte écrit dans le texte
// reste lu, avant comme après un Substitut.
func TestSubstituteKeepsSurroundingContext(t *testing.T) {
	rules := loadInitialRules(t)
	value := "Zk3v9Qm2Xw7Lr5Tb" + "8Nd4Hs6Jf1Gc0Py9"
	for _, language := range []SubstituteLanguage{SubstituteFrench, SubstituteEnglish} {
		long, err := SubstituteText([]byte("x"), "alchemy_api_key", 1, language)
		if err != nil {
			t.Fatal(err)
		}
		short, err := SubstituteShortText([]byte("x"), "alchemy_api_key", 1, language)
		if err != nil {
			t.Fatal(err)
		}
		for name, text := range map[string]string{
			"contexte entier après un Substitut long":  long + "\nALCHEMY_API_KEY=" + value,
			"contexte entier après un Substitut court": "a=" + short + "\nALCHEMY_API_KEY=" + value,
			"valeur suivante du même contexte":         "ALCHEMY_API_KEYS=" + short + "," + value,
		} {
			r := Scan([]byte(text), rules, Options{})
			at := strings.Index(text, value)
			if !r.Complete || !slices.ContainsFunc(r.Findings, func(f Finding) bool { return f.ByteStart <= at && at+len(value) <= f.ByteEnd }) {
				t.Errorf("%s (%s) : valeur non détectée, %+v", name, language, r)
			}
		}
	}
}

// TestCoverSubstitutes : la copie que lisent les règles « motif seul » garde les positions et les octets hors des
// Substituts ; sans Substitut, aucune copie.
func TestCoverSubstitutes(t *testing.T) {
	budget := newViewBudget()
	plain := identityView([]byte("rien à couvrir ici"))
	plain.coverSubstitutes(budget)
	if plain.covered != nil || &plain.fixedText()[0] != &plain.text[0] || len(budget.owned) != 0 {
		t.Fatal("copie d'un texte sans Substitut")
	}
	long, short := subFR("ghp_", 12, "jeton GitHub"), subShort("", 3, SubstituteEnglish)
	source := "avant " + long + " milieu " + short + " après"
	v := identityView([]byte(source))
	v.coverSubstitutes(budget)
	covered := string(v.fixedText())
	if len(covered) != len(source) || len(budget.owned) != 1 || string(v.text) != source {
		t.Fatalf("copie %q", covered)
	}
	for _, part := range []string{"avant ", " milieu ", " après"} {
		if strings.Index(covered, part) != strings.Index(source, part) {
			t.Errorf("%q déplacé ou couvert dans %q", part, covered)
		}
	}
	for _, word := range []string{"secret", "GitHub", "ghp", "XSOM", "12"} {
		if strings.Contains(covered, word) {
			t.Errorf("%q encore lisible dans %q", word, covered)
		}
	}
	// Bords d'un Substitut couvert : jamais un caractère de mot, pour que la limite de mot du texte voisin ne change pas.
	for _, s := range []string{long, short} {
		at := strings.Index(source, s)
		if isWordByte(covered[at]) || isWordByte(covered[at+len(s)-1]) {
			t.Errorf("bord de mot dans %q", covered[at:at+len(s)])
		}
	}
	budget.wipe()
	if strings.Trim(string(v.fixedText()), "\x00") != "" {
		t.Fatal("copie non effacée à la fin de l'analyse")
	}
}
