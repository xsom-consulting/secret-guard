// SPDX-License-Identifier: Apache-2.0

package detect

import (
	"math"
	"testing"
)

// TestWordScoreTableIsADistribution : la borne de isWordName (inégalité de Markov) tient si le modèle de nom est une
// distribution. Dans chaque contexte de deux symboles de la table, la somme des probabilités relues (2^-coût) ne
// dépasse pas 1 ; ni pour les coûts de structure, ni pour un chiffre décimal ou
// hexadécimal.
func TestWordScoreTableIsADistribution(t *testing.T) {
	if len(wordScoreCosts) != wordScoreSymbols*wordScoreSymbols*wordScoreSymbols {
		t.Fatalf("table de %d coûts", len(wordScoreCosts))
	}
	probability := func(eighths int) float64 { return math.Exp2(-float64(eighths) / 8) }
	for context := 0; context < wordScoreSymbols*wordScoreSymbols; context++ {
		sum := 0.0
		for c := 0; c < wordScoreSymbols; c++ {
			sum += probability(int(wordScoreCosts[context*wordScoreSymbols+c]))
		}
		if sum > 1 {
			t.Fatalf("contexte %d : somme des probabilités %.6f", context, sum)
		}
	}
	structure := 0.0
	for _, cost := range []int{costLowerWord, costTitleWord, costUpperWord, costDigitRun, costHexWord, costNameEnd,
		costSeparator, costSeparator, costSeparator} {
		structure += probability(cost)
	}
	if structure > 1 {
		t.Fatalf("coûts de structure : somme des probabilités %.6f", structure)
	}
	for _, c := range []struct{ size, each int }{{10, costDigit}, {16, costHexDigit}} {
		if sum := float64(c.size) * probability(c.each); sum > 1 {
			t.Fatalf("%d symboles : somme des probabilités %.6f", c.size, sum)
		}
	}
	// Modèle aléatoire : log2 de la taille de l'alphabet, jamais surestimé.
	for _, size := range []int{10, 26, 27, 36, 52, 62, 65} {
		if got := charCost(size); float64(got) > 8*math.Log2(float64(size)) || float64(got+1) <= 8*math.Log2(float64(size)) {
			t.Errorf("charCost(%d) = %d", size, got)
		}
	}
}

func TestIsCharacterSet(t *testing.T) {
	for value, want := range map[string]bool{
		"abcdefghijklmnopqrstuvwxyz":                                     true,
		"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789": true,
		"abcdefghijklmnop1234567890ABCDEF":                               false, // « ABCDEF » : 6 caractères
		"sk_abcdefghijklmnopqrstuvwxyz":                                  false,
		"abcdefgh":                                                       true,
		"abcdefgz":                                                       true,
		"abcdefga":                                                       false,
		"ABCDEFGHJKMNPQRSTUVWXYZ":                                        true, // sans I, L, O
		"abcdefgh12345678":                                               true,
		"abcdefgh1234567":                                                false, // 7 chiffres
		"":                                                               false,
	} {
		if got := isCharacterSet([]byte(value)); got != want {
			t.Errorf("isCharacterSet(%q) = %v, attendu %v", value, got, want)
		}
	}
}

func TestGammaCost(t *testing.T) {
	for n, want := range map[int]int{1: 1, 2: 3, 3: 3, 4: 5, 24: 9, 64: 13} {
		if got := gammaCost(n); got != want*8 {
			t.Errorf("gammaCost(%d) = %d, attendu %d", n, got, want*8)
		}
	}
}

func TestLetterHumps(t *testing.T) {
	for value, want := range map[string][]string{
		"HTTPSClient": {"HTTPS", "Client"},
		"xSOM":        {"x", "SOM"},
		"macOS":       {"mac", "OS"},
		"Documents":   {"Documents"},
		"aBcD":        {"a", "Bc", "D"},
	} {
		got := letterHumps([]byte(value))
		if len(got) != len(want) {
			t.Fatalf("letterHumps(%q) = %q", value, got)
		}
		for i := range got {
			if string(got[i]) != want[i] {
				t.Fatalf("letterHumps(%q) = %q", value, got)
			}
		}
	}
}
