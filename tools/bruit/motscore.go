// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"go/format"
	"io"
	"math"
	"os"
	"sort"
	"strings"
)

// Table du score de mot (Story 40.4) : fréquences des suites de trois lettres des mots du code et des chemins des
// dépôts du banc de bruit, lus au commit et avec la sélection de fichiers épinglés par le rapport. Jamais le corpus
// tenu à l'écart (ecart.json). Seule la table de coûts est écrite : ni mot, ni chemin, ni ligne de ces dépôts.
//
// Mot : suite de lettres ASCII coupée aux changements de casse (« SubscriptionOverview » → « subscription »,
// « overview » ; « HTTPSClient » → « https », « client »), de 3 à 24 lettres, mise en minuscules. Chaque mot distinct
// compte une fois, quel que soit son nombre d'occurrences : une valeur aléatoire répétée ne pèse pas plus qu'un mot.
// Un mot qui porte une suite alphabétique de motscoreSequenceMin lettres (« abcd », « mnop ») n'est pas lu : c'est un
// littéral de jeu de caractères ou une fausse clé de documentation (« abcdefghijklmnop »), pas un mot, et la table
// rendrait sinon une fausse clé faite de telles suites aussi probable qu'un nom.

const (
	motscoreDefaultOut = "detect/wordscore_table.go"
	motscoreMinLetters = 3
	motscoreMaxLetters = 24
	// motscoreSequenceMin : lettres d'une suite alphabétique qui écarte un mot (« abcd »).
	motscoreSequenceMin = 4
	// motscoreSymbols : début ou fin de mot (0), puis les 26 lettres.
	motscoreSymbols = 27
	// motscoreSmoothing : pseudo-compte ajouté à chaque suite (lissage additif).
	motscoreSmoothing = 0.5
	// motscoreScale : coût écrit en huitièmes de bit, sur un octet.
	motscoreScale = 8
)

func runMotscore(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("bruit motscore", flag.ContinueOnError)
	flags.SetOutput(stderr)
	reportPath := flags.String("report", defaultPath, "rapport commité (commits et sélection épinglés)")
	out := flags.String("out", motscoreDefaultOut, "fichier Go écrit")
	if err := flags.Parse(args); err != nil {
		return exitError
	}
	fail := func(format string, a ...any) int {
		_, _ = fmt.Fprintf(stderr, "bruit motscore : "+format+"\n", a...)
		return exitError
	}
	targets, err := parseTargets(flags.Args(), false)
	if err != nil {
		return fail("%v", err)
	}
	report, err := readReport(*reportPath)
	if err != nil {
		return fail("rapport : %v", err)
	}
	if missing := report.unmeasured(targets); len(missing) > 0 {
		return fail("dépôts du rapport absents de la ligne de commande : %s (la table vient de tous)", strings.Join(missing, ", "))
	}
	words := map[string]struct{}{}
	for _, t := range targets {
		previous, known := report.find(t.name)
		if !known {
			return fail("%s : absent du rapport", t.name)
		}
		commit, err := resolveCommit(t.dir, strings.TrimPrefix(previous.Commit, commitPrefix))
		if err != nil {
			return fail("%s : %v", t.name, err)
		}
		blobs, err := listBlobs(t.dir, commit)
		if err != nil {
			return fail("%s : %v", t.name, err)
		}
		selected := selectBlobs(blobs, previous.Limit)
		if len(selected) != previous.Files {
			return fail("%s : %d fichiers choisis, %d au rapport", t.name, len(selected), previous.Files)
		}
		before := len(words)
		if err := readBlobs(t.dir, selected, func(_ int, content []byte) { collectWords(content, words) }); err != nil {
			return fail("%s : %v", t.name, err)
		}
		_, _ = fmt.Fprintf(stdout, "%s (%s) : %d fichiers, %d mots distincts de plus\n", t.name, commit[:12], len(selected), len(words)-before)
	}
	costs := trigramCosts(words)
	source, err := wordScoreSource(costs, len(words))
	if err != nil {
		return fail("%v", err)
	}
	if err := os.WriteFile(*out, source, 0o644); err != nil {
		return fail("%v", err)
	}
	_, _ = fmt.Fprintf(stdout, "table écrite : %s (%d mots distincts)\n", *out, len(words))
	return exitOK
}

// collectWords ajoute à words les mots de content (lettres ASCII coupées aux changements de casse).
func collectWords(content []byte, words map[string]struct{}) {
	start := -1
	flush := func(end int) {
		if start >= 0 {
			for _, word := range splitHumps(content[start:end]) {
				if len(word) >= motscoreMinLetters && len(word) <= motscoreMaxLetters && !hasAlphabetRun(word) {
					words[strings.ToLower(string(word))] = struct{}{}
				}
			}
		}
		start = -1
	}
	for i, c := range content {
		if 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' {
			if start < 0 {
				start = i
			}
			continue
		}
		flush(i)
	}
	flush(len(content))
}

// hasAlphabetRun dit si word porte motscoreSequenceMin lettres qui se suivent dans l'alphabet (« abcd », « MNOP »).
func hasAlphabetRun(word []byte) bool {
	run := 1
	for i := 1; i < len(word); i++ {
		if word[i]|0x20 == word[i-1]|0x20+1 {
			run++
			if run >= motscoreSequenceMin {
				return true
			}
		} else {
			run = 1
		}
	}
	return false
}

// splitHumps coupe une suite de lettres aux changements de casse : une majuscule suivie de minuscules commence un mot,
// un sigle s'arrête avant la majuscule qui commence le mot suivant.
func splitHumps(letters []byte) [][]byte {
	upper := func(c byte) bool { return 'A' <= c && c <= 'Z' }
	var words [][]byte
	start := 0
	for i := 1; i < len(letters); i++ {
		switch {
		case !upper(letters[i-1]) && upper(letters[i]):
			words = append(words, letters[start:i])
			start = i
		case upper(letters[i-1]) && upper(letters[i]) && i+1 < len(letters) && !upper(letters[i+1]):
			words = append(words, letters[start:i])
			start = i
		}
	}
	return append(words, letters[start:])
}

// trigramCosts rend, pour chaque contexte de deux symboles et chaque symbole suivant, le coût −log2 P arrondi au
// huitième de bit supérieur (la somme des probabilités relues reste au plus 1 : borne de isWordName), en huitièmes
// de bit, borné à 255.
func trigramCosts(words map[string]struct{}) []byte {
	counts := make([]float64, motscoreSymbols*motscoreSymbols*motscoreSymbols)
	for word := range words {
		a, b := 0, 0
		for i := 0; i <= len(word); i++ {
			c := 0
			if i < len(word) {
				c = int(word[i]-'a') + 1
			}
			counts[(a*motscoreSymbols+b)*motscoreSymbols+c]++
			a, b = b, c
		}
	}
	costs := make([]byte, len(counts))
	for context := 0; context < motscoreSymbols*motscoreSymbols; context++ {
		total := 0.0
		for c := 0; c < motscoreSymbols; c++ {
			total += counts[context*motscoreSymbols+c] + motscoreSmoothing
		}
		for c := 0; c < motscoreSymbols; c++ {
			p := (counts[context*motscoreSymbols+c] + motscoreSmoothing) / total
			costs[context*motscoreSymbols+c] = byte(min(255, math.Ceil(-math.Log2(p)*motscoreScale)))
		}
	}
	return costs
}

func wordScoreSource(costs []byte, words int) ([]byte, error) {
	if len(costs) != motscoreSymbols*motscoreSymbols*motscoreSymbols {
		return nil, errors.New("table de taille inattendue")
	}
	var b bytes.Buffer
	b.WriteString("// SPDX-License-Identifier: Apache-2.0\n\n")
	b.WriteString("// Code généré par « go run ./tools/bruit motscore » ; ne pas modifier à la main.\n\n")
	b.WriteString("package detect\n\n")
	fmt.Fprintf(&b, "// wordScoreCosts : table tirée de %d mots distincts des dépôts du banc de bruit (tools/bruit/rapport.json).\n", words)
	b.WriteString("// Coût −log2 P(c | a b) en huitièmes de bit (arrondi au supérieur), indice (a·27 + b)·27 + c ; 0 : début ou fin de mot,\n")
	b.WriteString("// 1 à 26 : les lettres a à z.\n")
	b.WriteString("const wordScoreCosts = \"\" +\n")
	keys := make([]int, 0, len(costs)/motscoreSymbols)
	for context := 0; context < len(costs)/motscoreSymbols; context++ {
		keys = append(keys, context)
	}
	sort.Ints(keys)
	for i, context := range keys {
		var line strings.Builder
		for _, cost := range costs[context*motscoreSymbols : (context+1)*motscoreSymbols] {
			fmt.Fprintf(&line, "\\x%02x", cost)
		}
		sep := " +\n"
		if i == len(keys)-1 {
			sep = "\n"
		}
		fmt.Fprintf(&b, "\t\"%s\"%s", line.String(), sep)
	}
	return format.Source(b.Bytes())
}
