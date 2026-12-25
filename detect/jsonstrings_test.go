// SPDX-License-Identifier: Apache-2.0

package detect

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

// Chaînes JSON lues comme le texte qu'elles représentent (jsonstrings.go, v0.18.0). Valeurs assemblées à l'exécution.

func syntheticAWSKey() string { return "AK" + "IA" + "Z7QK3XWN5RTB8LMD" }

func syntheticValue() string { return "Zk3v9Qm2" + "Xw7Lr5Tb8Nd4" }

// jsonOf rend le texte en valeur d'un objet JSON d'une seule ligne, compact ou non.
func jsonOf(t *testing.T, key, text string, spaced bool) string {
	t.Helper()
	encoded, err := json.Marshal(text)
	if err != nil {
		t.Fatal(err)
	}
	separator := ":"
	if spaced {
		separator = ": "
	}
	return `{"id"` + separator + `1,"` + key + `"` + separator + string(encoded) + `,"suite"` + separator + `"rien de plus à lire ici"}`
}

// replacedValues rend, pour chaque constat, la partie remplacée par l'expurgation.
func replacedValues(content string, findings []Finding) []string {
	var values []string
	for _, f := range findings {
		start, end := SecretRange([]byte(content), f)
		values = append(values, content[start:end])
	}
	return values
}

func TestJSONStringsReadAsText(t *testing.T) {
	rules := loadInitialRules(t)
	word := "hunter" + "2zz"
	cases := []struct {
		name, text string
		want       []string
	}{
		{"affectation en début de ligne", "Voici :\nDB_PASSWORD=" + word + "\nFIN=1", []string{word}},
		{"affectation en début de texte", "DB_PASSWORD=" + word + "\nFIN=1", []string{word}},
		{"texte d'une seule ligne", "DB_PASSWORD=" + word, []string{word}},
		{"nom précédé de export", "export DB_PASSWORD=" + word + "\nFIN=1", []string{word}},
		{"deux affectations de suite", "API_TOKEN=" + syntheticValue() + "\nDB_PASSWORD=" + word + "\nFIN=1", []string{syntheticValue(), word}},
		{"valeur suivie d'une longue suite", "Le " + "password: " + word + "\nLa suite du document ne porte aucun secret.\nFin.", []string{word}},
		{"fins de ligne CR LF", "a: 1\r\npassword: " + word + "\r\nb: 2", []string{word}},
		{"identifiant après une tabulation", "colonne\t" + syntheticAWSKey() + "\tfin", []string{syntheticAWSKey()}},
		{"identifiant en début de ligne", "Voici :\n" + syntheticAWSKey() + "\nFin.", []string{syntheticAWSKey()}},
		{"URL en début de ligne", "Voici :\npostgres://app:" + word + "@db.interne:5432/app\nFin.", []string{word}},
		{"en-tête en début de ligne", "GET /\nAuthorization: Bearer " + syntheticValue() + "\nAccept: */*", []string{syntheticValue()}},
		{"valeur entre guillemets", "a = 1\npassword = \"" + word + "\"\nb = 2", []string{word}},
		{"JSON dans le JSON", `{"password":"` + word + `","user":"x"}`, []string{word}},
		{"JSON indenté dans le JSON", "{\n  \"user\": \"x\",\n  \"password\": \"" + word + "\"\n}", []string{word}},
	}
	for _, c := range cases {
		for _, spaced := range []bool{false, true} {
			content := jsonOf(t, "contenu", c.text, spaced)
			result := Scan([]byte(content), rules, Options{})
			if !result.Complete {
				t.Fatalf("%s (espaces %v) : analyse incomplète (%s)", c.name, spaced, result.Failure)
			}
			got := replacedValues(content, result.Findings)
			if strings.Join(got, "\x00") != strings.Join(c.want, "\x00") {
				t.Errorf("%s (espaces %v) : %d parties remplacées %q, attendu %q", c.name, spaced, len(got), got, c.want)
			}
		}
	}
}

// TestJSONStringsKeepSensitiveValues : une valeur qui porte des guillemets, des fins de ligne ou des barres échappés
// reste entière dans l'étendue de ses constats, quelle que soit la forme de sa clé, dans le JSON comme dans le JSON qu'une
// chaîne porte. Relus comme des délimiteurs, ils laissaient la suite de la valeur en clair.
func TestJSONStringsKeepSensitiveValues(t *testing.T) {
	rules := loadInitialRules(t)
	encoded := func(text string) string {
		quoted, err := json.Marshal(text)
		if err != nil {
			t.Fatal(err)
		}
		return string(quoted[1 : len(quoted)-1])
	}
	forms := []struct {
		before, after string
		levels        int
	}{
		{`{"password":"`, `"}`, 1}, {`{"password": "`, `", "user": "x y"}`, 1}, {`{password: "`, `"}`, 1}, {`{'password': "`, `"}`, 1},
		{`["DB_PASSWORD", "`, `"]`, 1}, {`{"db":{"api_key":"`, `"},"z":1}`, 1}, {`cfg = {"client_secret": "`, `"}`, 1},
		{`{"c":"a\npassword = \"`, `\"\nb"}`, 2}, {`{"text":"{\"password\":\"`, `\",\"u\":\"x\"}"}`, 2},
	}
	for _, form := range forms {
		for _, sign := range []string{`",`, `"}`, `")`, `";`, `" `, `"]`, `":`, `"`, "\n", "\t", "\"\n", `\`, `\"`, `\n`} {
			if strings.HasPrefix(form.before, "[") && sign == "\" " {
				continue // paire dont la valeur porte un guillemet suivi d'une espace : pas reconnue, comme avant
			}
			value := "Zk3v9Qm2X" + sign + "w7Lr5Tb8" + sign + "Nd4"
			for range form.levels {
				value = encoded(value)
			}
			content := form.before + value + form.after
			result := Scan([]byte(content), rules, Options{})
			start, end := len(form.before), len(form.before)+len(value)
			covered := start
			for _, f := range result.Findings {
				if f.ByteStart <= covered {
					covered = max(covered, f.ByteEnd)
				}
			}
			if !result.Complete || covered < end {
				t.Errorf("%s…%s, valeur avec %q : couverte jusqu'à %d sur %d", form.before, form.after, sign, covered-start, end-start)
			}
		}
	}
}

// jsonEncoded rend le contenu d'une chaîne JSON qui porte text et, pour chaque octet de text (et sa fin), sa position.
func jsonEncoded(t *testing.T, text string) (string, []int) {
	t.Helper()
	var out strings.Builder
	positions := make([]int, len(text)+1)
	for i := 0; i < len(text); {
		_, width := utf8.DecodeRuneInString(text[i:])
		for k := range width {
			positions[i+k] = out.Len()
		}
		var element bytes.Buffer
		encoder := json.NewEncoder(&element)
		encoder.SetEscapeHTML(false)
		if err := encoder.Encode(text[i : i+width]); err != nil {
			t.Fatal(err)
		}
		quoted := strings.TrimSuffix(element.String(), "\n")
		out.WriteString(quoted[1 : len(quoted)-1])
		i += width
	}
	positions[len(text)] = out.Len()
	return out.String(), positions
}

// Un texte a les mêmes constats, aux mêmes endroits, tel quel et dans une chaîne d'un objet JSON d'une ligne : tout le
// corpus de parité et les corpus de bruit, sauf les textes qu'une chaîne JSON échappe deux fois (barre oblique inversée,
// caractère de contrôle, séparateurs U+2028 et U+2029 : « \u2028 », limite de jsonstrings.go).
func TestJSONStringsMatchText(t *testing.T) {
	rules := loadInitialRules(t)
	exceptions := map[string]string{
		"blynk_organization_access_token/positive/sample":                                                        "guillemet au milieu d'un mot, laissé tel quel : même valeur, par une autre règle",
		"upstream/scan.test.ts > contextual detector > blocks additional V0 credential contexts: %s [11] #1":     "ligne de .npmrc seule dans sa chaîne : son début n'est pas relu",
		"upstream/scan.test.ts > contextual detector > redacts a complete multiline credential value: %s [6] #1": "préfixe de Python collé à trois guillemets : l'étendue en prend un",
	}
	files, err := filepath.Glob(corpusDir + "*.json")
	if err != nil || len(files) < 10 {
		t.Fatalf("corpus illisible : %d fichiers, %v", len(files), err)
	}
	compared, seen := 0, map[string]bool{}
	for _, file := range append(files, "../vectors/noise.json", "../vectors/noise-entropy.json") {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		var cases []corpusCase
		if json.Unmarshal(data, &cases) != nil {
			var wrapped struct{ Cases []corpusCase }
			if err := json.Unmarshal(data, &wrapped); err != nil {
				t.Fatalf("%s illisible : %v", file, err)
			}
			cases = wrapped.Cases
		}
		for _, c := range cases {
			escapedTwice := strings.ContainsFunc(c.Input, func(r rune) bool {
				return r == '\\' || r == '\u2028' || r == '\u2029' || r < ' ' && r != '\n' && r != '\r' && r != '\t'
			})
			if c.InputEncoding == "base64" || c.LanguageID != nil || c.Input == "" || escapedTwice || !utf8.ValidString(c.Input) {
				continue
			}
			plain := Scan([]byte(c.Input), rules, Options{})
			if !plain.Complete {
				continue
			}
			encoded, positions := jsonEncoded(t, c.Input)
			prefix := `{"id": 1, "contenu": "`
			content := prefix + encoded + `", "suite": "rien de plus"}`
			if len(content) > MaxInputBytes {
				continue
			}
			inside := Scan([]byte(content), rules, Options{})
			var want, got []string
			for _, f := range plain.Findings {
				end := len(prefix) + positions[f.ByteEnd]
				if f.RuleID == "private_key_pem_incomplete" {
					// Clé sans marque de fin : jusqu'à la fin du texte, dans une chaîne JSON aussi (son corps peut se
					// poursuivre dans les chaînes suivantes).
					end = len(content)
				}
				want = append(want, fmt.Sprintf("%s[%d,%d)", f.RuleID, len(prefix)+positions[f.ByteStart], end))
			}
			for _, f := range inside.Findings {
				got = append(got, fmt.Sprintf("%s[%d,%d)", f.RuleID, f.ByteStart, f.ByteEnd))
			}
			compared++
			if inside.Complete && slices.Equal(want, got) {
				continue
			}
			if exceptions[c.ID] != "" {
				seen[c.ID] = true
				continue
			}
			t.Errorf("%s : tel quel %v, dans une chaîne JSON %v (complète %v)", c.ID, want, got, inside.Complete)
		}
	}
	if compared < 1500 {
		t.Errorf("%d textes comparés seulement", compared)
	}
	for id := range exceptions {
		if !seen[id] {
			t.Errorf("exception sans objet : %s", id)
		}
	}
	t.Logf("%d textes comparés", compared)
}
