// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"strings"
	"testing"
)

// Valeurs d'essai construites à l'exécution (jamais écrites en clair dans le dépôt) ; l'IBAN est celui de l'exemple de
// l'ISO 13616, public.
var (
	testPassword = "OBH" + "aA5pTy" + "12rN7"
	testToken    = "gh" + "p_" + strings.Repeat("aB3d", 9)
	testIBAN     = "FR76 3000 6000 0112 3456 7890 189"
)

type memoryFiles map[string]string

func (m memoryFiles) Open(name string) (io.ReadCloser, error) {
	content, ok := m[name]
	if !ok {
		return nil, fs.ErrNotExist
	}
	return io.NopCloser(strings.NewReader(content)), nil
}

// testKey rend 32 octets variés, fixes : la clé d'Empreinte locale des essais.
func testKey() []byte {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(31*i + 7)
	}
	return key
}

type failingRandom struct{}

func (failingRandom) Read([]byte) (int, error) { return 0, errors.New("panne") }

// call lance la commande avec une clé d'essai fixe.
func call(t *testing.T, stdin string, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := run(args, strings.NewReader(stdin), &stdout, &stderr, memoryFiles{"note.txt": `password = "` + testPassword + `" et la suite du texte` + "\n"},
		bytes.NewReader(testKey()))
	return code, stdout.String(), stderr.String()
}

func TestSingle(t *testing.T) {
	t.Run("seule la valeur est remplacée, le reste du texte est gardé ; sortie 1", func(t *testing.T) {
		code, out, _ := call(t, `password = "`+testPassword+`" et la suite du texte`+"\n")
		want := `password = "[secret masqué par xSOM n°1 : mot de passe, pas la vraie valeur]" et la suite du texte` + "\n"
		if code != exitFindings || out != want {
			t.Fatalf("%d %q", code, strings.ReplaceAll(out, testPassword, "<valeur>"))
		}
	})
	t.Run("fichier nommé, langue anglaise, forme courte", func(t *testing.T) {
		if code, out, _ := call(t, "", "--language", "en", "note.txt"); code != exitFindings || !strings.Contains(out, `[secret masked by xSOM #1: password, not the real value]" et la suite`) {
			t.Fatalf("%d %q", code, strings.ReplaceAll(out, testPassword, "<valeur>"))
		}
		if code, out, _ := call(t, "", "--short", "note.txt"); code != exitFindings || out != `password = "XSOM_MASQUE_1" et la suite du texte`+"\n" {
			t.Fatalf("%d %q", code, strings.ReplaceAll(out, testPassword, "<valeur>"))
		}
	})
	t.Run("rien à expurger : texte recopié, sortie 0", func(t *testing.T) {
		if code, out, _ := call(t, "rien de secret ici\n", "-"); code != exitClean || out != "rien de secret ici\n" {
			t.Fatalf("%d %q", code, out)
		}
	})
	t.Run("--families credentials garde les données personnelles, all les remplace", func(t *testing.T) {
		text := "IBAN " + testIBAN + " et TOKEN=" + testToken + "\n"
		code, out, _ := call(t, text, "--families", "credentials")
		if code != exitFindings || !strings.Contains(out, testIBAN) || strings.Contains(out, testToken) {
			t.Fatalf("credentials : %d %q", code, strings.ReplaceAll(out, testToken, "<jeton>"))
		}
		code, out, _ = call(t, text)
		if code != exitFindings || strings.Contains(out, testIBAN) || strings.Contains(out, testToken) || !strings.Contains(out, "IBAN, pas la vraie valeur") {
			t.Fatalf("all : %d", code)
		}
		if code, out, _ := call(t, "IBAN "+testIBAN+"\n", "--families", "credentials"); code != exitClean || !strings.Contains(out, testIBAN) {
			t.Fatalf("IBAN seul : %d", code)
		}
	})
	t.Run("analyse incomplète : sortie 2, aucun texte", func(t *testing.T) {
		code, out, stderr := call(t, strings.Repeat("a", 1<<20+1))
		if code != exitError || out != "" || !strings.Contains(stderr, "scan_limit") {
			t.Fatalf("%d %q %q", code, out, stderr)
		}
	})
	t.Run("erreurs d'usage et de lecture : sortie 2, aucun texte, jamais le chemin", func(t *testing.T) {
		for _, args := range [][]string{
			{"--families", "tout"}, {"--language", "de"}, {"--language", ""}, {"a", "b"}, {"--inconnu"}, {"absent.txt"},
			{"--jsonl", "note.txt"}, {"--jsonl", "--content-language", "dotenv"},
		} {
			code, out, stderr := call(t, "x", args...)
			if code != exitError || out != "" || stderr == "" || strings.Contains(stderr, "absent.txt") {
				t.Fatalf("%v : %d %q %q", args, code, out, stderr)
			}
		}
		var stdout, stderr bytes.Buffer
		if code := run(nil, strings.NewReader("x"), &stdout, &stderr, memoryFiles{}, failingRandom{}); code != exitError || stdout.Len() != 0 {
			t.Fatalf("hasard en panne : %d", code)
		}
	})
	t.Run("version et aide", func(t *testing.T) {
		if code, out, _ := call(t, "", "version"); code != exitClean || !strings.HasPrefix(out, "secret-guard-expurgate ") {
			t.Fatalf("%d %q", code, out)
		}
		if code, out, _ := call(t, "", "--help"); code != exitClean || !strings.Contains(out, "--jsonl") {
			t.Fatalf("%d", code)
		}
	})
}

func TestBatch(t *testing.T) {
	decode := func(t *testing.T, out string) []answer {
		t.Helper()
		var answers []answer
		for _, line := range strings.Split(strings.TrimRight(out, "\n"), "\n") {
			var a answer
			if err := json.Unmarshal([]byte(line), &a); err != nil {
				t.Fatalf("réponse illisible : %v", err)
			}
			answers = append(answers, a)
		}
		return answers
	}
	demandOf := func(id, text string) string {
		line, _ := json.Marshal(map[string]string{"id": id, "text": text})
		return string(line) + "\n"
	}

	t.Run("une réponse par demande, dans l'ordre ; la même valeur garde son numéro d'un lot à l'autre", func(t *testing.T) {
		input := demandOf("a", `password = "`+testPassword+`" et la suite du texte`) + "\n" +
			demandOf("b", "rien ici") +
			demandOf("c", "TOKEN="+testToken) +
			demandOf("d", `pwd = "`+testPassword+`"`)
		code, out, _ := call(t, input, "--jsonl")
		answers := decode(t, out)
		if code != exitClean || len(answers) != 4 || strings.Contains(out, testPassword) || strings.Contains(out, testToken) {
			t.Fatalf("%d, %d réponses", code, len(answers))
		}
		for i, id := range []string{"a", "b", "c", "d"} {
			if answers[i].ID == nil || *answers[i].ID != id || answers[i].Failure != "none" || answers[i].Text == nil {
				t.Fatalf("réponse %d : %+v", i, answers[i])
			}
		}
		if *answers[1].Text != "rien ici" || len(answers[1].Substitutions) != 0 {
			t.Fatalf("%+v", answers[1])
		}
		first, last := answers[0].Substitutions, answers[3].Substitutions
		if len(first) != 1 || len(last) != 1 || first[0].Ordinal != 1 || last[0].Ordinal != 1 || answers[2].Substitutions[0].Ordinal != 2 {
			t.Fatalf("numéros : %+v %+v %+v", first, answers[2].Substitutions, last)
		}
		if s := first[0]; s.ByteStart != 12 || s.ByteEnd != 12+len(testPassword) || s.RuleID != "contextual_password" ||
			*answers[0].Text != `password = "`+s.Replacement+`" et la suite du texte` {
			t.Fatalf("%+v", s)
		}
	})
	t.Run("demande illisible ou refusée : issue sur sa ligne, le lot continue", func(t *testing.T) {
		big, _ := json.Marshal(map[string]string{"id": "grand", "text": strings.Repeat("a", 1<<20+1)})
		input := "pas du JSON\n" + `{"id":"x"}` + "\n" + `{"id":"y","text":"a","autre":1}` + "\n" + `["text"]` + "\n" + `{"text":"a"} {"text":"b"}` + "\n" +
			string(big) + "\n" + demandOf("fin", "ok")
		code, out, _ := call(t, input, "--jsonl", "--families", "credentials")
		answers := decode(t, out)
		if code != exitClean || len(answers) != 7 {
			t.Fatalf("%d, %d réponses", code, len(answers))
		}
		for i := 0; i < 5; i++ {
			if answers[i].Failure != "bad_request" || answers[i].Text != nil {
				t.Fatalf("réponse %d : %+v", i, answers[i])
			}
		}
		if a := answers[5]; a.Failure != "incomplete" || a.Reason != "scan_limit" || a.Text != nil || *a.ID != "grand" {
			t.Fatalf("%+v", a)
		}
		if a := answers[6]; a.Failure != "none" || *a.Text != "ok" {
			t.Fatalf("%+v", a)
		}
	})
	t.Run("clés strictes : casse exacte, aucun doublon, id en chaîne ; lignes vides sans réponse", func(t *testing.T) {
		input := `{"TEXT":"a"}` + "\n" + `{"text":"a","text":"b"}` + "\n" + `{"id":6,"text":"a"}` + "\n\n   \n" + demandOf("ok", "a")
		code, out, _ := call(t, input, "--jsonl")
		answers := decode(t, out)
		if code != exitClean || len(answers) != 4 {
			t.Fatalf("%d, %d réponses : %q", code, len(answers), out)
		}
		for i := 0; i < 3; i++ {
			if answers[i].Failure != "bad_request" {
				t.Fatalf("réponse %d : %+v", i, answers[i])
			}
		}
		if answers[3].Failure != "none" || *answers[3].ID != "ok" {
			t.Fatalf("%+v", answers[3])
		}
	})
	t.Run("--families credentials garde les codes à usage unique", func(t *testing.T) {
		if code, out, _ := call(t, "code de vérification : 482915\n", "--families", "credentials"); code != exitFindings || strings.Contains(out, "482915") {
			t.Fatalf("%d %q", code, out)
		}
	})
	t.Run("ligne de plus de 8 Mio : sortie 2", func(t *testing.T) {
		if code, _, stderr := call(t, strings.Repeat("a", maxLineBytes+2), "--jsonl"); code != exitError || !strings.Contains(stderr, "8 Mio") {
			t.Fatalf("%d %q", code, stderr)
		}
	})
	t.Run("contentLanguage de la demande, dernière ligne sans fin de ligne", func(t *testing.T) {
		line, _ := json.Marshal(map[string]string{"text": "TOKEN=" + testToken, "contentLanguage": "dotenv"})
		code, out, _ := call(t, string(line), "--jsonl", "--short")
		answers := decode(t, out)
		if code != exitClean || len(answers) != 1 || answers[0].ID != nil || *answers[0].Text != "TOKEN=ghp_"+"XSOM_MASQUE_1" {
			t.Fatalf("%d %q", code, out)
		}
	})
}
