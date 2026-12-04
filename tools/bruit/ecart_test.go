// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xsom-consulting/secret-guard/detect"
)

// Débuts des valeurs synthétiques : aucun ne doit apparaître dans la sortie ou dans le rapport.
var syntheticMarkers = []string{"ghp_", "AKIA", "sk_live_", "glpat-", "BEGIN", "postgres:", "IBAN", "ref "}

func TestGeneratorsAreDetected(t *testing.T) {
	rules := mustRules(t)
	for index, g := range generators {
		for range 20 {
			s, err := g.make()
			if err != nil {
				t.Fatal(err)
			}
			content, start, end := insert([]byte("package exemple\n\nfunc f() {}\n"), s)
			if string(content[start:end]) != s.line[s.start:s.end] {
				t.Fatalf("générateur %d : étendue décalée après insertion", index)
			}
			result := detect.Scan(content, rules, detect.Options{Workers: 1})
			found := false
			for _, f := range result.Findings {
				found = found || (f.ByteStart < end && f.ByteEnd > start)
			}
			if !result.Complete || !found {
				t.Fatalf("générateur %d (%s) : valeur non retrouvée par le Pack initial", index, g.family)
			}
		}
	}
}

func TestIBANCheckDigits(t *testing.T) {
	for range 50 {
		s, err := ibanLine()
		if err != nil {
			t.Fatal(err)
		}
		compact := strings.ReplaceAll(s.line[s.start:s.end], " ", "")
		// Contrôle ISO 13616 : les quatre premiers caractères à la fin, lettres en nombres, reste 1.
		moved := compact[4:] + "1527" + compact[2:4]
		if len(compact) != 27 || mod97(moved) != 1 {
			t.Fatalf("IBAN à clé invalide (longueur %d)", len(compact))
		}
	}
}

func TestAlphabets(t *testing.T) {
	if len(upperDigits) != 36 || len(alphanumeric) != 62 || len(base64Std) != 64 || charRange('a', 'c') != "abc" {
		t.Fatalf("alphabets : %d, %d, %d", len(upperDigits), len(alphanumeric), len(base64Std))
	}
}

func TestInsert(t *testing.T) {
	s := synthetic{line: "a=VALEUR", start: 2, end: 8}
	for _, content := range []string{"", "une ligne sans fin", "l1\nl2\nl3\nl4\n"} {
		out, start, end := insert([]byte(content), s)
		if string(out[start:end]) != "VALEUR" || !bytes.Contains(out, []byte("\na=VALEUR\n")) && !bytes.HasPrefix(out, []byte("a=VALEUR\n")) {
			t.Fatalf("insertion dans %q : %q [%d, %d)", content, out, start, end)
		}
	}
}

func TestCompareEcart(t *testing.T) {
	base := EcartRepository{Name: "d", Flagged: 3, Incomplete: 1, Findings: Counts{{Name: "entropy", Count: 5}},
		Synthetic: []Recall{{Family: "entropy"}}}
	if problems := compareEcart(base, base); len(problems) != 0 {
		t.Fatalf("même mesure : %v", problems)
	}
	for name, c := range map[string]struct {
		measured EcartRepository
		want     string
	}{
		"famille":     {EcartRepository{Name: "d", Flagged: 3, Incomplete: 1, Findings: Counts{{Name: "entropy", Count: 6}}}, "HAUSSE d : famille entropy, 6, 5"},
		"signalés":    {EcartRepository{Name: "d", Flagged: 4, Incomplete: 1, Findings: base.Findings}, "HAUSSE d : fichiers signalés"},
		"incomplètes": {EcartRepository{Name: "d", Flagged: 3, Incomplete: 2, Findings: base.Findings}, "HAUSSE d : analyses incomplètes"},
		"incomplètes avec un secret": {EcartRepository{Name: "d", Flagged: 3, Incomplete: 1, Findings: base.Findings,
			Synthetic: []Recall{{Family: "entropy", Unscanned: 1}}}, "HAUSSE d : analyses incomplètes avec un secret de la famille entropy, 1, 0"},
	} {
		problems := compareEcart(base, c.measured)
		if len(problems) != 1 || !strings.HasPrefix(problems[0], c.want) {
			t.Errorf("%s : %v", name, problems)
		}
	}
}

func TestCompareRecall(t *testing.T) {
	// Deux dépôts au rapport : 90 + 90 sur 100 + 100, soit 90 %.
	previous, measured := map[string]Recall{}, map[string]Recall{}
	addRecalls(previous, []Recall{{Family: "entropy", Inserted: 100, Found: 90}})
	addRecalls(previous, []Recall{{Family: "entropy", Inserted: 100, Found: 90}})
	if previous["entropy"].Inserted != 200 || previous["entropy"].Found != 180 {
		t.Fatalf("cumul : %+v", previous["entropy"])
	}
	for _, c := range []struct {
		found int
		want  string
	}{
		{180, ""}, // même part
		{178, ""}, // un point de moins : dans la marge
		{176, ""}, // deux points : à la limite, admis
		{175, "BAISSE famille entropy : secrets retrouvés 175 / 200, 180 / 200 au rapport"},
	} {
		measured["entropy"] = Recall{Family: "entropy", Inserted: 200, Found: c.found}
		problems := compareRecall(previous, measured)
		if (c.want == "" && len(problems) != 0) || (c.want != "" && (len(problems) != 1 || problems[0] != c.want)) {
			t.Errorf("%d retrouvés : %v", c.found, problems)
		}
	}
}

func TestRunEcart(t *testing.T) {
	today = func() string { return "2026-01-02" }
	noisy := "const " + sensitiveName + " = \"" + randomValue + "\"\n"
	dir := repository(t, map[string]string{
		"src/app.ts":   "// commentaire\n" + noisy + "export const x = 1\n",
		"src/clean.go": "package clean\n\nfunc a() {}\n\nfunc b() {}\n",
		"docs/lire.md": "# Titre\n\nUn paragraphe.\n",
	})
	reportPath := filepath.Join(t.TempDir(), "ecart.json")
	benchPath := filepath.Join(t.TempDir(), "rapport.json")
	invoke := func(args ...string) (int, string, string) {
		var stdout, stderr bytes.Buffer
		code := run(append([]string{"ecart", "-report", reportPath, "-bench-report", benchPath}, args...), &stdout, &stderr)
		return code, stdout.String(), stderr.String()
	}

	if code, _, stderr := invoke("-list", "depot="+dir); code != exitError || !strings.Contains(stderr, "ne se regarde pas") {
		t.Fatalf("-list : %d %s", code, stderr)
	}
	if code, _, stderr := invoke("depot=" + dir); code != exitError || !strings.Contains(stderr, "absent du rapport") {
		t.Fatalf("dépôt absent du rapport : %d %s", code, stderr)
	}
	if code, _, _ := invoke("-limit", "2", "depot="+dir); code != exitError {
		t.Fatal("-limit sans -baseline : accepté")
	}

	code, stdout, stderr := invoke("-baseline", "depot="+dir)
	if code != exitOK || !strings.Contains(stdout, "3 fichiers, 1 signalés") || !strings.Contains(stdout, "secrets retrouvés") {
		t.Fatalf("base : %d\n%s\n%s", code, stdout, stderr)
	}
	raw, err := os.ReadFile(reportPath)
	if err != nil {
		t.Fatal(err)
	}
	// Ni chemin, ni contenu, ni valeur synthétique, ni constat du moteur dans le rapport ou sur la sortie.
	for _, forbidden := range append([]string{"app.ts", "src/", dir, randomValue}, syntheticMarkers...) {
		if bytes.Contains(raw, []byte(forbidden)) || strings.Contains(stdout, forbidden) {
			t.Fatalf("le rapport ou la sortie porte %q", forbidden)
		}
	}
	if result := scanFile(raw, mustRules(t), ""); result.incomplete || len(result.findings) != 0 {
		t.Fatalf("le rapport est lui-même signalé par le moteur : %+v", result)
	}
	var report EcartReport
	if err := json.Unmarshal(raw, &report); err != nil || len(report.Repositories) != 1 {
		t.Fatalf("rapport : %v", err)
	}
	measured := report.Repositories[0]
	inserted := 0
	for _, r := range measured.Synthetic {
		inserted += r.Inserted + r.Unscanned
	}
	if measured.Files != 3 || measured.Limit != ecartDefaultLimit || inserted != 3 || measured.Findings.Total() == 0 {
		t.Fatalf("mesure : %+v", measured)
	}

	// Même mesure : rien n'est refusé.
	if code, stdout, stderr := invoke("depot=" + dir); code != exitOK {
		t.Fatalf("comparaison : %d %s %s", code, stdout, stderr)
	}

	// -write sans -baseline n'enregistre que les constats : le plancher des secrets retrouvés reste celui du rapport.
	marked := report
	marked.Repositories = []EcartRepository{measured}
	marked.Repositories[0].Synthetic = []Recall{{Family: "entropy", Inserted: 1, Found: 0}}
	if err := writeEcartReport(reportPath, &marked); err != nil {
		t.Fatal(err)
	}
	if code, stdout, stderr := invoke("-write", "depot="+dir); code != exitOK {
		t.Fatalf("-write : %d %s %s", code, stdout, stderr)
	}
	if kept, err := readEcartReport(reportPath); err != nil || len(kept.Repositories[0].Synthetic) != 1 || kept.Repositories[0].Synthetic[0].Inserted != 1 {
		t.Fatalf("-write a changé le plancher : %+v %v", kept, err)
	}

	// Un rapport qui annonçait moins de constats : refusé, rapport inchangé.
	lower := report
	lower.Repositories = []EcartRepository{measured}
	lower.Repositories[0].Findings = withCount(measured.Findings, "contextual_assignment", 0)
	if err := writeEcartReport(reportPath, &lower); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(reportPath)
	code, stdout, stderr = invoke("-write", "depot="+dir)
	after, _ := os.ReadFile(reportPath)
	if code != exitRise || !strings.Contains(stdout, "HAUSSE depot : famille contextual_assignment") || !bytes.Equal(before, after) {
		t.Fatalf("hausse : %d\n%s\n%s", code, stdout, stderr)
	}

	// Un dépôt du banc de bruit, par son nom ou par son commit, est refusé.
	commitOf := strings.TrimPrefix(measured.Commit, commitPrefix)
	for name, bench := range map[string]Repository{
		"nom":    {Name: "depot", Commit: commitPrefix + strings.Repeat("0", 40)},
		"commit": {Name: "autre", Commit: commitPrefix + commitOf},
	} {
		if err := writeReport(benchPath, &Report{Repositories: []Repository{bench}}); err != nil {
			t.Fatal(err)
		}
		if code, _, stderr := invoke("-baseline", "depot="+dir); code != exitError || !strings.Contains(stderr, "sert au réglage") {
			t.Errorf("%s du banc de bruit : %d %s", name, code, stderr)
		}
	}
}
