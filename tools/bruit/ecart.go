// SPDX-License-Identifier: Apache-2.0

package main

// Mode ecart : corpus tenu à l'écart (Story 40.0 de xSOM Fleet). Des dépôts publics qui n'ont jamais servi à régler le
// moteur, lus à un commit épinglé, jugent chaque version sur deux mesures par famille de règle du Pack : les
// constats sur les fichiers tels quels (faux positifs, plafond : aucune hausse) et la part retrouvée de secrets
// synthétiques insérés dans ces mêmes fichiers (plancher : pas plus de 2 points de baisse, sur tous les dépôts
// mesurés ensemble).
//
// Usage (à la racine du dépôt) :
//
//	go run ./tools/bruit ecart [-report <fichier>] [-write] [-workers <n>] <nom>=<chemin>…
//	go run ./tools/bruit ecart -baseline [-limit <n>] [-report <fichier>] <nom>[@<commit>]=<chemin>…
//
// Ce corpus ne se regarde pas : la commande n'écrit jamais un chemin, une ligne, une position ni une valeur, et
// refuse -list. Un dépôt du banc de bruit (tools/bruit/rapport.json), par son nom ou son commit, est refusé. Un
// plafond dépassé se corrige sur les corpus de réglage ; un dépôt qu'il a fallu ouvrir pour comprendre est remplacé.
//
// Codes de sortie : 0 aucune hausse ni baisse au-delà du plancher ; 1 refusé ; 2 erreur.

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"sort"
	"strings"
	"sync"

	"github.com/xsom-consulting/secret-guard/detect"
	"github.com/xsom-consulting/secret-guard/pack"
)

const (
	ecartDefaultPath  = "tools/bruit/ecart.json"
	ecartDefaultLimit = 2500
	// recallMarginPoints : baisse admise de la part retrouvée d'une famille, en points (valeurs tirées au hasard).
	recallMarginPoints = 2
	ecartAbout         = "Corpus tenu à l'écart (tools/bruit ecart) : dépôts publics jamais utilisés pour régler le " +
		"moteur, lus à un commit épinglé, sans langage. Par famille de règle : constats sur les fichiers tels quels " +
		"(aucune hausse admise) et secrets synthétiques retrouvés (baisse de 2 points au plus). Décomptes seulement."
)

type EcartReport struct {
	FormatVersion int               `json:"formatVersion"`
	About         string            `json:"about"`
	Repositories  []EcartRepository `json:"repositories"`
}

type EcartRepository struct {
	Name        string `json:"name"`
	Commit      string `json:"commit"`
	Date        string `json:"date"`
	PackVersion int64  `json:"packVersion"`
	Rules       int    `json:"rules"`
	Limit       int    `json:"limit"`
	Files       int    `json:"files"`
	Incomplete  int    `json:"incomplete"`
	// Flagged : fichiers tels quels avec au moins un constat.
	Flagged int `json:"flagged"`
	// Findings : constats des fichiers tels quels, par famille de règle.
	Findings Counts `json:"findings"`
	// Synthetic : secrets insérés et retrouvés, par famille du générateur.
	Synthetic []Recall `json:"synthetic"`
}

// Recall : secrets synthétiques d'une famille. Inserted ne compte pas les analyses incomplètes (Unscanned).
type Recall struct {
	Family    string `json:"family"`
	Inserted  int    `json:"inserted"`
	Found     int    `json:"found"`
	Unscanned int    `json:"unscanned"`
}

func runEcart(args []string, stdout, stderr io.Writer) int {
	fail := func(format string, a ...any) int {
		_, _ = fmt.Fprintf(stderr, "bruit ecart : "+format+"\n", a...)
		return exitError
	}
	for _, arg := range args {
		if name := strings.TrimLeft(strings.SplitN(arg, "=", 2)[0], "-"); name == "list" && strings.HasPrefix(arg, "-") {
			return fail("-list refusé : le corpus tenu à l'écart ne se regarde pas (aucun chemin ni position)")
		}
	}
	flags := flag.NewFlagSet("bruit ecart", flag.ContinueOnError)
	flags.SetOutput(stderr)
	reportPath := flags.String("report", ecartDefaultPath, "rapport commité du corpus tenu à l'écart")
	benchPath := flags.String("bench-report", defaultPath, "rapport du banc de bruit, dont les dépôts sont refusés ici")
	write := flags.Bool("write", false, "réécrit le rapport quand rien n'est refusé")
	baseline := flags.Bool("baseline", false, "pose une nouvelle base sans comparer")
	limit := flags.Int("limit", ecartDefaultLimit, "avec -baseline : nombre de fichiers gardés par dépôt (0 : tous)")
	workers := flags.Int("workers", 3, "analyses en parallèle")
	if err := flags.Parse(args); err != nil {
		return exitError
	}
	if flags.NArg() == 0 {
		return fail("aucun dépôt donné (<nom>=<chemin>)")
	}
	limitSet := false
	flags.Visit(func(f *flag.Flag) { limitSet = limitSet || f.Name == "limit" })
	if limitSet && !*baseline {
		return fail("-limit ne vaut qu'avec -baseline : sans elle, le rapport la fixe")
	}
	if *limit < 0 || *workers < 1 {
		return fail("-limit et -workers : entiers positifs")
	}
	targets, err := parseTargets(flags.Args(), *baseline)
	if err != nil {
		return fail("%v", err)
	}
	report, err := readEcartReport(*reportPath)
	if err != nil {
		return fail("rapport : %v", err)
	}
	bench, err := readReport(*benchPath)
	if err != nil {
		return fail("rapport du banc de bruit : %v", err)
	}
	initial, err := pack.Initial()
	if err != nil {
		return fail("%v", err)
	}
	rules, err := detect.LoadRules(initial)
	if err != nil {
		return fail("%v", err)
	}
	families := map[string]string{}
	for _, rule := range initial.Rules {
		families[rule.RuleID] = string(rule.Family)
	}
	refused := 0
	previousRecall, measuredRecall := map[string]Recall{}, map[string]Recall{}
	for _, t := range targets {
		previous, known := report.find(t.name)
		spec := measureSpec{name: t.name, dir: t.dir, rev: t.commit, limit: *limit, workers: *workers}
		switch {
		case *baseline:
			if spec.rev == "" {
				spec.rev = "HEAD"
			}
		case !known:
			return fail("%s : absent du rapport ; première mesure avec -baseline", t.name)
		default:
			spec.rev, spec.limit = strings.TrimPrefix(previous.Commit, commitPrefix), previous.Limit
		}
		commit, err := resolveCommit(spec.dir, spec.rev)
		if err != nil {
			return fail("%s : %v", t.name, err)
		}
		if used := bench.uses(t.name, commit); used != "" {
			return fail("%s : %s : ce dépôt sert au réglage, il ne peut pas être tenu à l'écart", t.name, used)
		}
		spec.rev = commit
		measured, err := measureEcart(spec, rules, families)
		if err != nil {
			return fail("%s : %v", t.name, err)
		}
		measured.PackVersion, measured.Rules = initial.PackVersion, len(initial.Rules)
		printEcart(stdout, measured)
		if !*baseline {
			if measured.Files != previous.Files {
				return fail("%s : %d fichiers analysés, %d au rapport : mesure non comparable, nouvelle base avec -baseline",
					t.name, measured.Files, previous.Files)
			}
			problems := compareEcart(previous, measured)
			for _, problem := range problems {
				_, _ = fmt.Fprintf(stdout, "  %s\n", problem)
			}
			refused += len(problems)
			addRecalls(previousRecall, previous.Synthetic)
			addRecalls(measuredRecall, measured.Synthetic)
		}
		if !*baseline {
			// Le plancher des secrets retrouvés ne baisse qu'avec -baseline : -write n'enregistre que les constats.
			measured.Synthetic = previous.Synthetic
		}
		report.set(measured)
	}
	for _, problem := range compareRecall(previousRecall, measuredRecall) {
		_, _ = fmt.Fprintf(stdout, "  %s\n", problem)
		refused++
	}
	if skipped := report.unmeasured(targets); len(skipped) > 0 {
		_, _ = fmt.Fprintf(stdout, "non mesuré : %s (au rapport, absent de la ligne de commande)\n", strings.Join(skipped, ", "))
	}
	if refused > 0 {
		_, _ = fmt.Fprintf(stderr, "bruit ecart : %d écart(s) face au rapport %s : refusé, rapport inchangé\n", refused, *reportPath)
		return exitRise
	}
	if *write || *baseline {
		if err := writeEcartReport(*reportPath, report); err != nil {
			return fail("rapport : %v", err)
		}
		_, _ = fmt.Fprintf(stdout, "rapport écrit : %s\n", *reportPath)
	}
	return exitOK
}

// uses rend la raison pour laquelle le dépôt appartient au banc de bruit (même nom ou même commit), vide sinon.
func (r *Report) uses(name, commit string) string {
	for _, repository := range r.Repositories {
		switch {
		case repository.Name == name:
			return "nom du banc de bruit"
		case strings.TrimPrefix(repository.Commit, commitPrefix) == commit:
			return "commit du banc de bruit (" + repository.Name + ")"
		}
	}
	return ""
}

// ecartFile : résultat d'un fichier, sans contenu ni position.
type ecartFile struct {
	incomplete bool
	families   map[string]int
	generator  int
	unscanned  bool
	found      bool
}

func measureEcart(spec measureSpec, rules *detect.Rules, families map[string]string) (EcartRepository, error) {
	blobs, err := listBlobs(spec.dir, spec.rev)
	if err != nil {
		return EcartRepository{}, err
	}
	blobs = selectBlobs(blobs, spec.limit)
	results := make([]ecartFile, len(blobs))
	type job struct {
		index   int
		content []byte
	}
	jobs := make(chan job, spec.workers)
	errs := make([]error, len(blobs))
	var wg sync.WaitGroup
	for range spec.workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				results[j.index], errs[j.index] = scanEcart(j.content, rules, families, j.index%len(generators))
			}
		}()
	}
	readErr := readBlobs(spec.dir, blobs, func(index int, content []byte) {
		jobs <- job{index: index, content: content}
	})
	close(jobs)
	wg.Wait()
	if readErr != nil {
		return EcartRepository{}, readErr
	}
	if err := errors.Join(errs...); err != nil {
		return EcartRepository{}, err
	}
	measured := EcartRepository{Name: spec.name, Commit: commitPrefix + spec.rev, Date: today(), Limit: spec.limit, Files: len(blobs)}
	findings := map[string]int{}
	recalls := map[string]*Recall{}
	for _, g := range generators {
		if recalls[string(g.family)] == nil {
			recalls[string(g.family)] = &Recall{Family: string(g.family)}
		}
	}
	for _, result := range results {
		switch {
		case result.incomplete:
			measured.Incomplete++
		case len(result.families) > 0:
			measured.Flagged++
		}
		for family, n := range result.families {
			findings[family] += n
		}
		entry := recalls[string(generators[result.generator].family)]
		switch {
		case result.unscanned:
			entry.Unscanned++
		case result.found:
			entry.Inserted++
			entry.Found++
		default:
			entry.Inserted++
		}
	}
	measured.Findings = countsOf(findings)
	for _, entry := range recalls {
		measured.Synthetic = append(measured.Synthetic, *entry)
	}
	sort.Slice(measured.Synthetic, func(i, j int) bool { return measured.Synthetic[i].Family < measured.Synthetic[j].Family })
	return measured, nil
}

// scanEcart analyse le fichier tel quel, puis avec un secret synthétique du générateur g. Le secret est retrouvé si
// un constat, de n'importe quelle règle, recouvre sa valeur. Ni le contenu ni la valeur ne sortent de la fonction.
func scanEcart(content []byte, rules *detect.Rules, families map[string]string, g int) (ecartFile, error) {
	out := ecartFile{generator: g}
	clean := detect.Scan(content, rules, detect.Options{Workers: 1})
	if !clean.Complete {
		out.incomplete = true
	} else {
		out.families = map[string]int{}
		for _, f := range clean.Findings {
			out.families[families[f.RuleID]]++
		}
	}
	s, err := generators[g].make()
	if err != nil {
		return ecartFile{}, err
	}
	withSecret, start, end := insert(content, s)
	result := detect.Scan(withSecret, rules, detect.Options{Workers: 1})
	if !result.Complete {
		out.unscanned = true
		return out, nil
	}
	for _, f := range result.Findings {
		if f.ByteStart < end && f.ByteEnd > start {
			out.found = true
			break
		}
	}
	return out, nil
}

// compareEcart rend les hausses refusées de measured face à previous : constats (fichiers signalés, analyses
// incomplètes, chaque famille) et analyses incomplètes d'un fichier où un secret a été inséré, par famille. La part retrouvée se compare à part, sur tous les dépôts mesurés (compareRecall).
func compareEcart(previous, measured EcartRepository) []string {
	var problems []string
	rise := func(what string, now, before int) {
		if now > before {
			problems = append(problems, fmt.Sprintf("HAUSSE %s : %s, %d, %d au rapport", measured.Name, what, now, before))
		}
	}
	rise("fichiers signalés", measured.Flagged, previous.Flagged)
	rise("analyses incomplètes", measured.Incomplete, previous.Incomplete)
	for _, now := range measured.Synthetic {
		for _, before := range previous.Synthetic {
			if before.Family == now.Family {
				rise("analyses incomplètes avec un secret de la famille "+now.Family, now.Unscanned, before.Unscanned)
			}
		}
	}
	for _, family := range measured.Findings {
		rise("famille "+family.Name, family.Count, previous.Findings.Of(family.Name))
	}
	return problems
}

// addRecalls ajoute les secrets de r à totals, par famille.
func addRecalls(totals map[string]Recall, r []Recall) {
	for _, entry := range r {
		total := totals[entry.Family]
		total.Family = entry.Family
		total.Inserted += entry.Inserted
		total.Found += entry.Found
		total.Unscanned += entry.Unscanned
		totals[entry.Family] = total
	}
}

// compareRecall rend les baisses refusées de la part retrouvée d'une famille, cumulée sur les dépôts mesurés : plus
// de 2 points sous celle du rapport pour les mêmes dépôts. Le cumul garde quelques centaines de secrets par famille ;
// sur un seul dépôt, deux secrets ratés par hasard dépasseraient la marge.
func compareRecall(previous, measured map[string]Recall) []string {
	families := make([]string, 0, len(measured))
	for family := range measured {
		families = append(families, family)
	}
	sort.Strings(families)
	var problems []string
	for _, family := range families {
		now, before := measured[family], previous[family]
		if before.Inserted == 0 || now.Inserted == 0 {
			continue
		}
		// now.Found / now.Inserted < before.Found / before.Inserted − marge, sans flottant.
		if 100*now.Found*before.Inserted < 100*before.Found*now.Inserted-recallMarginPoints*now.Inserted*before.Inserted {
			problems = append(problems, fmt.Sprintf("BAISSE famille %s : secrets retrouvés %d / %d, %d / %d au rapport",
				family, now.Found, now.Inserted, before.Found, before.Inserted))
		}
	}
	return problems
}

func printEcart(w io.Writer, m EcartRepository) {
	short := strings.TrimPrefix(m.Commit, commitPrefix)
	if len(short) > 12 {
		short = short[:12]
	}
	var findings, recalls []string
	for _, f := range m.Findings {
		findings = append(findings, fmt.Sprintf("%s %d", f.Name, f.Count))
	}
	for _, r := range m.Synthetic {
		recalls = append(recalls, fmt.Sprintf("%s %d/%d", r.Family, r.Found, r.Inserted))
	}
	_, _ = fmt.Fprintf(w, "%s (%s) : %d fichiers, %d signalés, %d analyses incomplètes\n  constats : %s\n  secrets retrouvés : %s\n",
		m.Name, short, m.Files, m.Flagged, m.Incomplete, strings.Join(findings, ", "), strings.Join(recalls, ", "))
}

func (r *EcartReport) find(name string) (EcartRepository, bool) {
	for _, repository := range r.Repositories {
		if repository.Name == name {
			return repository, true
		}
	}
	return EcartRepository{}, false
}

func (r *EcartReport) set(measured EcartRepository) {
	for i := range r.Repositories {
		if r.Repositories[i].Name == measured.Name {
			r.Repositories[i] = measured
			return
		}
	}
	r.Repositories = append(r.Repositories, measured)
	sort.Slice(r.Repositories, func(i, j int) bool { return r.Repositories[i].Name < r.Repositories[j].Name })
}

func (r *EcartReport) unmeasured(targets []target) []string {
	given := map[string]bool{}
	for _, t := range targets {
		given[t.name] = true
	}
	var names []string
	for _, repository := range r.Repositories {
		if !given[repository.Name] {
			names = append(names, repository.Name)
		}
	}
	return names
}

func readEcartReport(path string) (*EcartReport, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return &EcartReport{FormatVersion: formatV1, About: ecartAbout}, nil
	}
	if err != nil {
		return nil, err
	}
	var report EcartReport
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&report); err != nil {
		return nil, err
	}
	if report.FormatVersion != formatV1 {
		return nil, fmt.Errorf("version de format %d, attendu %d", report.FormatVersion, formatV1)
	}
	return &report, nil
}

func writeEcartReport(path string, report *EcartReport) error {
	report.FormatVersion, report.About = formatV1, ecartAbout
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}
