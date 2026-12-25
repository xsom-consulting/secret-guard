// SPDX-License-Identifier: Apache-2.0

// Analyse du moteur de détection : point d'entrée unique Scan.
//
// Portage en Go de scan, collectFindings, scanDetectors, scanDecodedText, scanBase64Candidates et dedupeOverlaps de
// secret-guard/packages/core/src/scanner.ts (Apache-2.0, origine, avis et modifications dans UPSTREAM.md). Les vues
// et décodages viennent de views.go et encoding.go, les règles de rules.go (Pack chargé par LoadRules).

package detect

import (
	"errors"
	"sort"

	"github.com/xsom-consulting/secret-guard/internal/limits"
)

const (
	// MaxInputBytes est la taille d'entrée la plus grande analysée (MAX_INPUT_BYTES de Secret Guard, 1 Mio), en
	// octets reçus. Au-delà, rien n'est analysé, pas même un préfixe (FailureScanLimit).
	MaxInputBytes = limits.MaxInputBytes
	// MaxFindings est le nombre de constats le plus grand après déduplication (MAX_FINDINGS de Secret Guard, qui le
	// compte avant ; écart v0.8.1, UPSTREAM.md) ; au-delà, l'analyse est incomplète (FailureScanError).
	MaxFindings = limits.MaxFindings
	// maxRawFindings borne les constats avant déduplication (mémoire de l'analyse) ; au-delà, l'analyse est
	// incomplète.
	maxRawFindings = limits.MaxRawFindings
)

var (
	errTooManyFindings = errors.New("détection : plus de 2 048 constats")
	errNoRules         = errors.New("détection : aucune règle chargée")
)

// Scan analyse content avec les règles d'un Pack chargé par LoadRules. Fonction pure et déterministe (même entrée,
// même résultat), sans E/S, horloge ni hasard, sûre pour des analyses concurrentes avec les mêmes règles.
//
// L'analyse est complète (Complete, FailureNone, constats dédupliqués triés par octet de début) ou incomplète, sans
// aucun constat : FailureScanLimit pour une entrée de plus de MaxInputBytes octets, FailureScanError pour un budget
// épuisé, plus de MaxFindings constats, des règles absentes ou une panique (rattrapée, jamais propagée),
// FailureCustomBudget ou FailureCustomTooMany pour le Pack de règles du client d'Options.Custom. Une
// analyse incomplète est un blocage pour l'appelant. Une erreur d'exécution que Go ne rend pas rattrapable
// (mémoire épuisée, pile dépassée) arrête le processus : l'appelant doit alors conclure à un échec, jamais à une autorisation.
//
// Le travail est borné par les budgets du moteur (vues, fenêtres, décodages, constats), pas par une horloge : le
// délai d'un appel est tenu par l'appelant.
func Scan(content []byte, rules *Rules, options Options) Result {
	return scan(content, rules, options, nil)
}

// ScanWith analyse content comme Scan, avec options, et, si key n'est pas nil, donne à chaque constat son Empreinte
// locale sous *key, comme ScanWithFingerprint (qui n'a pas d'options). Une clé non nil inutilisable (valeur zéro,
// effacée) rend l'analyse incomplète (FailureScanLimit pour une entrée de plus de MaxInputBytes octets, sinon
// FailureScanError) : jamais de constat sans Empreinte locale quand une clé est donnée. Point d'entrée de l'expurgation
// (module expurgation), qui analyse, puis analyse de nouveau, avec les mêmes options et la même clé.
func ScanWith(content []byte, rules *Rules, options Options, key *FingerprintKey) Result {
	if key != nil && !key.Usable() {
		if len(content) > MaxInputBytes {
			return incomplete(FailureScanLimit)
		}
		return incomplete(FailureScanError)
	}
	return scan(content, rules, options, key)
}

// scan est l'analyse de Scan, de ScanWith et de ScanWithFingerprint : avec key, chaque constat reçoit son Empreinte locale,
// calculée sur sa valeur avant l'effacement des tampons de l'analyse. Les tampons de texte relevés par le budget de
// vues (vues dérivées, textes décodés) sont effacés avant le retour, quelle que soit l'issue (panique comprise).
func scan(content []byte, rules *Rules, options Options, key *FingerprintKey) (result Result) {
	if len(content) > MaxInputBytes {
		return incomplete(FailureScanLimit)
	}
	s := scanStateFor(rules)
	s.workers = options.Workers
	defer s.views.wipe()
	defer func() {
		if recover() != nil {
			result = incomplete(FailureScanError)
		}
	}()
	findings, err := s.collect(content, options.language())
	if err != nil {
		return incomplete(FailureScanError)
	}
	public, ok := publicFindings(findings, key)
	if !ok {
		return incomplete(FailureScanError)
	}
	if options.Custom != nil {
		var failure Failure
		if public, failure = withCustomFindings(content, options.Custom, public); failure != FailureNone {
			return incomplete(failure)
		}
	}
	return Result{Complete: true, Failure: FailureNone, Findings: public}
}

// scanStateFor crée l'état d'une analyse ; couture de test (les tests relèvent l'état pour vérifier l'effacement de
// ses tampons après Scan et ScanWithFingerprint).
var scanStateFor = newScanState

func incomplete(failure Failure) Result { return Result{Failure: failure} }

// scanState porte les budgets partagés d'une analyse : un budget de vues, de fenêtres et de décodages, et
// l'ensemble des candidats base64 déjà vus, pour toute l'analyse (textes décodés compris). workers est
// Options.Workers (detectors.go).
type scanState struct {
	rules   *Rules
	views   *viewBudget
	windows *windowBudget
	decode  *decodeBudget
	seen    map[sourceRange]struct{}
	workers int
}

func appendBounded(target []finding, additions []finding) ([]finding, error) {
	target = append(target, additions...)
	if len(target) > maxRawFindings {
		return nil, errTooManyFindings
	}
	return target, nil
}

// fixed exécute les règles « motif seul » ; un budget de décodage épuisé pendant un validateur (qui rend alors
// « non valide ») rend l'analyse incomplète.
func (s *scanState) fixed(v *view, allowStructured bool) ([]finding, error) {
	v.coverSubstitutes(s.views)
	found, err := s.rules.scanFixedRules(v, s.decode, allowStructured)
	if err == nil && s.decode.exhausted {
		err = errDecodeBudgetExhausted
	}
	return found, err
}

// sequentialDetectors suit scanDetectors de Secret Guard : familles exécutées l'une après l'autre, par l'appelant
// (Options.Workers à 1, ou vue plus courte que parallelMinViewBytes). detectors (detectors.go) choisit entre elle et
// parallelDetectors, qui rend exactement le même résultat.
func (s *scanState) sequentialDetectors(v *view, entropy bool, lang language, allowStructured bool) ([]finding, error) {
	fixed, err := s.fixed(v, allowStructured)
	if err != nil {
		return nil, err
	}
	contextual, err := s.rules.scanContextualAssignments(v, s.decode, lang, allowStructured)
	if err == nil && s.decode.exhausted {
		err = errDecodeBudgetExhausted
	}
	if err != nil {
		return nil, err
	}
	out := append(fixed, s.rules.scanCredentialURLs(v)...)
	out = append(out, contextual...)
	if entropy {
		out = append(out, s.rules.scanEntropy(v)...)
	}
	return out, nil
}

// collect suit collectFindings de Secret Guard : détecteurs sur la vue d'identité, la vue normalisée et les vues
// transformées ; règles « motif seul » sur les fenêtres de lignes jointes ; candidats base64 (fenêtres puis vue) de
// la vue canonique et des vues transformées ; puis déduplication.
func collect(rules *Rules, content []byte, lang language) ([]finding, error) {
	s := newScanState(rules)
	defer s.views.wipe()
	return s.collect(content, lang)
}

func newScanState(rules *Rules) *scanState {
	return &scanState{rules: rules, views: newViewBudget(), windows: &windowBudget{}, decode: &decodeBudget{}, seen: map[sourceRange]struct{}{}}
}

// collect est l'analyse de collect dans l'état s, dont les tampons restent lisibles jusqu'à s.views.wipe. Un contenu
// UTF-16 (utf16.go) est analysé une seconde fois dans sa vue UTF-16, mêmes budgets : écart avec Secret Guard.
func (s *scanState) collect(content []byte, lang language) ([]finding, error) {
	rules := s.rules
	if rules == nil || !rules.loaded {
		return nil, errNoRules
	}
	text, err := readTextViews(content, !lang.isCodeLike(), s.views)
	if err != nil {
		return nil, err
	}
	findings, err := s.collectViews(text, lang)
	if err != nil {
		return nil, err
	}
	wide, err := utf16View(content, s.views)
	if err != nil {
		return nil, err
	}
	if wide != nil {
		wideText, err := textViewsOf(wide, s.views)
		if err != nil {
			return nil, err
		}
		found, err := s.collectViews(wideText, lang)
		if err != nil {
			return nil, err
		}
		if findings, err = appendBounded(findings, found); err != nil {
			return nil, err
		}
	}
	kept := dedupeOverlaps(content, findings)
	if len(kept) > MaxFindings {
		return nil, errTooManyFindings
	}
	return kept, nil
}

// layered retire aux constats trouvés dans v, ou dans une vue tirée de v, la pénalité de ses couches de pourcentage
// au-delà de la première (la première est déjà comptée par encodingPenalty).
func layered(found []finding, v *view) []finding {
	if v.extraLayers == 0 {
		return found
	}
	for i := range found {
		found[i].score = boundedScore(found[i].score - layerPenalty*v.extraLayers)
	}
	return found
}

// collectViews suit collectFindings de Secret Guard sur les vues d'un texte, avant la déduplication.
func (s *scanState) collectViews(text *textViews, lang language) ([]finding, error) {
	var findings []finding
	views := []*view{text.identity}
	if text.normalized != nil {
		views = append(views, text.normalized)
	}
	views = append(views, text.transformed...)
	for _, v := range views {
		detected, err := s.detectors(v, true, lang, true)
		if err != nil {
			return nil, err
		}
		if findings, err = appendBounded(findings, layered(detected, v)); err != nil {
			return nil, err
		}
	}
	for _, v := range append([]*view{text.canonical}, text.transformed...) {
		fixedWindows, err := lineWrappedFixedViews(v, s.windows, s.views)
		if err != nil {
			return nil, err
		}
		for _, joined := range fixedWindows {
			detected, err := s.fixed(joined, true)
			if err != nil {
				return nil, err
			}
			if findings, err = appendBounded(findings, layered(detected, v)); err != nil {
				return nil, err
			}
		}
		detected, err := s.base64Layer(v, s.seen, 1)
		if err != nil {
			return nil, err
		}
		if findings, err = appendBounded(findings, layered(detected, v)); err != nil {
			return nil, err
		}
	}
	return findings, nil
}

// base64Layer suit scanBase64Candidates de Secret Guard sur la vue v et ses fenêtres de lignes jointes : chaque
// candidat est décodé dans le budget de l'analyse, puis son texte analysé (decodedText). Les constats portent
// l'étendue du candidat dans le texte de v et l'encodage base64 ; layer est la couche de ce décodage (1 : la source).
func (s *scanState) base64Layer(v *view, seen map[sourceRange]struct{}, layer int) ([]finding, error) {
	windows, err := lineWrappedBase64Views(v, s.windows, s.views)
	if err != nil {
		return nil, err
	}
	var findings []finding
	for _, joined := range append(windows, v) {
		err := forEachBase64Candidate(joined, s.decode, seen, func(start, end int, decoded string) error {
			// Texte décodé relevé par le budget de vues : la valeur d'un constat y est lue pour son Empreinte locale,
			// puis effacée à la fin de l'analyse.
			buffer := []byte(decoded)
			s.views.own(buffer)
			inner, err := s.decodedText(buffer, layer)
			if err != nil {
				return err
			}
			for _, f := range inner {
				findings = append(findings, finding{
					ruleID: f.ruleID, secretType: f.secretType, start: start, end: end, score: boundedScore(f.score - layerPenalty),
					reasons: append(append([]string(nil), f.reasons...), "single_level_base64_decode"), encoding: EncodingBase64,
					value: f.value,
				})
			}
			if len(findings) > maxRawFindings {
				return errTooManyFindings
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return findings, nil
}

// decodedText suit scanDecodedText de Secret Guard (ni JWT ni Docker, ni entropie) sur le texte décodé de la couche
// base64 layer. Écart avec Secret Guard, qui s'arrête à une couche : jusqu'à maxDecodeLayers, les candidats base64 du
// texte décodé sont décodés à leur tour, dans les mêmes budgets (décodages, octets, fenêtres, vues), et leurs
// constats rendus avec une pénalité de plus par couche. Budget épuisé : analyse incomplète, jamais un candidat ignoré.
func (s *scanState) decodedText(decoded []byte, layer int) ([]finding, error) {
	text, err := readTextViews(decoded, true, s.views)
	if err != nil {
		return nil, err
	}
	var findings []finding
	views := []*view{text.identity}
	if text.normalized != nil {
		views = append(views, text.normalized)
	}
	for _, v := range append(views, text.transformed...) {
		detected, err := s.detectors(v, false, language{}, false)
		if err != nil {
			return nil, err
		}
		if findings, err = appendBounded(findings, layered(detected, v)); err != nil {
			return nil, err
		}
	}
	// Candidats de la couche suivante : ensemble des candidats vus propre à ce texte (étendues de ce texte).
	var seen map[sourceRange]struct{}
	if layer < maxDecodeLayers {
		seen = map[sourceRange]struct{}{}
	}
	for _, v := range append([]*view{text.canonical}, text.transformed...) {
		fixedWindows, err := lineWrappedFixedViews(v, s.windows, s.views)
		if err != nil {
			return nil, err
		}
		for _, joined := range fixedWindows {
			detected, err := s.fixed(joined, false)
			if err != nil {
				return nil, err
			}
			if findings, err = appendBounded(findings, layered(detected, v)); err != nil {
				return nil, err
			}
		}
		if layer >= maxDecodeLayers {
			continue
		}
		nested, err := s.base64Layer(v, seen, layer+1)
		if err != nil {
			return nil, err
		}
		if findings, err = appendBounded(findings, layered(nested, v)); err != nil {
			return nil, err
		}
	}
	return findings, nil
}

// boundedScore suit boundedScore de Secret Guard (scores entiers : arrondi sans effet).
func boundedScore(score int) int { return max(0, min(100, score)) }

// levelForScore suit levelForScore de Secret Guard.
func levelForScore(score int) Level {
	switch {
	case score >= 75:
		return LevelCritical
	case score >= 50:
		return LevelHigh
	case score >= 25:
		return LevelMedium
	}
	return LevelLow
}

var encodingRanks = map[Encoding]int{
	EncodingPlain: 0, EncodingNormalized: 1, EncodingPercent: 2, EncodingJSONEscaped: 3, EncodingWhitespaceJoined: 4,
	EncodingBase64: 5,
}

func specificityRank(f finding) int {
	switch {
	case f.ruleID == ruleHighEntropy:
		return 2
	case len(f.ruleID) >= len(contextualRulePrefix) && f.ruleID[:len(contextualRulePrefix)] == contextualRulePrefix:
		return 1
	}
	return 0
}

// localeOrder compare deux identifiants de règle ([a-z0-9_], seule forme admise) comme String.prototype.localeCompare
// (classement racine d'ICU) : « _ », puis chiffres, puis lettres. Hors de cette forme, l'ordre n'est pas celui d'ICU.
func localeOrder(a, b string) int {
	weight := func(c byte) int {
		switch {
		case '0' <= c && c <= '9':
			return 100 + int(c-'0')
		case 'a' <= c && c <= 'z':
			return 200 + int(c-'a')
		case 'A' <= c && c <= 'Z':
			return 200 + int(c-'A')
		}
		return int(c)
	}
	for i := 0; i < len(a) && i < len(b); i++ {
		if wa, wb := weight(a[i]), weight(b[i]); wa != wb {
			return wa - wb
		}
	}
	if len(a) != len(b) {
		return len(a) - len(b)
	}
	for i := 0; i < len(a); i++ {
		if a[i] != b[i] {
			return int(b[i]) - int(a[i])
		}
	}
	return 0
}

// dedupeOverlaps suit dedupeOverlaps de Secret Guard ; les longueurs des étendues sont comparées en unités UTF-16 de
// la source, comme en JavaScript.
func dedupeOverlaps(content []byte, findings []finding) []finding {
	// Longueur de chaque étendue mesurée une fois (et non à chaque comparaison du tri).
	type measured struct {
		finding
		units int
	}
	ranked := make([]measured, len(findings))
	for i, f := range findings {
		ranked[i] = measured{f, utf16Units(content[f.start:f.end])}
	}
	sort.SliceStable(ranked, func(i, j int) bool {
		left, right := ranked[i], ranked[j]
		if d := specificityRank(left.finding) - specificityRank(right.finding); d != 0 {
			return d < 0
		}
		if left.score != right.score {
			return left.score > right.score
		}
		if left.units != right.units {
			return left.units > right.units
		}
		if d := encodingRanks[left.encoding] - encodingRanks[right.encoding]; d != 0 {
			return d < 0
		}
		return localeOrder(left.ruleID, right.ruleID) < 0
	})
	var kept []finding
	for _, m := range ranked {
		f := m.finding
		index := -1
		for k, existing := range kept {
			if existing.start < f.end && f.start < existing.end {
				index = k
				break
			}
		}
		if index < 0 {
			kept = append(kept, f)
			continue
		}
		kept[index].start = min(kept[index].start, f.start)
		kept[index].end = max(kept[index].end, f.end)
	}
	sort.SliceStable(kept, func(i, j int) bool {
		if kept[i].start != kept[j].start {
			return kept[i].start < kept[j].start
		}
		return kept[i].end < kept[j].end
	})
	return kept
}

// publicFindings rend les constats dans leur forme publique (score borné, niveau), sans les raisons internes ni la
// valeur ; avec key, chacun porte l'Empreinte locale de sa valeur. Avec key, un constat dont la valeur est vide
// (étendue hors de sa vue, ramenée à rien par view.slice) rend false : l'analyse est alors incomplète, jamais une
// Empreinte locale qui ne serait pas celle de la valeur détectée (fail-closed).
func publicFindings(findings []finding, key *FingerprintKey) ([]Finding, bool) {
	out := make([]Finding, 0, len(findings))
	for _, f := range findings {
		score := boundedScore(f.score)
		public := Finding{
			RuleID: f.ruleID, SecretType: f.secretType, Encoding: f.encoding, Score: score, Level: levelForScore(score),
			ByteStart: f.start, ByteEnd: f.end,
		}
		if key != nil {
			if len(f.value) == 0 {
				return nil, false
			}
			public.LocalFingerprint = localFingerprint(*key, f.value)
		}
		out = append(out, public)
	}
	return out, true
}
