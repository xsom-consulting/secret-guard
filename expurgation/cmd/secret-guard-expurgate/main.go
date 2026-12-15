// SPDX-License-Identifier: BUSL-1.1

// Commande secret-guard-expurgate : expurge un texte en ligne de commande, localement, sans réseau. Chaque secret
// détecté est remplacé par un Substitut typé (expurgation.ExpurgateAndRescan) : seule la partie secrète est remplacée
// (mot de passe d'une URL, valeur d'une affectation), le reste du texte est gardé tel quel.
//
//	secret-guard-expurgate [--families all|credentials] [--language fr|en] [--short] [--content-language <id>] [fichier|-]
//	secret-guard-expurgate --jsonl [--families all|credentials] [--language fr|en] [--short]
//	secret-guard-expurgate version
//
// Programme du module expurgation (Business Source License 1.1, LICENSE de ce module) : à part de la commande
// secret-guard (Apache-2.0), qui n'embarque aucun code de l'expurgation.
package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"runtime/debug"

	"github.com/xsom-consulting/secret-guard/detect"
	"github.com/xsom-consulting/secret-guard/expurgation"
	"github.com/xsom-consulting/secret-guard/pack"
)

const usage = `Usage :
  secret-guard-expurgate [--families all|credentials] [--language fr|en] [--short] [--content-language <id>] [fichier|-]
  secret-guard-expurgate --jsonl [--families all|credentials] [--language fr|en] [--short]
  secret-guard-expurgate version

Expurge le fichier donné, ou l'entrée standard (sans fichier, ou « - ») : chaque secret détecté est remplacé par un
Substitut qui dit son type (« [secret masqué par xSOM n°1 : mot de passe, pas la vraie valeur] »), puis le texte
expurgé est analysé de nouveau. Seule la partie secrète est remplacée ; le reste du texte est gardé tel quel. La même
valeur reçoit le même numéro pendant toute l'exécution (tous les lots de --jsonl compris).

  --families all|credentials  règles appliquées : all (par défaut), toutes celles du Pack initial ; credentials, les
                              identifiants seulement (clés, jetons, mots de passe, URL à identifiants, clés privées,
                              entropie, codes à usage unique), sans les données personnelles ni les données à
                              contexte (IBAN, carte bancaire, SIRET, numéro de sécurité sociale, téléphone,
                              adresses…), qui restent alors dans le texte
  --language fr|en            langue des Substituts (fr par défaut)
  --short                     forme courte des Substituts (« XSOM_MASQUE_1 », préfixe public gardé)
  --content-language <id>     identifiant de langage du contenu (« typescript », « dotenv »…), comme scan --language
  --jsonl                     mode lots : une demande JSON par ligne de l'entrée standard, {"id": "…", "text": "…"}
                              (clés à la casse exacte, une fois chacune ; id facultatif, une chaîne recopiée telle
                              quelle, qui ne doit donc rien porter de secret ; contentLanguage facultatif), une
                              réponse JSON par demande sur la sortie standard, dans l'ordre (lignes vides ignorées :
                              apparier par id) : {"id", "failure": "none", "text": "<texte expurgé>",
                              "substitutions": [{"ruleId", "secretType", "byteStart", "byteEnd", "ordinal",
                              "replacement"}]} ; en échec, {"id", "failure": "incomplete|residual|ordinal_refused|
                              bad_request", "reason": "<issue de l'analyse>"} sans texte. Étendues en octets du texte
                              reçu. Jamais la valeur remplacée.

Codes de sortie, sans --jsonl : 0 rien à expurger (texte recopié) ; 1 au moins un Substitut posé ; 2 erreur ou échec de
l'expurgation (analyse incomplète, secret qui subsiste), et alors aucun texte sur la sortie standard.
Avec --jsonl : 0 toutes les lignes ont reçu leur réponse (l'issue de chacune est dans sa réponse) ; 2 erreur d'usage,
de lecture ou d'écriture, ou ligne de plus de 8 Mio. Une analyse incomplète ne vaut jamais « rien trouvé ».
L'expurgation réduit le risque, elle ne le supprime pas.
`

// Codes de sortie (ceux de secret-guard redact).
const (
	exitClean    = 0
	exitFindings = 1
	exitError    = 2
)

// maxLineBytes borne une ligne de demande : 1 Mio de texte dont chaque octet serait écrit « \uXXXX », et le reste de
// l'objet.
const maxLineBytes = 8 << 20

// credentialTypes : types de secret gardés par --families credentials : identifiants et codes à usage unique ; ni
// donnée personnelle (IBAN, carte et son cryptogramme, numéros d'identité), ni donnée à contexte (téléphone, adresse,
// adresse IP, ressource cloud).
var credentialTypes = map[pack.SecretType]bool{
	pack.SecretTypePrivateKey: true, pack.SecretTypeProviderToken: true, pack.SecretTypeAccessToken: true,
	pack.SecretTypeJWT: true, pack.SecretTypeDatabaseCredentials: true, pack.SecretTypeCloudCredential: true,
	pack.SecretTypePassword: true, pack.SecretTypeAPIKey: true, pack.SecretTypeGenericSecret: true,
	pack.SecretTypeHighEntropy: true, pack.SecretTypeOneTimeCode: true,
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, osFiles{}, rand.Reader))
}

// files ouvre le fichier nommé par l'utilisateur (couture de test).
type files interface {
	Open(name string) (io.ReadCloser, error)
}

type osFiles struct{}

func (osFiles) Open(name string) (io.ReadCloser, error) { return os.Open(name) }

func fail(stderr io.Writer, message string) int {
	_, _ = fmt.Fprintf(stderr, "secret-guard-expurgate : %s\n", message)
	return exitError
}

// session porte ce qui dure toute l'exécution : règles, clé d'Empreinte locale tirée au hasard (jamais écrite) et
// numéros des Substituts, un par Empreinte locale.
type session struct {
	rules   *detect.Rules
	key     detect.FingerprintKey
	options expurgation.Options
	numbers map[string]int
	next    int
}

// ordinal rend le numéro du constat : celui de son Empreinte locale si elle est déjà vue, sinon le suivant.
func (s *session) ordinal(f detect.Finding) (int, bool) {
	if f.LocalFingerprint == "" {
		return 0, false
	}
	if number, known := s.numbers[f.LocalFingerprint]; known {
		return number, true
	}
	if s.next > detect.MaxSubstituteOrdinal {
		return 0, false
	}
	number := s.next
	s.next++
	s.numbers[f.LocalFingerprint] = number
	return number, true
}

func (s *session) expurgate(content []byte, contentLanguage string) ([]byte, []expurgation.Substitution, detect.SanitizeResult) {
	options := s.options
	options.LanguageID = contentLanguage
	return expurgation.ExpurgateAndRescan(content, s.rules, &s.key, options, s.ordinal)
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer, opener files, random io.Reader) int {
	if len(args) == 1 && args[0] == "version" {
		_, _ = fmt.Fprintf(stdout, "secret-guard-expurgate %s\n", moduleVersion())
		return exitClean
	}
	flags := flag.NewFlagSet("secret-guard-expurgate", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	families := flags.String("families", "all", "")
	language := flags.String("language", "fr", "")
	short := flags.Bool("short", false, "")
	contentLanguage := flags.String("content-language", "", "")
	lines := flags.Bool("jsonl", false, "")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			_, _ = io.WriteString(stdout, usage)
			return exitClean
		}
		_, _ = io.WriteString(stderr, usage)
		return exitError
	}
	if flags.NArg() > 1 || (*lines && (flags.NArg() == 1 || *contentLanguage != "")) {
		_, _ = io.WriteString(stderr, usage)
		return exitError
	}
	substituteLanguage := detect.SubstituteLanguage(*language)
	if *language == "" || !substituteLanguage.Valid() {
		return fail(stderr, "--language : fr ou en attendu")
	}
	rules, problem := loadRules(*families)
	if problem != "" {
		return fail(stderr, problem)
	}
	raw := make([]byte, detect.FingerprintKeyBytes)
	defer clear(raw)
	if _, err := io.ReadFull(random, raw); err != nil {
		return fail(stderr, "clé d'Empreinte locale : tirage impossible")
	}
	key, err := detect.NewFingerprintKey(raw)
	if err != nil {
		return fail(stderr, "clé d'Empreinte locale : tirage impossible")
	}
	s := &session{
		rules: rules, key: key, numbers: map[string]int{}, next: detect.MinSubstituteOrdinal,
		options: expurgation.Options{SubstituteLanguage: substituteLanguage, SubstituteShort: *short},
	}
	defer s.key.Wipe()
	if *lines {
		return batch(s, stdin, stdout, stderr)
	}
	return single(s, flags.Arg(0), *contentLanguage, stdin, stdout, stderr, opener)
}

// loadRules charge le Pack initial embarqué, réduit aux familles demandées.
func loadRules(families string) (*detect.Rules, string) {
	p, err := pack.Initial()
	if err != nil {
		return nil, err.Error()
	}
	switch families {
	case "all":
	case "credentials":
		kept := p.Rules[:0]
		for _, rule := range p.Rules {
			if credentialTypes[rule.SecretType] {
				kept = append(kept, rule)
			}
		}
		p.Rules = kept
	default:
		return nil, "--families : all ou credentials attendu"
	}
	rules, err := detect.LoadRules(p)
	if err != nil {
		return nil, err.Error()
	}
	return rules, ""
}

// single expurge un fichier ou l'entrée standard et écrit le texte expurgé.
func single(s *session, name, contentLanguage string, stdin io.Reader, stdout, stderr io.Writer, opener files) int {
	input := stdin
	if name != "" && name != "-" {
		file, err := opener.Open(name)
		if err != nil {
			return fail(stderr, "fichier à expurger : "+fileProblem(err))
		}
		defer func() { _ = file.Close() }()
		input = file
	}
	// Au plus MaxInputBytes + 1 octets : au-delà de la limite, le moteur refuse sans rien analyser.
	content, err := io.ReadAll(io.LimitReader(input, detect.MaxInputBytes+1))
	defer clear(content)
	if err != nil {
		return fail(stderr, "lecture impossible")
	}
	text, substitutions, result := s.expurgate(content, contentLanguage)
	defer clear(text)
	if result.Failure != detect.SanitizeNone {
		return fail(stderr, "expurgation impossible : "+failureText(result)+" ; aucun texte écrit")
	}
	if _, err := stdout.Write(text); err != nil {
		return exitError
	}
	if len(substitutions) == 0 {
		return exitClean
	}
	return exitFindings
}

// failureText nomme l'échec d'une expurgation, sans rien du texte.
func failureText(result detect.SanitizeResult) string {
	switch result.Failure {
	case detect.SanitizeResidual:
		return "un secret subsiste après expurgation (residual)"
	case expurgation.SanitizeOrdinal:
		return "numéro de Substitut refusé (ordinal_refused)"
	}
	return "analyse incomplète (" + reasonOf(result) + ")"
}

// reasonOf rend l'issue de l'analyse qui a fait échouer l'expurgation (scan_limit, scan_error…) ; vide sinon.
func reasonOf(result detect.SanitizeResult) string {
	if result.Initial.Failure != detect.FailureNone {
		return string(result.Initial.Failure)
	}
	if result.Final.Failure != detect.FailureNone {
		return string(result.Final.Failure)
	}
	return ""
}

func fileProblem(err error) string {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "fichier introuvable"
	case errors.Is(err, fs.ErrPermission):
		return "accès refusé"
	}
	return "ouverture impossible"
}

// demand est une ligne de demande du mode lots. ID est recopié tel quel dans la réponse.
type demand struct {
	ID              *string `json:"id"`
	Text            *string `json:"text"`
	ContentLanguage string  `json:"contentLanguage"`
}

// substitution est un Substitut posé, dans la forme JSON du mode lots. Jamais la valeur remplacée.
type substitution struct {
	RuleID      string `json:"ruleId"`
	SecretType  string `json:"secretType"`
	ByteStart   int    `json:"byteStart"`
	ByteEnd     int    `json:"byteEnd"`
	Ordinal     int    `json:"ordinal"`
	Replacement string `json:"replacement"`
}

// answer est une ligne de réponse du mode lots : texte et Substituts pour l'issue none seulement.
type answer struct {
	ID            *string        `json:"id,omitempty"`
	Failure       string         `json:"failure"`
	Reason        string         `json:"reason,omitempty"`
	Text          *string        `json:"text,omitempty"`
	Substitutions []substitution `json:"substitutions,omitempty"`
}

// batch lit une demande par ligne et écrit une réponse par ligne, dans l'ordre. Une ligne illisible reçoit l'issue
// bad_request et n'arrête pas le lot ; une ligne vide ou de blancs est ignorée, sans réponse : l'appelant apparie les
// réponses par id.
//
// Effacement : chaque ligne lue et chaque texte expurgé sont effacés après la réponse, mais des copies du texte
// restent hors de portée (tampon de bufio.Reader, chaîne Go de la demande décodée, tampons internes de encoding/json)
// jusqu'au ramasse-miettes : l'effacement réduit la durée de vie des copies, il ne la borne pas.
func batch(s *session, stdin io.Reader, stdout, stderr io.Writer) int {
	reader := bufio.NewReaderSize(stdin, 1<<16)
	writer := bufio.NewWriterSize(stdout, 1<<16)
	encoder := json.NewEncoder(writer)
	encoder.SetEscapeHTML(false)
	for {
		line, tooLong, err := readLine(reader)
		if tooLong {
			clear(line)
			_ = writer.Flush()
			return fail(stderr, "ligne de plus de 8 Mio")
		}
		if err != nil && err != io.EOF {
			clear(line)
			_ = writer.Flush()
			return fail(stderr, "lecture impossible")
		}
		if len(trimSpace(line)) > 0 {
			reply := s.answer(line)
			writeErr := encoder.Encode(reply)
			clear(line)
			// Réponse écrite à chaque ligne : l'appelant peut lire la réponse avant d'envoyer la demande suivante.
			if writeErr == nil {
				writeErr = writer.Flush()
			}
			if writeErr != nil {
				return exitError
			}
		}
		if err == io.EOF {
			return exitClean
		}
	}
}

// readLine lit une ligne (sans sa fin de ligne), bornée à maxLineBytes ; tooLong : la borne est dépassée.
func readLine(reader *bufio.Reader) (line []byte, tooLong bool, err error) {
	for {
		chunk, isPrefix, readErr := reader.ReadLine()
		line = append(line, chunk...)
		if len(line) > maxLineBytes {
			return line, true, nil
		}
		if readErr != nil || !isPrefix {
			return line, false, readErr
		}
	}
}

func trimSpace(line []byte) []byte { return bytes.TrimLeft(line, " \t\r") }

// demandKeys : clés admises d'une demande, à la casse près (le décodeur JSON de Go, lui, ignore la casse).
var demandKeys = map[string]bool{"id": true, "text": true, "contentLanguage": true}

// strictKeys dit si line est un seul objet JSON dont chaque clé est dans demandKeys, écrite à la casse près et une
// seule fois (le décodeur de Go garderait la dernière d'un doublon).
func strictKeys(line []byte) bool {
	var fields map[string]json.RawMessage
	decoder := json.NewDecoder(bytes.NewReader(line))
	if decoder.Decode(&fields) != nil || fields == nil {
		return false
	}
	if _, err := decoder.Token(); err != io.EOF {
		return false
	}
	tokens := json.NewDecoder(bytes.NewReader(line))
	if _, err := tokens.Token(); err != nil {
		return false
	}
	seen := map[string]bool{}
	for tokens.More() {
		key, err := tokens.Token()
		name, ok := key.(string)
		if err != nil || !ok || !demandKeys[name] || seen[name] {
			return false
		}
		seen[name] = true
		var skip json.RawMessage
		if tokens.Decode(&skip) != nil {
			return false
		}
	}
	return true
}

// answer expurge le texte d'une demande.
func (s *session) answer(line []byte) answer {
	var d demand
	decoder := json.NewDecoder(bytes.NewReader(line))
	decoder.DisallowUnknownFields()
	if !strictKeys(line) || decoder.Decode(&d) != nil || d.Text == nil {
		// L'id n'est recopié que d'une demande lisible : jamais celui d'une demande refusée.
		return answer{Failure: "bad_request"}
	}
	content := []byte(*d.Text)
	defer clear(content)
	text, substitutions, result := s.expurgate(content, d.ContentLanguage)
	defer clear(text)
	if result.Failure != detect.SanitizeNone {
		return answer{ID: d.ID, Failure: string(result.Failure), Reason: reasonOf(result)}
	}
	expurgated := string(text)
	reply := answer{ID: d.ID, Failure: string(detect.SanitizeNone), Text: &expurgated}
	for _, sub := range substitutions {
		reply.Substitutions = append(reply.Substitutions, substitution{
			RuleID: sub.RuleID, SecretType: sub.SecretType, ByteStart: sub.ByteStart, ByteEnd: sub.ByteEnd,
			Ordinal: sub.Ordinal, Replacement: sub.Replacement,
		})
	}
	return reply
}

// moduleVersion rend la version du module expurgation relevée à la construction ((devel) depuis une copie de travail).
func moduleVersion() string {
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" {
		return info.Main.Version
	}
	return "(devel)"
}
