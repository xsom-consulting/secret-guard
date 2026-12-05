// SPDX-License-Identifier: Apache-2.0

// Identifiants publics d'objets d'un Fournisseur écartés de l'entropie : faux positif relevé sur un Poste réel (xSOM
// Fleet, 11 novembre 2026). Écart avec Secret Guard (UPSTREAM.md) : la suite de caractères de scanEntropy prend
// l'identifiant public d'un objet d'un Fournisseur (« apikey_01… »), qui n'est pas un secret. Les noms (identifiants
// de code, noms de fichiers, chemins) sont jugés par le score de mot (wordscore.go).

package detect

import (
	"bytes"
	"regexp"
)

// providerObjectID : identifiant public d'un objet chez Anthropic (clé d'API, espace de travail, utilisateur, message,
// lot de messages), « <préfixe>_01 » suivi de 20 à 24 caractères alphanumériques. C'est le nom de l'objet que montrent
// la console et l'API d'administration, jamais la clé, qui a son propre préfixe (« sk-ant-… », règle anthropic_key).
// Même forme que reToolUseIdentifier de l'origine.
var providerObjectID = regexp.MustCompile(`^(?:apikey|wrkspc|user|msg|msgbatch)_01[A-Za-z0-9]{20,24}$`)

// isProviderObjectID dit si value est l'identifiant public d'un objet d'un Fournisseur (providerObjectID), précédé
// d'une frontière (début, ou caractère hors de la suite d'entropie) : jamais la fin d'une suite de plus de 512
// caractères coupée par le motif.
func isProviderObjectID(text []byte, start int, value []byte) bool {
	if start > 0 && (isASCIIAlphanumeric(text[start-1]) || bytes.IndexByte([]byte(entropyRunBytes), text[start-1]) >= 0) {
		return false
	}
	return providerObjectID.Match(value)
}

// entropyRunBytes : caractères de la suite d'entropie (motif de high_entropy) hors lettres et chiffres.
const entropyRunBytes = "+/_-="
