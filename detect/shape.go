// SPDX-License-Identifier: Apache-2.0

package detect

import "strings"

// HasSecretShape dit si l'un des mots de la valeur (suites sans blanc au sens de JavaScript) a la forme retenue par le
// palier 2 pour une valeur lue dans du code (secretShaped) : au moins 8 unités UTF-16, et trois classes de caractères,
// ou des lettres avec deux chiffres sur 10 unités ou plus, ou une forte entropie, ou une longue suite de lettres et de
// chiffres qui n'est pas un nom. Une clé PEM sur plusieurs lignes ou un schéma d'authentification suivi de sa valeur
// gardent la forme de leur mot le plus singulier ; un mot courant, un identifiant de code, un nom à soulignés ou une
// phrase de mots ordinaires ne l'ont pas.
//
// Ce critère ne détecte rien. Il sert au produit qui embarque le moteur à juger si une valeur déjà reconnue par Scan
// est assez singulière pour être cherchée par égalité exacte dans d'autres textes, sans en abîmer les mots ordinaires.
func HasSecretShape(value []byte) bool {
	for _, word := range strings.FieldsFunc(string(value), isJSWhitespace) {
		if secretShaped(identityView([]byte(word)), 0, len(word)) {
			return true
		}
	}
	return false
}
