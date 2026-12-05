// SPDX-License-Identifier: Apache-2.0

package detect

import "testing"

// TestHasSecretShape : mots ordinaires, identifiants et phrases sans la forme ; valeur à trois classes, suite tirée,
// suite de casse mêlée sans forme de nom et valeur à blancs dont un mot a la forme, avec.
func TestHasSecretShape(t *testing.T) {
	drawn := randomFrom(t, "abcdefghijklmnopqrstuvwxyz"+"ABCDEFGHIJKLMNOPQRSTUVWXYZ"+"0123456789", 24)
	for value, want := range map[string]bool{
		"":                              false,
		"post" + "gres":                 false,
		"struct {":                      false,
		"aucun constat":                 false,
		"getUser" + "Name":              false,
		"database" + "_name":            false,
		"configu" + "ration":            false,
		"correct horse battery staple":  false,
		"qwhzkrtplmvn":                  false, // 12 minuscules : un mot
		"Ma1son" + "-de-verre":          true,  // trois classes
		"abcdefghij" + "12":             true,  // lettres et deux chiffres
		"qWhZkRtPlMvN":                  true,  // casse mêlée sans forme de nom
		"qwhzkrtplmvnbxcdf":             true,  // plus de 15 lettres d'une seule casse
		drawn:                           true,
		"Basic " + drawn:                true,
		"ligne\n" + drawn + "\nfin":     true,
		"ti/Documents/PRO/02-COMPANIES": true,
		// Cas repris du Mod de xSOM Fleet (Story 40.5), qui faisait ce calcul avant la v0.16.0.
		"Tr0ub4dor" + "&3x":                           true,
		"Winter" + "Rain-2":                           true,
		"change" + "me123":                            true,
		"0123456789abcdef" + "fedcba9876543210":       true,
		"qwertzuiopasdfghjkl" + "yxcvbnmqaywsxedcrfv": true,
		"Tr0ub4dor" + " &3x":                          true,
		"Tr0ub4dor" + "\n&3x":                         true,
		"0":                                           false,
		"admin":                                       false,
		"Passw" + "0r":                                false, // 7 caractères
		"MotDe" + "Passe":                             false, // deux classes
		"PRODUCTION" + "_DATABASE":                    false, // deux classes, nom de constante
		"abcdefgh" + "1":                              false, // un seul chiffre
		"abcdef" + "12":                               false, // moins de 10 caractères
		"Winter" + " -2x":                             false,
		"voir le fichier de configuration":            false,
		"-----BEGIN" + " PRIVATE KEY-----":            false, // en-tête seul
		// Critère du palier 2, plus large que l'ancienne copie du Mod : une longue suite d'une seule casse, ou de
		// chiffres seuls, a la forme.
		"aaaaaaaaaaaaaaaaaaaaaaaa": true,
		"00000000000000000000":     true,
	} {
		if got := HasSecretShape([]byte(value)); got != want {
			t.Errorf("HasSecretShape(%q) = %v, attendu %v", value, got, want)
		}
	}
}
