package main

import (
	"fmt"
	"strings"
)

const (
	CipherAlphabet = "ABCDEFGHIJKLMNOP"
	AlphabetSize   = 16
)

type CipherKey struct {
	Permutation     []rune
	SubstitutionMap map[rune]rune
	ReverseMap      map[rune]rune
}

type PageAnalyzer struct {
	CharCounts map[rune]int
}

func NewPageAnalyzer() *PageAnalyzer {
	return &PageAnalyzer{
		CharCounts: make(map[rune]int),
	}
}

func (pa *PageAnalyzer) CountCharacters(text string) {
	pa.CharCounts = make(map[rune]int)
	upperText := strings.ToUpper(text)
	
	for _, char := range upperText {
		if strings.ContainsRune(CipherAlphabet, char) {
			pa.CharCounts[char]++
		}
	}
}

func (pa *PageAnalyzer) GetCharCount(char rune) int {
	return pa.CharCounts[char]
}

func (pa *PageAnalyzer) HasCompleteAlphabet() bool {
	for _, char := range CipherAlphabet {
		if pa.CharCounts[rune(char)] == 0 {
			return false
		}
	}
	return true
}

type KeyGenerator struct {
	Page1Analyzer *PageAnalyzer
	Page2Analyzer *PageAnalyzer
	NValues       map[rune]int
	EffectiveN    map[rune]int
}

func NewKeyGenerator() *KeyGenerator {
	return &KeyGenerator{
		Page1Analyzer: NewPageAnalyzer(),
		Page2Analyzer: NewPageAnalyzer(),
		NValues:       make(map[rune]int),
		EffectiveN:    make(map[rune]int),
	}
}

func (kg *KeyGenerator) GenerateKey(page1Text, page2Text string) (*CipherKey, error) {
	kg.Page1Analyzer.CountCharacters(page1Text)
	kg.Page2Analyzer.CountCharacters(page2Text)
	
	if !kg.Page1Analyzer.HasCompleteAlphabet() {
		return nil, fmt.Errorf("parameter page does not contain complete alphabet (A-P)")
	}
	
	if !kg.Page2Analyzer.HasCompleteAlphabet() {
		return nil, fmt.Errorf("key page does not contain complete alphabet (A-P)")
	}
	
	kg.calculateNValues()
	kg.calculateEffectiveN()
	
	permutation, err := kg.discoverPermutation(page2Text)
	if err != nil {
		return nil, err
	}
	
	return kg.createCipherKey(permutation), nil
}

func (kg *KeyGenerator) calculateNValues() {
	for _, char := range CipherAlphabet {
		count := kg.Page1Analyzer.GetCharCount(rune(char))
		if count < 2 {
			kg.NValues[rune(char)] = 1
		} else {
			kg.NValues[rune(char)] = count / 2
		}
	}
}

func (kg *KeyGenerator) calculateEffectiveN() {
	for _, char := range CipherAlphabet {
		charRune := rune(char)
		page2Count := kg.Page2Analyzer.GetCharCount(charRune)
		
		if page2Count > 0 {
			nValue := kg.NValues[charRune]
			effectiveN := nValue % page2Count
			
			if effectiveN == 0 {
				kg.EffectiveN[charRune] = page2Count
			} else {
				kg.EffectiveN[charRune] = effectiveN
			}
		}
	}
}

func (kg *KeyGenerator) discoverPermutation(page2Text string) ([]rune, error) {
	var permutation []rune
	counters := make(map[rune]int)
	undiscovered := make(map[rune]bool)
	
	for charRune := range kg.EffectiveN {
		counters[charRune] = 0
		undiscovered[charRune] = true
	}
	
	upperText := strings.ToUpper(page2Text)
	for _, char := range upperText {
		if strings.ContainsRune(CipherAlphabet, char) && undiscovered[char] {
			counters[char]++
			
			if counters[char] == kg.EffectiveN[char] {
				permutation = append(permutation, char)
				delete(undiscovered, char)
				
				if len(undiscovered) == 0 {
					break
				}
			}
		}
	}
	
	if len(permutation) == 0 {
		return nil, fmt.Errorf("no valid permutation discovered")
	}
	
	// If we don't have all 16 characters, pad with remaining characters in alphabetical order
	if len(permutation) < AlphabetSize {
		usedChars := make(map[rune]bool)
		for _, char := range permutation {
			usedChars[char] = true
		}
		
		// Add missing characters in order
		for _, char := range CipherAlphabet {
			if !usedChars[rune(char)] {
				permutation = append(permutation, rune(char))
				if len(permutation) >= AlphabetSize {
					break
				}
			}
		}
	}
	
	return permutation, nil
}

func (kg *KeyGenerator) createCipherKey(permutation []rune) *CipherKey {
	key := &CipherKey{
		Permutation:     permutation,
		SubstitutionMap: make(map[rune]rune),
		ReverseMap:      make(map[rune]rune),
	}
	
	for i, char := range permutation {
		if i < len(CipherAlphabet) {
			standardChar := rune(CipherAlphabet[i])
			key.SubstitutionMap[standardChar] = char
			key.ReverseMap[char] = standardChar
		}
	}
	
	return key
}

func GenerateKeyFromPages(parameterPage, keyPage string) (*CipherKey, error) {
	keyGen := NewKeyGenerator()
	return keyGen.GenerateKey(parameterPage, keyPage)
}

type Encoder struct {
	Key *CipherKey
}

func NewEncoder(key *CipherKey) *Encoder {
	return &Encoder{Key: key}
}

func (e *Encoder) EncodeText(plaintext string) (string, error) {
	binary := e.textToBinary(plaintext)
	customHex, err := e.binaryToCustomHex(binary)
	if err != nil {
		return "", err
	}
	ciphertext := e.applySubstitution(customHex, false)
	return ciphertext, nil
}

func (e *Encoder) DecodeText(ciphertext string) (string, error) {
	customHex := e.applySubstitution(ciphertext, true)
	binary, err := e.customHexToBinary(customHex)
	if err != nil {
		return "", err
	}
	plaintext := e.binaryToText(binary)
	return plaintext, nil
}

func (e *Encoder) textToBinary(text string) string {
	var binary strings.Builder
	// Convert string to UTF-8 bytes first to handle Unicode properly
	bytes := []byte(text)
	for _, b := range bytes {
		binary.WriteString(fmt.Sprintf("%08b", b))
	}
	return binary.String()
}

func (e *Encoder) binaryToText(binary string) string {
	var text strings.Builder
	
	for i := 0; i < len(binary); i += 8 {
		if i+8 <= len(binary) {
			chunk := binary[i : i+8]
			var value byte = 0
			
			for j, bit := range chunk {
				if bit == '1' {
					value |= 1 << (7 - j)
				}
			}
			
			text.WriteByte(value)
		}
	}
	
	return text.String()
}

func (e *Encoder) binaryToCustomHex(binary string) (string, error) {
	var customHex strings.Builder
	
	for len(binary)%4 != 0 {
		binary += "0"
	}
	
	for i := 0; i < len(binary); i += 4 {
		chunk := binary[i : i+4]
		value := 0
		
		for j, bit := range chunk {
			if bit == '1' {
				value |= 1 << (3 - j)
			}
		}
		
		if value >= 0 && value < 16 {
			customHex.WriteByte(CipherAlphabet[value])
		} else {
			return "", fmt.Errorf("invalid binary chunk: %s", chunk)
		}
	}
	
	return customHex.String(), nil
}

func (e *Encoder) customHexToBinary(customHex string) (string, error) {
	var binary strings.Builder
	
	for _, char := range strings.ToUpper(customHex) {
		index := strings.IndexRune(CipherAlphabet, char)
		if index == -1 {
			return "", fmt.Errorf("invalid custom hex character: %c", char)
		}
		
		binary.WriteString(fmt.Sprintf("%04b", index))
	}
	
	return binary.String(), nil
}

func (e *Encoder) applySubstitution(text string, reverse bool) string {
	var result strings.Builder
	
	for _, char := range strings.ToUpper(text) {
		if reverse {
			if mapped, exists := e.Key.ReverseMap[char]; exists {
				result.WriteRune(mapped)
			} else {
				result.WriteRune(char)
			}
		} else {
			if mapped, exists := e.Key.SubstitutionMap[char]; exists {
				result.WriteRune(mapped)
			} else {
				result.WriteRune(char)
			}
		}
	}
	
	return result.String()
}

func (key *CipherKey) Encrypt(plaintext string) string {
	encoder := NewEncoder(key)
	ciphertext, _ := encoder.EncodeText(plaintext)
	return ciphertext
}

func (key *CipherKey) Decrypt(ciphertext string) string {
	encoder := NewEncoder(key)
	plaintext, _ := encoder.DecodeText(ciphertext)
	return plaintext
}