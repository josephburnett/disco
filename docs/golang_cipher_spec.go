// Cross-Page Entropy Cipher - Go Implementation Specification
// 16-character alphabet (A-P) cipher with binary data encoding

package main

import (
	"fmt"
	"strings"
)

// Constants for the 16-character cipher alphabet
const (
	CipherAlphabet = "ABCDEFGHIJKLMNOP" // 16 characters: A-P
	AlphabetSize   = 16
)

// CipherKey represents a generated substitution key
type CipherKey struct {
	Permutation    []rune            // The discovered letter order
	SubstitutionMap map[rune]rune     // Forward mapping: standard -> cipher
	ReverseMap     map[rune]rune     // Reverse mapping: cipher -> standard
}

// PageAnalyzer handles character counting and analysis
type PageAnalyzer struct {
	CharCounts map[rune]int
}

// NewPageAnalyzer creates a new page analyzer
func NewPageAnalyzer() *PageAnalyzer {
	return &PageAnalyzer{
		CharCounts: make(map[rune]int),
	}
}

// CountCharacters counts occurrences of cipher alphabet characters in text
func (pa *PageAnalyzer) CountCharacters(text string) {
	pa.CharCounts = make(map[rune]int)
	upperText := strings.ToUpper(text)
	
	for _, char := range upperText {
		if strings.ContainsRune(CipherAlphabet, char) {
			pa.CharCounts[char]++
		}
	}
}

// GetCharCount returns the count for a specific character
func (pa *PageAnalyzer) GetCharCount(char rune) int {
	return pa.CharCounts[char]
}

// KeyGenerator generates cipher keys using the cross-page entropy algorithm
type KeyGenerator struct {
	Page1Analyzer *PageAnalyzer
	Page2Analyzer *PageAnalyzer
	NValues       map[rune]int
	EffectiveN    map[rune]int
}

// NewKeyGenerator creates a new key generator
func NewKeyGenerator() *KeyGenerator {
	return &KeyGenerator{
		Page1Analyzer: NewPageAnalyzer(),
		Page2Analyzer: NewPageAnalyzer(),
		NValues:       make(map[rune]int),
		EffectiveN:    make(map[rune]int),
	}
}

// GenerateKey creates a cipher key from two text pages
func (kg *KeyGenerator) GenerateKey(page1Text, page2Text string) (*CipherKey, error) {
	// Step 1: Analyze both pages
	kg.Page1Analyzer.CountCharacters(page1Text)
	kg.Page2Analyzer.CountCharacters(page2Text)
	
	// Step 2: Calculate N-values from page 1
	kg.calculateNValues()
	
	// Step 3: Calculate effective N-values using page 2 counts
	kg.calculateEffectiveN()
	
	// Step 4: Discover permutation by reading through page 2
	permutation, err := kg.discoverPermutation(page2Text)
	if err != nil {
		return nil, err
	}
	
	// Step 5: Create cipher key with mappings
	return kg.createCipherKey(permutation), nil
}

// calculateNValues computes N-values from page 1 character counts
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

// calculateEffectiveN computes effective N-values using modulo operation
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

// discoverPermutation reads through page 2 to discover letter order
func (kg *KeyGenerator) discoverPermutation(page2Text string) ([]rune, error) {
	var permutation []rune
	counters := make(map[rune]int)
	undiscovered := make(map[rune]bool)
	
	// Initialize counters and undiscovered set
	for charRune := range kg.EffectiveN {
		counters[charRune] = 0
		undiscovered[charRune] = true
	}
	
	// Read through page 2 character by character
	upperText := strings.ToUpper(page2Text)
	for _, char := range upperText {
		if strings.ContainsRune(CipherAlphabet, char) && undiscovered[char] {
			counters[char]++
			
			if counters[char] == kg.EffectiveN[char] {
				permutation = append(permutation, char)
				delete(undiscovered, char)
				
				// Stop if all characters discovered
				if len(undiscovered) == 0 {
					break
				}
			}
		}
	}
	
	if len(permutation) == 0 {
		return nil, fmt.Errorf("no valid permutation discovered")
	}
	
	return permutation, nil
}

// createCipherKey creates a CipherKey with forward and reverse mappings
func (kg *KeyGenerator) createCipherKey(permutation []rune) *CipherKey {
	key := &CipherKey{
		Permutation:    permutation,
		SubstitutionMap: make(map[rune]rune),
		ReverseMap:     make(map[rune]rune),
	}
	
	// Create mappings between standard alphabet positions and discovered permutation
	for i, char := range permutation {
		if i < len(CipherAlphabet) {
			standardChar := rune(CipherAlphabet[i])
			key.SubstitutionMap[standardChar] = char
			key.ReverseMap[char] = standardChar
		}
	}
	
	return key
}

// Encoder handles encoding/decoding of plaintext using the cipher
type Encoder struct {
	Key *CipherKey
}

// NewEncoder creates a new encoder with the given cipher key
func NewEncoder(key *CipherKey) *Encoder {
	return &Encoder{Key: key}
}

// EncodeText encodes plaintext to ciphertext
func (e *Encoder) EncodeText(plaintext string) (string, error) {
	// Step 1: Convert text to binary
	binary := e.textToBinary(plaintext)
	
	// Step 2: Convert binary to custom hex (using A-P)
	customHex, err := e.binaryToCustomHex(binary)
	if err != nil {
		return "", err
	}
	
	// Step 3: Apply substitution cipher
	ciphertext := e.applySubstitution(customHex, false)
	
	return ciphertext, nil
}

// DecodeText decodes ciphertext to plaintext
func (e *Encoder) DecodeText(ciphertext string) (string, error) {
	// Step 1: Reverse substitution cipher
	customHex := e.applySubstitution(ciphertext, true)
	
	// Step 2: Convert custom hex to binary
	binary, err := e.customHexToBinary(customHex)
	if err != nil {
		return "", err
	}
	
	// Step 3: Convert binary to text
	plaintext := e.binaryToText(binary)
	
	return plaintext, nil
}

// textToBinary converts text to binary representation
func (e *Encoder) textToBinary(text string) string {
	var binary strings.Builder
	for _, char := range text {
		binary.WriteString(fmt.Sprintf("%08b", char))
	}
	return binary.String()
}

// binaryToText converts binary string back to text
func (e *Encoder) binaryToText(binary string) string {
	var text strings.Builder
	
	// Process 8-bit chunks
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

// binaryToCustomHex converts binary to custom hex using A-P alphabet
func (e *Encoder) binaryToCustomHex(binary string) (string, error) {
	var customHex strings.Builder
	
	// Pad binary to multiple of 4 if needed
	for len(binary)%4 != 0 {
		binary += "0"
	}
	
	// Convert 4-bit chunks to A-P characters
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

// customHexToBinary converts custom hex (A-P) back to binary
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

// applySubstitution applies or reverses the substitution cipher
func (e *Encoder) applySubstitution(text string, reverse bool) string {
	var result strings.Builder
	
	for _, char := range strings.ToUpper(text) {
		if reverse {
			if mapped, exists := e.Key.ReverseMap[char]; exists {
				result.WriteRune(mapped)
			} else {
				result.WriteRune(char) // Character not in cipher alphabet
			}
		} else {
			if mapped, exists := e.Key.SubstitutionMap[char]; exists {
				result.WriteRune(mapped)
			} else {
				result.WriteRune(char) // Character not in cipher alphabet
			}
		}
	}
	
	return result.String()
}

// Example usage and testing
func main() {
	// Example book pages
	page1 := `Call me Ishmael. Some years ago—never mind how long precisely—having 
	little or no money in my purse, and nothing particular to interest me on shore, 
	I thought I would sail about a little and see the watery part of the world.`
	
	page2 := `It was the best of times, it was the worst of times, it was the age of 
	wisdom, it was the age of foolishness, it was the epoch of belief, it was the 
	epoch of incredulity, it was the season of Light.`
	
	// Generate cipher key
	keyGen := NewKeyGenerator()
	key, err := keyGen.GenerateKey(page1, page2)
	if err != nil {
		fmt.Printf("Error generating key: %v\n", err)
		return
	}
	
	fmt.Printf("Generated permutation: %s\n", string(key.Permutation))
	
	// Create encoder
	encoder := NewEncoder(key)
	
	// Test encoding/decoding
	plaintext := "HELLO WORLD"
	fmt.Printf("Original: %s\n", plaintext)
	
	ciphertext, err := encoder.EncodeText(plaintext)
	if err != nil {
		fmt.Printf("Error encoding: %v\n", err)
		return
	}
	fmt.Printf("Encoded: %s\n", ciphertext)
	
	decoded, err := encoder.DecodeText(ciphertext)
	if err != nil {
		fmt.Printf("Error decoding: %v\n", err)
		return
	}
	fmt.Printf("Decoded: %s\n", decoded)
}

// Unit testing structure (for go test)
/*
func TestKeyGeneration(t *testing.T) {
	// Test key generation with known inputs
}

func TestEncoding(t *testing.T) {
	// Test encoding/decoding roundtrip
}

func TestCustomHex(t *testing.T) {
	// Test binary to custom hex conversion
}

func TestSubstitution(t *testing.T) {
	// Test substitution cipher application
}
*/