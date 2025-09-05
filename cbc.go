package main

import (
	"crypto/rand"
	"errors"
	"strings"
)

const (
	DefaultBlockSize = 8 // 8 bytes per block
)

type CBCCipher struct {
	*CipherKey
	BlockSize int
}

func NewCBCCipher(key *CipherKey, blockSize int) *CBCCipher {
	if blockSize <= 0 {
		blockSize = DefaultBlockSize
	}
	return &CBCCipher{
		CipherKey: key,
		BlockSize: blockSize,
	}
}

func generateRandomIV(blockSize int) ([]byte, error) {
	iv := make([]byte, blockSize)
	_, err := rand.Read(iv)
	if err != nil {
		return nil, err
	}
	return iv, nil
}

func xorBytes(a, b []byte) []byte {
	minLen := len(a)
	if len(b) < minLen {
		minLen = len(b)
	}
	result := make([]byte, minLen)
	for i := 0; i < minLen; i++ {
		result[i] = a[i] ^ b[i]
	}
	return result
}

func padPKCS7(data []byte, blockSize int) []byte {
	padding := blockSize - (len(data) % blockSize)
	padBytes := make([]byte, padding)
	for i := range padBytes {
		padBytes[i] = byte(padding)
	}
	return append(data, padBytes...)
}

func unpadPKCS7(data []byte) ([]byte, error) {
	if len(data) == 0 {
		return nil, errors.New("cannot unpad empty data")
	}

	paddingLength := int(data[len(data)-1])
	if paddingLength > len(data) || paddingLength == 0 {
		return nil, errors.New("invalid padding")
	}

	for i := len(data) - paddingLength; i < len(data); i++ {
		if data[i] != byte(paddingLength) {
			return nil, errors.New("invalid padding")
		}
	}

	return data[:len(data)-paddingLength], nil
}

// Simplified CBC that works on bytes and applies minimal encoding
func (cbc *CBCCipher) EncryptCBC(plaintext string) (string, error) {
	// Convert to bytes and pad
	plaintextBytes := []byte(plaintext)
	paddedBytes := padPKCS7(plaintextBytes, cbc.BlockSize)
	
	// Generate IV
	iv, err := generateRandomIV(cbc.BlockSize)
	if err != nil {
		return "", err
	}
	
	// Prepare result with IV at start
	var result []byte
	result = append(result, iv...)
	
	// Simple CBC: XOR each block with previous ciphertext
	previousBlock := iv
	for i := 0; i < len(paddedBytes); i += cbc.BlockSize {
		block := paddedBytes[i : i+cbc.BlockSize]
		
		// XOR with previous block (IV for first block)
		cipherBlock := xorBytes(block, previousBlock)
		result = append(result, cipherBlock...)
		
		// Update for next iteration  
		previousBlock = cipherBlock
	}
	
	// Apply byte-level substitution to preserve binary structure for CBC
	substitutedResult := make([]byte, len(result))
	for i, b := range result {
		// Map each byte value (0-255) through a simple transformation
		// Use modulo to map to our 16-character alphabet and back to bytes
		charIndex := int(b) % 16
		mappedChar := cbc.CipherKey.SubstitutionMap[rune(CipherAlphabet[charIndex])]
		newCharIndex := strings.IndexRune(CipherAlphabet, mappedChar)
		substitutedResult[i] = byte((int(b) / 16 * 16) + newCharIndex)
	}
	return string(substitutedResult), nil
}

func (cbc *CBCCipher) DecryptCBC(ciphertext string) (string, error) {
	// Apply reverse byte-level substitution to preserve binary structure for CBC
	ciphertextBytes := []byte(ciphertext)
	substitutedResult := make([]byte, len(ciphertextBytes))
	for i, b := range ciphertextBytes {
		// Reverse the byte-level substitution
		charIndex := int(b) % 16
		originalChar := cbc.CipherKey.ReverseMap[rune(CipherAlphabet[charIndex])]
		originalCharIndex := strings.IndexRune(CipherAlphabet, originalChar)
		substitutedResult[i] = byte((int(b) / 16 * 16) + originalCharIndex)
	}
	decodedBytes := substitutedResult
	
	// Extract IV
	if len(decodedBytes) < cbc.BlockSize {
		return "", errors.New("ciphertext too short to contain IV")
	}
	
	iv := decodedBytes[:cbc.BlockSize]
	actualCiphertext := decodedBytes[cbc.BlockSize:]
	
	if len(actualCiphertext)%cbc.BlockSize != 0 {
		return "", errors.New("ciphertext length must be multiple of block size")
	}
	
	// Simple CBC decryption: XOR each block with previous ciphertext
	var result []byte
	previousBlock := iv
	
	for i := 0; i < len(actualCiphertext); i += cbc.BlockSize {
		cipherBlock := actualCiphertext[i : i+cbc.BlockSize]
		
		// XOR with previous block (IV for first block)
		plainBlock := xorBytes(cipherBlock, previousBlock)
		result = append(result, plainBlock...)
		
		// Update for next iteration
		previousBlock = cipherBlock
	}
	
	// Remove padding
	unpaddedResult, err := unpadPKCS7(result)
	if err != nil {
		return "", err
	}
	
	return string(unpaddedResult), nil
}