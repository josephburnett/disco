package main

import (
	"crypto/rand"
	"errors"
	"strings"
)

const (
	DefaultBlockSize = 8 // 8 characters per block
)

// CBCCipher implements Cipher Block Chaining mode
type CBCCipher struct {
	*CipherKey
	BlockSize int
}

// NewCBCCipher creates a new CBC cipher with the given key and block size
func NewCBCCipher(key *CipherKey, blockSize int) *CBCCipher {
	if blockSize <= 0 {
		blockSize = DefaultBlockSize
	}
	return &CBCCipher{
		CipherKey: key,
		BlockSize: blockSize,
	}
}

// encodeToAlphabet converts any byte data to our A-P alphabet (base16 style)
func encodeToAlphabet(data []byte) string {
	var result strings.Builder
	for _, b := range data {
		// Each byte becomes two characters: high nibble and low nibble
		highNibble := (b >> 4) & 0x0F
		lowNibble := b & 0x0F
		result.WriteRune(rune(CipherAlphabet[highNibble]))
		result.WriteRune(rune(CipherAlphabet[lowNibble]))
	}
	return result.String()
}

// decodeFromAlphabet converts our A-P alphabet back to byte data
func decodeFromAlphabet(encoded string) ([]byte, error) {
	if len(encoded)%2 != 0 {
		return nil, errors.New("encoded string must have even length")
	}

	var result []byte
	for i := 0; i < len(encoded); i += 2 {
		highChar := rune(encoded[i])
		lowChar := rune(encoded[i+1])

		highNibble := strings.IndexRune(CipherAlphabet, highChar)
		lowNibble := strings.IndexRune(CipherAlphabet, lowChar)

		if highNibble == -1 || lowNibble == -1 {
			return nil, errors.New("invalid character in encoded string")
		}

		b := byte(highNibble<<4 | lowNibble)
		result = append(result, b)
	}
	return result, nil
}

// generateRandomIV creates a random initialization vector
func generateRandomIV(blockSize int) ([]byte, error) {
	iv := make([]byte, blockSize)
	_, err := rand.Read(iv)
	if err != nil {
		return nil, err
	}
	return iv, nil
}

// xorBytes performs XOR operation on two byte slices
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

// padPKCS7 adds PKCS#7 padding to data
func padPKCS7(data []byte, blockSize int) []byte {
	padding := blockSize - (len(data) % blockSize)
	padBytes := make([]byte, padding)
	for i := range padBytes {
		padBytes[i] = byte(padding)
	}
	return append(data, padBytes...)
}

// unpadPKCS7 removes PKCS#7 padding from data
func unpadPKCS7(data []byte) ([]byte, error) {
	if len(data) == 0 {
		return nil, errors.New("cannot unpad empty data")
	}

	paddingLength := int(data[len(data)-1])
	if paddingLength > len(data) || paddingLength == 0 {
		return nil, errors.New("invalid padding")
	}

	// Verify padding bytes
	for i := len(data) - paddingLength; i < len(data); i++ {
		if data[i] != byte(paddingLength) {
			return nil, errors.New("invalid padding")
		}
	}

	return data[:len(data)-paddingLength], nil
}

// EncryptCBC encrypts plaintext using CBC mode with embedded IV
func (cbc *CBCCipher) EncryptCBC(plaintext string) (string, error) {
	// Convert plaintext to bytes and encode to our alphabet
	plaintextBytes := []byte(plaintext)
	encoded := encodeToAlphabet(plaintextBytes)

	// Pad to block size
	paddedBytes := padPKCS7([]byte(encoded), cbc.BlockSize)

	// Generate random IV
	iv, err := generateRandomIV(cbc.BlockSize)
	if err != nil {
		return "", err
	}

	// Convert IV to alphabet encoding for consistency
	ivEncoded := encodeToAlphabet(iv)

	// Split into blocks
	var result strings.Builder

	// Prepend IV to result
	result.WriteString(ivEncoded)

	previousBlock := ivEncoded

	for i := 0; i < len(paddedBytes); i += cbc.BlockSize {
		// Get current block
		block := paddedBytes[i : i+cbc.BlockSize]

		// XOR with previous ciphertext block (or encoded IV for first block)
		xorBlock := xorBytes(block, []byte(previousBlock))

		// Convert to string and apply substitution cipher
		xorString := string(xorBlock)
		encryptedBlock := cbc.CipherKey.Encrypt(xorString)

		// Update previous block for chaining
		previousBlock = encryptedBlock
		result.WriteString(encryptedBlock)
	}

	return result.String(), nil
}

// DecryptCBC decrypts ciphertext using CBC mode with embedded IV
func (cbc *CBCCipher) DecryptCBC(ciphertext string) (string, error) {
	// IV is embedded in the first block (encoded as 2 * blockSize characters)
	ivSize := cbc.BlockSize * 2 // Each byte becomes 2 characters in our encoding
	if len(ciphertext) < ivSize {
		return "", errors.New("ciphertext too short to contain IV")
	}

	// Extract IV from the beginning of ciphertext
	ivEncoded := ciphertext[:ivSize]
	actualCiphertext := ciphertext[ivSize:]

	if len(actualCiphertext)%cbc.BlockSize != 0 {
		return "", errors.New("ciphertext length must be multiple of block size")
	}

	var result []byte
	previousBlock := ivEncoded

	// Process each block
	for i := 0; i < len(actualCiphertext); i += cbc.BlockSize {
		// Get current ciphertext block
		cipherBlock := actualCiphertext[i : i+cbc.BlockSize]

		// Apply reverse substitution cipher
		decryptedBlock := cbc.CipherKey.Decrypt(cipherBlock)

		// XOR with previous ciphertext block (or encoded IV for first block)
		xorBlock := xorBytes([]byte(decryptedBlock), []byte(previousBlock))

		// Update previous block for next iteration
		previousBlock = cipherBlock

		result = append(result, xorBlock...)
	}

	// Remove padding
	unpaddedResult, err := unpadPKCS7(result)
	if err != nil {
		return "", err
	}

	// Decode from our alphabet back to original bytes
	decodedBytes, err := decodeFromAlphabet(string(unpaddedResult))
	if err != nil {
		return "", err
	}

	return string(decodedBytes), nil
}
