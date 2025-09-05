package main

import (
	"io/ioutil"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFileOperations(t *testing.T) {
	// Create temporary directory
	tempDir, err := ioutil.TempDir("", "disco_cipher_test")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %s", err.Error())
	}
	defer os.RemoveAll(tempDir)

	t.Run("ReadFile", func(t *testing.T) {
		testFile := filepath.Join(tempDir, "test.txt")
		content := "Hello, World!"
		
		err := ioutil.WriteFile(testFile, []byte(content), 0644)
		if err != nil {
			t.Fatalf("Failed to write test file: %s", err.Error())
		}

		result, err := readFile(testFile)
		if err != nil {
			t.Errorf("readFile failed: %s", err.Error())
		}

		if result != content {
			t.Errorf("Expected '%s', got '%s'", content, result)
		}
	})

	t.Run("WriteFile", func(t *testing.T) {
		testFile := filepath.Join(tempDir, "output.txt")
		content := "Test content"

		err := writeFile(testFile, content)
		if err != nil {
			t.Errorf("writeFile failed: %s", err.Error())
		}

		result, err := ioutil.ReadFile(testFile)
		if err != nil {
			t.Fatalf("Failed to read written file: %s", err.Error())
		}

		if string(result) != content {
			t.Errorf("Expected '%s', got '%s'", content, string(result))
		}
	})

	t.Run("EncryptDecryptFiles", func(t *testing.T) {
		// Create test files
		paramFile := filepath.Join(tempDir, "param.txt")
		keyFile := filepath.Join(tempDir, "key.txt")
		inputFile := filepath.Join(tempDir, "input.txt")
		encryptedFile := filepath.Join(tempDir, "encrypted.txt")
		decryptedFile := filepath.Join(tempDir, "decrypted.txt")

		// Write test data
		paramContent := "ABCDEFGHIJKLMNOP - This parameter page contains all needed characters for proper cipher key generation"
		keyContent := "PONMLKJIHGFEDCBA - This key page provides all characters in different frequency order for testing"
		inputContent := "Hello, World! This is a test message for the Cross-Page Entropy Cipher."

		ioutil.WriteFile(paramFile, []byte(paramContent), 0644)
		ioutil.WriteFile(keyFile, []byte(keyContent), 0644)
		ioutil.WriteFile(inputFile, []byte(inputContent), 0644)

		// Generate cipher key
		key, err := GenerateKeyFromPages(paramContent, keyContent)
		if err != nil {
			t.Fatalf("Failed to generate key: %s", err.Error())
		}

		// Encrypt
		plaintext, err := readFile(inputFile)
		if err != nil {
			t.Fatalf("Failed to read input file: %s", err.Error())
		}

		ciphertext := key.Encrypt(plaintext)
		err = writeFile(encryptedFile, ciphertext)
		if err != nil {
			t.Fatalf("Failed to write encrypted file: %s", err.Error())
		}
		t.Logf("Successfully encrypted %s -> %s", inputFile, encryptedFile)

		// Decrypt
		encryptedContent, err := readFile(encryptedFile)
		if err != nil {
			t.Fatalf("Failed to read encrypted file: %s", err.Error())
		}

		decrypted := key.Decrypt(encryptedContent)
		err = writeFile(decryptedFile, decrypted)
		if err != nil {
			t.Fatalf("Failed to write decrypted file: %s", err.Error())
		}
		t.Logf("Successfully decrypted %s -> %s", encryptedFile, decryptedFile)

		// Verify
		if decrypted != inputContent {
			t.Errorf("Decryption failed: expected '%s', got '%s'", inputContent, decrypted)
		}
	})

	t.Run("KeyGeneration", func(t *testing.T) {
		paramContent := "ABCDEFGHIJKLMNOP - This parameter page contains all characters from A to P needed for cipher"
		keyContent := "PONMLKJIHGFEDCBA - This key page has the same characters but in reverse order for variety"

		key, err := GenerateKeyFromPages(paramContent, keyContent)
		if err != nil {
			t.Fatalf("Failed to generate key: %s", err.Error())
		}

		if len(key.Permutation) != AlphabetSize {
			t.Errorf("Expected permutation length %d, got %d", AlphabetSize, len(key.Permutation))
		}

		// Print key for debugging
		t.Logf("Generated Cipher Key:")
		t.Logf("Permutation: %s", string(key.Permutation))
		t.Logf("Substitution Map:")
		for _, char := range CipherAlphabet {
			mapped := key.SubstitutionMap[rune(char)]
			t.Logf("  %c -> %c", char, mapped)
		}
	})
}

func TestFileErrors(t *testing.T) {
	t.Run("ReadNonexistentFile", func(t *testing.T) {
		_, err := readFile("/nonexistent/file.txt")
		if err == nil {
			t.Error("Expected error when reading nonexistent file")
		}
	})

	t.Run("WriteToInvalidPath", func(t *testing.T) {
		err := writeFile("/invalid/path/file.txt", "content")
		if err == nil {
			t.Error("Expected error when writing to invalid path")
		}
	})
}

func TestIncompleteAlphabetFiles(t *testing.T) {
	tempDir, err := ioutil.TempDir("", "disco_cipher_test")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %s", err.Error())
	}
	defer os.RemoveAll(tempDir)

	t.Run("IncompleteParamFile", func(t *testing.T) {
		// Parameter file missing some characters (missing N, O, P)
		paramContent := "ABCDEFGHIJKLM missing characters"
		keyContent := "ABCDEFGHIJKLMNOP complete key page with all characters"

		_, err := GenerateKeyFromPages(paramContent, keyContent)
		if err == nil {
			t.Error("Expected error with incomplete parameter file")
			return
		}
		if !strings.Contains(err.Error(), "parameter page does not contain complete alphabet") {
			t.Errorf("Expected alphabet error, got: %s", err.Error())
		}
	})

	t.Run("IncompleteKeyFile", func(t *testing.T) {
		paramContent := "ABCDEFGHIJKLMNOP complete parameter page"
		keyContent := "ABCDEFGH incomplete key page"

		_, err := GenerateKeyFromPages(paramContent, keyContent)
		if err == nil {
			t.Error("Expected error with incomplete key file")
			return
		}
		if !strings.Contains(err.Error(), "key page does not contain complete alphabet") {
			t.Errorf("Expected alphabet error, got: %s", err.Error())
		}
	})

	t.Run("BothIncomplete", func(t *testing.T) {
		paramContent := "ABCDEFGH incomplete parameter page"
		keyContent := "IJKLMNOP incomplete key page"

		_, err := GenerateKeyFromPages(paramContent, keyContent)
		if err == nil {
			t.Error("Expected error with both files incomplete")
			return
		}
		if !strings.Contains(err.Error(), "parameter page does not contain complete alphabet") {
			t.Errorf("Expected parameter page error, got: %s", err.Error())
		}
	})
}

func TestCBCFileOperations(t *testing.T) {
	tempDir, err := ioutil.TempDir("", "disco_cipher_cbc_test")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %s", err.Error())
	}
	defer os.RemoveAll(tempDir)

	// Generate cipher key
	paramContent := "ABCDEFGHIJKLMNOP - Parameter page with all required characters"
	keyContent := "PONMLKJIHGFEDCBA - Key page with characters in different order"
	
	key, err := GenerateKeyFromPages(paramContent, keyContent)
	if err != nil {
		t.Fatalf("Failed to generate key: %s", err.Error())
	}

	cbc := NewCBCCipher(key, 8)

	tests := []struct {
		name    string
		content string
	}{
		{
			name:    "text with unicode",
			content: "Hello 世界! Testing CBC mode with Unicode characters 🎉",
		},
		{
			name:    "binary data",
			content: string([]byte{0x00, 0x01, 0x02, 0xFF, 0xFE, 0xFD, 0x7F}),
		},
		{
			name:    "long text",
			content: strings.Repeat("This is a longer test message for CBC mode encryption. ", 10),
		},
		{
			name:    "empty file",
			content: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			inputFile := filepath.Join(tempDir, "input.txt")
			encryptedFile := filepath.Join(tempDir, "encrypted.txt")
			decryptedFile := filepath.Join(tempDir, "decrypted.txt")

			// Write input
			err := ioutil.WriteFile(inputFile, []byte(tt.content), 0644)
			if err != nil {
				t.Fatalf("Failed to write input file: %s", err.Error())
			}

			// Encrypt
			ciphertext, err := cbc.EncryptCBC(tt.content)
			if err != nil {
				t.Fatalf("CBC encryption failed: %s", err.Error())
			}

			err = writeFile(encryptedFile, ciphertext)
			if err != nil {
				t.Fatalf("Failed to write encrypted file: %s", err.Error())
			}
			t.Logf("Successfully encrypted %s -> %s", inputFile, encryptedFile)

			// Decrypt
			decrypted, err := cbc.DecryptCBC(ciphertext)
			if err != nil {
				t.Fatalf("CBC decryption failed: %s", err.Error())
			}

			err = writeFile(decryptedFile, decrypted)
			if err != nil {
				t.Fatalf("Failed to write decrypted file: %s", err.Error())
			}
			t.Logf("Successfully decrypted %s -> %s", encryptedFile, decryptedFile)

			// Verify
			if decrypted != tt.content {
				t.Errorf("CBC round trip failed: expected length %d, got length %d", len(tt.content), len(decrypted))
				if len(tt.content) < 100 && len(decrypted) < 100 {
					t.Errorf("Expected '%s', got '%s'", tt.content, decrypted)
				}
			}
		})
	}
}