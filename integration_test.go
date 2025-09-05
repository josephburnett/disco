package main

import (
	"io/ioutil"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFileOperations(t *testing.T) {
	// Create temporary directory for test files
	tempDir, err := ioutil.TempDir("", "disco_cipher_test")
	if err != nil {
		t.Fatalf("Failed to create temp directory: %v", err)
	}
	defer os.RemoveAll(tempDir)

	// Create test files
	paramFile := filepath.Join(tempDir, "param.txt")
	keyFile := filepath.Join(tempDir, "key.txt")
	inputFile := filepath.Join(tempDir, "input.txt")

	// Test content with full alphabet
	paramContent := "ABCDEFGHIJKLMNOP - This is a parameter page with all required characters."
	keyContent := "PONMLKJIHGFEDCBA - This key page has characters in reverse frequency order for testing."
	inputContent := "HELLO WORLD! This is a test message with ABCDEFG characters."

	// Write test files
	if err := ioutil.WriteFile(paramFile, []byte(paramContent), 0644); err != nil {
		t.Fatalf("Failed to write param file: %v", err)
	}
	if err := ioutil.WriteFile(keyFile, []byte(keyContent), 0644); err != nil {
		t.Fatalf("Failed to write key file: %v", err)
	}
	if err := ioutil.WriteFile(inputFile, []byte(inputContent), 0644); err != nil {
		t.Fatalf("Failed to write input file: %v", err)
	}

	t.Run("ReadFile", func(t *testing.T) {
		content, err := readFile(paramFile)
		if err != nil {
			t.Errorf("readFile() error = %v", err)
		}
		if content != paramContent {
			t.Errorf("readFile() content = %q, want %q", content, paramContent)
		}
	})

	t.Run("WriteFile", func(t *testing.T) {
		testContent := "Test write content"
		testFile := filepath.Join(tempDir, "test_write.txt")

		err := writeFile(testFile, testContent)
		if err != nil {
			t.Errorf("writeFile() error = %v", err)
		}

		// Verify content was written correctly
		content, err := readFile(testFile)
		if err != nil {
			t.Errorf("Failed to read back written file: %v", err)
		}
		if content != testContent {
			t.Errorf("Written content = %q, want %q", content, testContent)
		}
	})

	t.Run("EncryptDecryptFiles", func(t *testing.T) {
		encryptedFile := filepath.Join(tempDir, "encrypted.txt")
		decryptedFile := filepath.Join(tempDir, "decrypted.txt")

		// Test encryption
		encrypt(paramFile, keyFile, inputFile, encryptedFile)

		// Verify encrypted file was created
		if _, err := os.Stat(encryptedFile); os.IsNotExist(err) {
			t.Errorf("Encrypted file was not created")
		}

		// Read encrypted content
		encryptedContent, err := readFile(encryptedFile)
		if err != nil {
			t.Errorf("Failed to read encrypted file: %v", err)
		}

		// Encrypted content should be different from original (for alphabet characters)
		if encryptedContent == strings.ToUpper(inputContent) {
			t.Errorf("Encrypted content is same as original")
		}

		// Test decryption
		decrypt(paramFile, keyFile, encryptedFile, decryptedFile)

		// Verify decrypted file was created
		if _, err := os.Stat(decryptedFile); os.IsNotExist(err) {
			t.Errorf("Decrypted file was not created")
		}

		// Read decrypted content
		decryptedContent, err := readFile(decryptedFile)
		if err != nil {
			t.Errorf("Failed to read decrypted file: %v", err)
		}

		// Decrypted content should match original (in uppercase)
		expectedDecrypted := strings.ToUpper(inputContent)
		if decryptedContent != expectedDecrypted {
			t.Errorf("Decrypted content = %q, want %q", decryptedContent, expectedDecrypted)
		}
	})

	t.Run("KeyGeneration", func(t *testing.T) {
		// This test captures stdout, but for simplicity we'll just ensure it doesn't crash
		defer func() {
			if r := recover(); r != nil {
				t.Errorf("generateKey() panicked: %v", r)
			}
		}()

		generateKey(paramFile, keyFile)
	})
}

func TestFileErrors(t *testing.T) {
	tests := []struct {
		name     string
		testFunc func() error
	}{
		{
			name: "ReadNonexistentFile",
			testFunc: func() error {
				_, err := readFile("/nonexistent/file.txt")
				return err
			},
		},
		{
			name: "WriteToInvalidPath",
			testFunc: func() error {
				return writeFile("/invalid/path/file.txt", "content")
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.testFunc()
			if err == nil {
				t.Errorf("Expected error, got nil")
			}
		})
	}
}

func TestIncompleteAlphabetFiles(t *testing.T) {
	tempDir, err := ioutil.TempDir("", "disco_cipher_incomplete_test")
	if err != nil {
		t.Fatalf("Failed to create temp directory: %v", err)
	}
	defer os.RemoveAll(tempDir)

	paramFile := filepath.Join(tempDir, "param.txt")
	keyFile := filepath.Join(tempDir, "key.txt")
	inputFile := filepath.Join(tempDir, "input.txt")

	// Create files with incomplete alphabets
	incompleteContent := "ABCDEFG - Missing some characters"
	completeContent := "ABCDEFGHIJKLMNOP - All characters present"
	inputContent := "TEST"

	tests := []struct {
		name         string
		paramContent string
		keyContent   string
		expectError  bool
	}{
		{
			name:         "IncompleteParamFile",
			paramContent: incompleteContent,
			keyContent:   completeContent,
			expectError:  true,
		},
		{
			name:         "IncompleteKeyFile",
			paramContent: completeContent,
			keyContent:   incompleteContent,
			expectError:  true,
		},
		{
			name:         "BothIncomplete",
			paramContent: incompleteContent,
			keyContent:   incompleteContent,
			expectError:  true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Write test files
			if err := ioutil.WriteFile(paramFile, []byte(tt.paramContent), 0644); err != nil {
				t.Fatalf("Failed to write param file: %v", err)
			}
			if err := ioutil.WriteFile(keyFile, []byte(tt.keyContent), 0644); err != nil {
				t.Fatalf("Failed to write key file: %v", err)
			}
			if err := ioutil.WriteFile(inputFile, []byte(inputContent), 0644); err != nil {
				t.Fatalf("Failed to write input file: %v", err)
			}

			// Test that key generation fails with incomplete alphabet
			_, err := GenerateKeyFromPages(tt.paramContent, tt.keyContent)
			if tt.expectError && err == nil {
				t.Errorf("Expected error for incomplete alphabet, got nil")
			}
			if !tt.expectError && err != nil {
				t.Errorf("Unexpected error: %v", err)
			}
		})
	}
}

func TestCBCFileOperations(t *testing.T) {
	// Create temporary directory for test files
	tempDir, err := ioutil.TempDir("", "disco_cipher_cbc_test")
	if err != nil {
		t.Fatalf("Failed to create temp directory: %v", err)
	}
	defer os.RemoveAll(tempDir)

	// Create test files
	paramFile := filepath.Join(tempDir, "param.txt")
	keyFile := filepath.Join(tempDir, "key.txt")
	inputFile := filepath.Join(tempDir, "input.txt")
	encryptedFile := filepath.Join(tempDir, "encrypted.txt")
	decryptedFile := filepath.Join(tempDir, "decrypted.txt")

	// Test content with full alphabet
	paramContent := "ABCDEFGHIJKLMNOP - This is a parameter page with all required characters."
	keyContent := "PONMLKJIHGFEDCBA - This key page has characters in reverse frequency order for testing."

	// Test various types of content
	testCases := []struct {
		name    string
		content string
	}{
		{
			name:    "text_with_unicode",
			content: "Hello World! 🌍 This includes Unicode: 你好世界",
		},
		{
			name:    "binary_data",
			content: string([]byte{0x00, 0x01, 0x02, 0x03, 0xFF, 0xFE, 0xFD, 0xFC}),
		},
		{
			name:    "long_text",
			content: strings.Repeat("This is a longer message that will span multiple blocks. ", 10),
		},
		{
			name:    "empty_file",
			content: "",
		},
	}

	// Write parameter and key files
	if err := ioutil.WriteFile(paramFile, []byte(paramContent), 0644); err != nil {
		t.Fatalf("Failed to write param file: %v", err)
	}
	if err := ioutil.WriteFile(keyFile, []byte(keyContent), 0644); err != nil {
		t.Fatalf("Failed to write key file: %v", err)
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			// Write input file
			if err := ioutil.WriteFile(inputFile, []byte(tc.content), 0644); err != nil {
				t.Fatalf("Failed to write input file: %v", err)
			}

			// Test CBC encryption
			encryptCBC(paramFile, keyFile, inputFile, encryptedFile)

			// Verify encrypted file was created
			if _, err := os.Stat(encryptedFile); os.IsNotExist(err) {
				t.Errorf("Encrypted file was not created")
			}

			// Read encrypted content
			encryptedContent, err := readFile(encryptedFile)
			if err != nil {
				t.Errorf("Failed to read encrypted file: %v", err)
			}

			// Encrypted content should be different from original (for non-empty content)
			if tc.content != "" && encryptedContent == tc.content {
				t.Errorf("Encrypted content is same as original")
			}

			// Test CBC decryption
			decryptCBC(paramFile, keyFile, encryptedFile, decryptedFile)

			// Verify decrypted file was created
			if _, err := os.Stat(decryptedFile); os.IsNotExist(err) {
				t.Errorf("Decrypted file was not created")
			}

			// Read decrypted content
			decryptedContent, err := readFile(decryptedFile)
			if err != nil {
				t.Errorf("Failed to read decrypted file: %v", err)
			}

			// Decrypted content should match original exactly
			if decryptedContent != tc.content {
				t.Errorf("CBC round-trip failed: original=%q, decrypted=%q", tc.content, decryptedContent)
			}

			// Clean up for next test
			os.Remove(inputFile)
			os.Remove(encryptedFile)
			os.Remove(decryptedFile)
		})
	}
}
