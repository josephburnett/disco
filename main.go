package main

import (
	"flag"
	"fmt"
	"io/ioutil"
	"os"
)

func main() {
	// Define flags
	var (
		paramFile  = flag.String("param", "", "Parameter file used to generate cipher parameters")
		keyFile    = flag.String("key", "", "Key file used to generate cipher key ordering")
		inputFile  = flag.String("input", "", "Input file")
		outputFile = flag.String("output", "", "Output file")
		cbcMode    = flag.Bool("cbc", false, "Use CBC mode (handles binary data)")
		help       = flag.Bool("help", false, "Show help message")
	)

	flag.Usage = printUsage
	flag.Parse()

	if *help {
		printUsage()
		return
	}

	// Get command from remaining args
	args := flag.Args()
	if len(args) == 0 {
		fmt.Println("Error: No command specified")
		printUsage()
		os.Exit(1)
	}

	command := args[0]

	switch command {
	case "encrypt":
		if *paramFile == "" || *keyFile == "" || *inputFile == "" || *outputFile == "" {
			fmt.Println("Error: encrypt requires -param, -key, -input, and -output flags")
			os.Exit(1)
		}
		if *cbcMode {
			encryptCBC(*paramFile, *keyFile, *inputFile, *outputFile)
		} else {
			encrypt(*paramFile, *keyFile, *inputFile, *outputFile)
		}
	case "decrypt":
		if *paramFile == "" || *keyFile == "" || *inputFile == "" || *outputFile == "" {
			fmt.Println("Error: decrypt requires -param, -key, -input, and -output flags")
			os.Exit(1)
		}
		if *cbcMode {
			decryptCBC(*paramFile, *keyFile, *inputFile, *outputFile)
		} else {
			decrypt(*paramFile, *keyFile, *inputFile, *outputFile)
		}
	case "keygen":
		if *paramFile == "" || *keyFile == "" {
			fmt.Println("Error: keygen requires -param and -key flags")
			os.Exit(1)
		}
		generateKey(*paramFile, *keyFile)
	default:
		fmt.Printf("Unknown command: %s\n", command)
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Println("Disco Cipher - Cross-Page Entropy Cipher Implementation")
	fmt.Println("")
	fmt.Println("Usage:")
	fmt.Println("  disco-cipher [flags] <command>")
	fmt.Println("")
	fmt.Println("Commands:")
	fmt.Println("  encrypt  - Encrypt text using cipher key")
	fmt.Println("  decrypt  - Decrypt text using cipher key")
	fmt.Println("  keygen   - Generate and display cipher key")
	fmt.Println("")
	fmt.Println("Flags:")
	fmt.Println("  -param string    Parameter file (required)")
	fmt.Println("  -key string      Key file (required)")
	fmt.Println("  -input string    Input file (required for encrypt/decrypt)")
	fmt.Println("  -output string   Output file (required for encrypt/decrypt)")
	fmt.Println("  -cbc             Use CBC mode for binary data")
	fmt.Println("  -help            Show this help message")
	fmt.Println("")
	fmt.Println("Examples:")
	fmt.Println("  disco-cipher -param param.txt -key key.txt keygen")
	fmt.Println("  disco-cipher -param param.txt -key key.txt -input msg.txt -output encrypted.txt encrypt")
	fmt.Println("  disco-cipher -param param.txt -key key.txt -input msg.txt -output encrypted.txt -cbc encrypt")
}

func readFile(filename string) (string, error) {
	content, err := ioutil.ReadFile(filename)
	if err != nil {
		return "", fmt.Errorf("error reading file %s: %v", filename, err)
	}
	return string(content), nil
}

func writeFile(filename, content string) error {
	err := ioutil.WriteFile(filename, []byte(content), 0644)
	if err != nil {
		return fmt.Errorf("error writing file %s: %v", filename, err)
	}
	return nil
}

func generateKey(paramFile, keyFile string) {
	paramContent, err := readFile(paramFile)
	if err != nil {
		fmt.Printf("Error: %v\n", err)
		os.Exit(1)
	}

	keyContent, err := readFile(keyFile)
	if err != nil {
		fmt.Printf("Error: %v\n", err)
		os.Exit(1)
	}

	cipherKey, err := GenerateKeyFromPages(paramContent, keyContent)
	if err != nil {
		fmt.Printf("Error generating key: %v\n", err)
		os.Exit(1)
	}

	fmt.Println("Generated Cipher Key:")
	fmt.Printf("Permutation: %s\n", string(cipherKey.Permutation))
	fmt.Println("Substitution Map:")
	for i, standardChar := range CipherAlphabet {
		cipherChar := cipherKey.Permutation[i]
		fmt.Printf("  %c -> %c\n", standardChar, cipherChar)
	}
}

func encrypt(paramFile, keyFile, inputFile, outputFile string) {
	paramContent, err := readFile(paramFile)
	if err != nil {
		fmt.Printf("Error: %v\n", err)
		os.Exit(1)
	}

	keyContent, err := readFile(keyFile)
	if err != nil {
		fmt.Printf("Error: %v\n", err)
		os.Exit(1)
	}

	inputContent, err := readFile(inputFile)
	if err != nil {
		fmt.Printf("Error: %v\n", err)
		os.Exit(1)
	}

	cipherKey, err := GenerateKeyFromPages(paramContent, keyContent)
	if err != nil {
		fmt.Printf("Error generating key: %v\n", err)
		os.Exit(1)
	}

	encrypted := cipherKey.Encrypt(inputContent)

	err = writeFile(outputFile, encrypted)
	if err != nil {
		fmt.Printf("Error: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("Successfully encrypted %s -> %s\n", inputFile, outputFile)
}

func decrypt(paramFile, keyFile, inputFile, outputFile string) {
	paramContent, err := readFile(paramFile)
	if err != nil {
		fmt.Printf("Error: %v\n", err)
		os.Exit(1)
	}

	keyContent, err := readFile(keyFile)
	if err != nil {
		fmt.Printf("Error: %v\n", err)
		os.Exit(1)
	}

	inputContent, err := readFile(inputFile)
	if err != nil {
		fmt.Printf("Error: %v\n", err)
		os.Exit(1)
	}

	cipherKey, err := GenerateKeyFromPages(paramContent, keyContent)
	if err != nil {
		fmt.Printf("Error generating key: %v\n", err)
		os.Exit(1)
	}

	decrypted := cipherKey.Decrypt(inputContent)

	err = writeFile(outputFile, decrypted)
	if err != nil {
		fmt.Printf("Error: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("Successfully decrypted %s -> %s\n", inputFile, outputFile)
}

func encryptCBC(paramFile, keyFile, inputFile, outputFile string) {
	paramContent, err := readFile(paramFile)
	if err != nil {
		fmt.Printf("Error: %v\n", err)
		os.Exit(1)
	}

	keyContent, err := readFile(keyFile)
	if err != nil {
		fmt.Printf("Error: %v\n", err)
		os.Exit(1)
	}

	inputContent, err := readFile(inputFile)
	if err != nil {
		fmt.Printf("Error: %v\n", err)
		os.Exit(1)
	}

	cipherKey, err := GenerateKeyFromPages(paramContent, keyContent)
	if err != nil {
		fmt.Printf("Error generating key: %v\n", err)
		os.Exit(1)
	}

	cbcCipher := NewCBCCipher(cipherKey, DefaultBlockSize)
	encrypted, err := cbcCipher.EncryptCBC(inputContent)
	if err != nil {
		fmt.Printf("Error encrypting: %v\n", err)
		os.Exit(1)
	}

	err = writeFile(outputFile, encrypted)
	if err != nil {
		fmt.Printf("Error: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("Successfully encrypted %s -> %s\n", inputFile, outputFile)
}

func decryptCBC(paramFile, keyFile, inputFile, outputFile string) {
	paramContent, err := readFile(paramFile)
	if err != nil {
		fmt.Printf("Error: %v\n", err)
		os.Exit(1)
	}

	keyContent, err := readFile(keyFile)
	if err != nil {
		fmt.Printf("Error: %v\n", err)
		os.Exit(1)
	}

	inputContent, err := readFile(inputFile)
	if err != nil {
		fmt.Printf("Error: %v\n", err)
		os.Exit(1)
	}

	cipherKey, err := GenerateKeyFromPages(paramContent, keyContent)
	if err != nil {
		fmt.Printf("Error generating key: %v\n", err)
		os.Exit(1)
	}

	cbcCipher := NewCBCCipher(cipherKey, DefaultBlockSize)
	decrypted, err := cbcCipher.DecryptCBC(inputContent)
	if err != nil {
		fmt.Printf("Error decrypting: %v\n", err)
		os.Exit(1)
	}

	err = writeFile(outputFile, decrypted)
	if err != nil {
		fmt.Printf("Error: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("Successfully decrypted %s -> %s\n", inputFile, outputFile)
}
