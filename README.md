# 🐍 SuperSerpent: A Triple-Mode Cross-Platform Encryption Tool

![Build Status](https://github.com/pingwcy/SuperSerpent/actions/workflows/build.yml/badge.svg)
[![Coverity Scan](https://scan.coverity.com/projects/31700/badge.svg)](https://scan.coverity.com/projects/pingwcy-superserpent)

**SuperSerpent** is a cross-platform encryption tool supporting **three distinct encryption modes**:

1. 🔐 **File Encryption** – works on Linux & Windows (CBC-HMAC or GCM)
2. 🧊 **Transparent Filesystem Encryption** – Linux-only, FUSE-based (like gocryptfs)
3. 📦 **Encrypted Volumes** – VeraCrypt-compatible containers, with Linux-native mounting via `dm-crypt` or `FUSE`

> ✅ Open-source, educational, and experimental. Built with security and portability in mind.

---

## ✨ Features

- **📁 File Encryption** (Linux & Windows): Encrypt/decrypt individual files from the command line.
- **🔄 Filesystem Encryption** (Linux-only): A FUSE-based encrypted filesystem (like gocryptfs).
- **💽 Volume Container Support**:
  - Create VeraCrypt-compatible volumes on Linux and Windows
  - Mount volumes via `dm-crypt` or `FUSE` on Linux
  - Windows currently supports **only creation**; mounting requires the VeraCrypt software.

### 🔐 Cryptography Details

- **Algorithm**: Serpent-256
- **Modes of Operation**:
  - Volume Mode: `XTS` (VeraCrypt format)
  - Filesystem Mode: `CTR` *(⚠️ Known issue: counter reuse on modification)*
  - File Mode: `CBC-HMAC` (Encrypt-then-MAC) or `GCM`
- **Key Derivation**: `PBKDF2-HMAC-Whirlpool`
  - File mode: 10,000 iterations
  - Volume header: 500,000 iterations (VeraCrypt standard)

### ⚙️ Portability

- Zero runtime dependencies (uses only the standard C library)
- Fully statically linked `libfuse v2.9.9` included
  - Supports both `glibc (≥ 2.31)` and `musl`
  - Fully static binary for `musl`-based distros

---

## 📁 Project Layout

```
superserpent/
├── src/            Application code (CLI, file crypto, volumes, FUSE frontends)
├── crypto/         Crypto primitives (Serpent, Whirlpool, PBKDF2, RNG, modes)
├── vendor/         Third-party code (uthash, FUSE headers, static libfuse)
├── tests/          CLI smoke tests and FUSE stress tests
└── CMakeLists.txt
```

---

## 🧪 Platform Support

| Platform | File Encryption | Filesystem Encryption | Volume Encryption |
|----------|------------------|------------------------|--------------------|
| **Linux**    | ✅ Supported     | ✅ Supported (via FUSE) | ✅ Full support (via `dm-crypt` or `FUSE`) |
| **Windows**  | ✅ Supported     | 🚧 Planned *(via WinFsp or filter driver)* | 🚧 Create-only (mounting requires VeraCrypt) |

---

## 🛠️ Build Instructions

### Requirements

- **CMake** (≥ 3.15)
- **A C compiler** (e.g., `gcc`, `clang`, `MSVC`)

### Linux (glibc or musl)

```bash
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
```

CMake detects the system's C library: glibc builds are dynamically linked,
musl (e.g. Alpine) builds are fully static.

Build without FUSE support (file encryption + volume creation only):

```bash
cmake -B build -DENC_ONLY_MODE=ON
```

### Windows

```bash
cmake -B build -G "Ninja" -DCMAKE_BUILD_TYPE=Release
cmake --build build
```

FUSE-related components are excluded automatically.

The binary is written to `build/bin/superserpent(.exe)`.

---

## 🚀 Usage

```
superserpent <command> [options] [arguments]
```

### 🔐 File Encryption (Linux & Windows)

```bash
# Encrypt a text string to hex (CBC-HMAC or GCM)
superserpent encrypt-text --mode gcm --password "secret" "hello world"
superserpent decrypt-text --mode gcm --password "secret" "<hex from above>"

# Encrypt / decrypt files
superserpent encrypt-file --mode gcm --password "secret" -i plain.txt -o plain.txt.enc
superserpent decrypt-file --mode gcm --password "secret" -i plain.txt.enc -o plain.txt

# Whirlpool hashes
superserpent hash-text "hello"
superserpent hash-file -i somefile.bin
```

The password can also be read from stdin (`--password-stdin`) or entered
interactively with echo disabled (just omit `--password`).

### 💽 VeraCrypt-Compatible Volumes

```bash
# Create a 100 MiB container formatted as FAT
superserpent create-volume ~/vault.hc 100 --password "secret"

# Create an unformatted container with 4 KiB clusters
superserpent create-volume ~/vault.hc 100 --cluster-size 4 --no-format --password "secret"
```

Linux (root), mount via dm-crypt:

```bash
superserpent mount ~/vault.hc --password "secret"
mount /dev/mapper/slothcrypt /mnt/vault
# ... use it ...
umount /mnt/vault
superserpent unmount
```

Linux, experimental FUSE-based mount (single-file view, no root needed for FUSE):

```bash
superserpent mount-fuse ~/vault.hc --password "secret"
superserpent unmount-fuse
```

### 🔐 Transparent Filesystem Encryption (Linux Only)

```bash
superserpent fs-mount ~/secure ~/vault --password "secret"
```

Mounts a virtual encrypted filesystem: files written to `~/secure` are
transparently encrypted and stored in `~/vault`.

### 🧪 Self-Tests and Benchmarks

```bash
superserpent selftest     # crypto self-tests incl. volume header round-trip
superserpent benchmark    # PBKDF2 and Serpent throughput
```

---

## 📄 File Formats

| Mode | Layout |
|------|--------|
| CBC-HMAC (text/file) | `salt(16) ‖ iv(16) ‖ ciphertext ‖ hmac(64)` |
| GCM (text)           | `salt(16) ‖ nonce(12) ‖ tag(16) ‖ ciphertext` |
| GCM (file)           | `salt(16) ‖ (nonce(12) ‖ tag(16) ‖ chunk)…` (10 MiB chunks) |

Decryption always verifies the MAC/tag **before** writing any plaintext;
on failure the output file is removed.

---

## 🛣️ Roadmap

- Implement filesystem encryption on Windows (via WinFsp or filter driver)
- Add a GUI for this tool
- Explore Android support (It already works with ROOT in Termux)

## ⚠️ Disclaimer

This is an experimental project intended for educational use only.
Do not use for sensitive or production data without a thorough security audit.

## 📄 License

This project is licensed under the MIT License.

## 🙋 Contributing & Feedback

Contributions and suggestions are welcome!

- Open an Issue
- Submit a Pull Request
- Start a Discussion on GitHub
