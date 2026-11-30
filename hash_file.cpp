// SHA-256 helper for scanner.py. With no arguments, read binary data from stdin.
// macOS: c++ -std=c++17 -O2 hash_file.cpp -o hash_file
// Linux: c++ -std=c++17 -O2 hash_file.cpp -o hash_file $(pkg-config --cflags --libs libcrypto)

#include <array>
#include <cstdio>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <stdexcept>

#if defined(__APPLE__)
#include <CommonCrypto/CommonDigest.h>
#else
#include <memory>
#include <openssl/evp.h>
#endif

#if defined(_WIN32)
#include <fcntl.h>
#include <io.h>
#endif

namespace {

class Sha256 {
public:
    Sha256() {
#if defined(__APPLE__)
        const bool ok = CC_SHA256_Init(&context_) == 1;
#else
        const bool ok = context_ &&
            EVP_DigestInit_ex(context_.get(), EVP_sha256(), nullptr) == 1;
#endif
        if (!ok) {
            throw std::runtime_error("could not initialize SHA-256");
        }
    }

    void update(const char* data, std::streamsize size) {
#if defined(__APPLE__)
        // Each call receives at most one 64 KiB chunk.
        const bool ok = CC_SHA256_Update(&context_, data, static_cast<CC_LONG>(size)) == 1;
#else
        const bool ok = EVP_DigestUpdate(context_.get(), data, static_cast<std::size_t>(size)) == 1;
#endif
        if (!ok) {
            throw std::runtime_error("could not update SHA-256");
        }
    }

    std::array<unsigned char, 32> finish() {
        std::array<unsigned char, 32> digest{};
#if defined(__APPLE__)
        const bool ok = CC_SHA256_Final(digest.data(), &context_) == 1;
#else
        unsigned int length = 0;
        const bool ok = EVP_DigestFinal_ex(context_.get(), digest.data(), &length) == 1
            && length == digest.size();
#endif
        if (!ok) {
            throw std::runtime_error("could not finalize SHA-256");
        }
        return digest;
    }

private:
#if defined(__APPLE__)
    CC_SHA256_CTX context_{};
#else
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> context_{
        EVP_MD_CTX_new(), EVP_MD_CTX_free
    };
#endif
};

void print_hash(std::istream& input) {
    Sha256 sha256;
    std::array<char, 64 * 1024> buffer;
    while (input.read(buffer.data(), buffer.size()) || input.gcount() > 0) {
        sha256.update(buffer.data(), input.gcount());
    }
    if (input.bad() || !input.eof()) {
        throw std::runtime_error("could not read input");
    }

    std::cout << std::hex << std::setfill('0');
    for (const auto byte : sha256.finish()) {
        std::cout << std::setw(2) << static_cast<unsigned int>(byte);
    }
    std::cout << '\n';
}

}  // namespace

int main(int argc, char* argv[]) {
    if (argc > 2) {
        std::cerr << "Usage: hash_file [FILE]\n";
        return 2;
    }

    try {
        if (argc == 2) {
            std::ifstream file(argv[1], std::ios::binary);
            if (!file) {
                throw std::runtime_error("could not open file");
            }
            print_hash(file);
        } else {
#if defined(_WIN32)
            if (_setmode(_fileno(stdin), _O_BINARY) == -1) {
                throw std::runtime_error("could not set stdin to binary mode");
            }
#endif
            print_hash(std::cin);
        }
    } catch (const std::exception& error) {
        std::cerr << "hash_file: " << error.what() << '\n';
        return 1;
    }
}
