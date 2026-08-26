#include "Encryption.h"

#include <windows.h>
#include <bcrypt.h>
#include <QDebug>

#pragma comment(lib, "bcrypt.lib")

namespace
{
    constexpr int KEY_SIZE = 32;          // 256 bits
    constexpr int NONCE_SIZE = 12;        // 96-bit GCM nonce
    constexpr int TAG_SIZE = 16;          // 128-bit authentication tag
    constexpr ULONG PBKDF2_ITERATIONS = 600000;
}


// ============================================================
// Generate cryptographically secure random bytes
// ============================================================

QByteArray Encryption::generateRandomBytes(int size)
{
    if (size <= 0)
    {
        return QByteArray();
    }

    QByteArray result(size, 0);

    NTSTATUS status = BCryptGenRandom(
        nullptr,
        reinterpret_cast<PUCHAR>(result.data()),
        static_cast<ULONG>(result.size()),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG
    );

    if (status != 0)
    {
        qDebug() << "Random byte generation failed.";
        qDebug() << "Status:" << static_cast<long>(status);

        return QByteArray();
    }

    return result;
}


// ============================================================
// Derive a 256-bit encryption key using PBKDF2-HMAC-SHA256
// ============================================================

QByteArray Encryption::deriveKey(
    const QString& password,
    const QByteArray& salt)
{
    if (password.isEmpty() || salt.isEmpty())
    {
        return QByteArray();
    }

    QByteArray passwordBytes = password.toUtf8();

    QByteArray key(KEY_SIZE, 0);

    BCRYPT_ALG_HANDLE algorithm = nullptr;

    // Open SHA-256 as an HMAC provider.
    NTSTATUS status = BCryptOpenAlgorithmProvider(
        &algorithm,
        BCRYPT_SHA256_ALGORITHM,
        nullptr,
        BCRYPT_ALG_HANDLE_HMAC_FLAG
    );

    if (status != 0)
    {
        qDebug() << "Failed to open SHA-256 HMAC provider.";
        qDebug() << "Status:" << static_cast<long>(status);

        return QByteArray();
    }

    // PBKDF2-HMAC-SHA256
    status = BCryptDeriveKeyPBKDF2(
        algorithm,

        // Password
        reinterpret_cast<PUCHAR>(passwordBytes.data()),
        static_cast<ULONG>(passwordBytes.size()),

        // Salt
        reinterpret_cast<PUCHAR>(
            const_cast<char*>(salt.constData())
        ),
        static_cast<ULONG>(salt.size()),

        // Iterations
        PBKDF2_ITERATIONS,

        // Output key
        reinterpret_cast<PUCHAR>(key.data()),
        static_cast<ULONG>(key.size()),

        0
    );

    BCryptCloseAlgorithmProvider(algorithm, 0);

    if (status != 0)
    {
        qDebug() << "PBKDF2 key derivation failed.";
        qDebug() << "Status:" << static_cast<long>(status);

        return QByteArray();
    }

    return key;
}


// ============================================================
// AES-256-GCM Encryption
// ============================================================

bool Encryption::encrypt(
    const QByteArray& plaintext,
    const QByteArray& key,
    QByteArray& ciphertext,
    QByteArray& nonce,
    QByteArray& tag)
{
    if (key.size() != KEY_SIZE)
    {
        qDebug() << "Encryption failed: invalid key size.";
        return false;
    }

    // Generate a fresh random nonce for every encryption.
    nonce = generateRandomBytes(NONCE_SIZE);

    if (nonce.isEmpty())
    {
        qDebug() << "Encryption failed: nonce generation failed.";
        return false;
    }

    BCRYPT_ALG_HANDLE algorithm = nullptr;
    BCRYPT_KEY_HANDLE keyHandle = nullptr;

    // Open AES algorithm provider.
    NTSTATUS status = BCryptOpenAlgorithmProvider(
        &algorithm,
        BCRYPT_AES_ALGORITHM,
        nullptr,
        0
    );

    if (status != 0)
    {
        qDebug() << "Failed to open AES provider.";
        qDebug() << "Status:" << static_cast<long>(status);

        return false;
    }

    // Set AES to GCM mode.
    status = BCryptSetProperty(
        algorithm,
        BCRYPT_CHAINING_MODE,
        reinterpret_cast<PUCHAR>(
            const_cast<wchar_t*>(BCRYPT_CHAIN_MODE_GCM)
        ),
        sizeof(BCRYPT_CHAIN_MODE_GCM),
        0
    );

    if (status != 0)
    {
        qDebug() << "Failed to set AES-GCM mode.";
        qDebug() << "Status:" << static_cast<long>(status);

        BCryptCloseAlgorithmProvider(algorithm, 0);

        return false;
    }

    // Create AES key.
    status = BCryptGenerateSymmetricKey(
        algorithm,
        &keyHandle,
        nullptr,
        0,
        reinterpret_cast<PUCHAR>(
            const_cast<char*>(key.constData())
        ),
        static_cast<ULONG>(key.size()),
        0
    );

    if (status != 0)
    {
        qDebug() << "Failed to create AES key.";
        qDebug() << "Status:" << static_cast<long>(status);

        BCryptCloseAlgorithmProvider(algorithm, 0);

        return false;
    }

    ciphertext.resize(plaintext.size());

    tag.resize(TAG_SIZE);

    // Information required by GCM.
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo;

    BCRYPT_INIT_AUTH_MODE_INFO(authInfo);

    authInfo.pbNonce =
        reinterpret_cast<PUCHAR>(nonce.data());

    authInfo.cbNonce =
        static_cast<ULONG>(nonce.size());

    authInfo.pbTag =
        reinterpret_cast<PUCHAR>(tag.data());

    authInfo.cbTag =
        static_cast<ULONG>(tag.size());

    ULONG bytesWritten = 0;

    // Encrypt.
    status = BCryptEncrypt(
        keyHandle,

        reinterpret_cast<PUCHAR>(
            const_cast<char*>(plaintext.constData())
        ),

        static_cast<ULONG>(plaintext.size()),

        &authInfo,

        nullptr,
        0,

        reinterpret_cast<PUCHAR>(ciphertext.data()),

        static_cast<ULONG>(ciphertext.size()),

        &bytesWritten,

        0
    );

    BCryptDestroyKey(keyHandle);
    BCryptCloseAlgorithmProvider(algorithm, 0);

    if (status != 0)
    {
        qDebug() << "AES-GCM encryption failed.";
        qDebug() << "Status:" << static_cast<long>(status);

        ciphertext.clear();
        nonce.clear();
        tag.clear();

        return false;
    }

    ciphertext.resize(bytesWritten);

    return true;
}


// ============================================================
// AES-256-GCM Decryption
// ============================================================

bool Encryption::decrypt(
    const QByteArray& ciphertext,
    const QByteArray& key,
    const QByteArray& nonce,
    const QByteArray& tag,
    QByteArray& plaintext)
{
    if (key.size() != KEY_SIZE)
    {
        qDebug() << "Decryption failed: invalid key size.";
        return false;
    }

    if (nonce.size() != NONCE_SIZE)
    {
        qDebug() << "Decryption failed: invalid nonce size.";
        return false;
    }

    if (tag.size() != TAG_SIZE)
    {
        qDebug() << "Decryption failed: invalid authentication tag.";
        return false;
    }

    BCRYPT_ALG_HANDLE algorithm = nullptr;
    BCRYPT_KEY_HANDLE keyHandle = nullptr;

    // Open AES algorithm provider.
    NTSTATUS status = BCryptOpenAlgorithmProvider(
        &algorithm,
        BCRYPT_AES_ALGORITHM,
        nullptr,
        0
    );

    if (status != 0)
    {
        qDebug() << "Failed to open AES provider.";
        qDebug() << "Status:" << static_cast<long>(status);

        return false;
    }

    // Set AES-GCM mode.
    status = BCryptSetProperty(
        algorithm,
        BCRYPT_CHAINING_MODE,
        reinterpret_cast<PUCHAR>(
            const_cast<wchar_t*>(BCRYPT_CHAIN_MODE_GCM)
        ),
        sizeof(BCRYPT_CHAIN_MODE_GCM),
        0
    );

    if (status != 0)
    {
        qDebug() << "Failed to set AES-GCM mode.";
        qDebug() << "Status:" << static_cast<long>(status);

        BCryptCloseAlgorithmProvider(algorithm, 0);

        return false;
    }

    // Create AES key.
    status = BCryptGenerateSymmetricKey(
        algorithm,
        &keyHandle,
        nullptr,
        0,
        reinterpret_cast<PUCHAR>(
            const_cast<char*>(key.constData())
        ),
        static_cast<ULONG>(key.size()),
        0
    );

    if (status != 0)
    {
        qDebug() << "Failed to create AES key.";
        qDebug() << "Status:" << static_cast<long>(status);

        BCryptCloseAlgorithmProvider(algorithm, 0);

        return false;
    }

    plaintext.resize(ciphertext.size());

    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo;

    BCRYPT_INIT_AUTH_MODE_INFO(authInfo);

    authInfo.pbNonce =
        reinterpret_cast<PUCHAR>(
            const_cast<char*>(nonce.constData())
        );

    authInfo.cbNonce =
        static_cast<ULONG>(nonce.size());

    authInfo.pbTag =
        reinterpret_cast<PUCHAR>(
            const_cast<char*>(tag.constData())
        );

    authInfo.cbTag =
        static_cast<ULONG>(tag.size());

    ULONG bytesWritten = 0;

    // Decrypt.
    status = BCryptDecrypt(
        keyHandle,

        reinterpret_cast<PUCHAR>(
            const_cast<char*>(ciphertext.constData())
        ),

        static_cast<ULONG>(ciphertext.size()),

        &authInfo,

        nullptr,
        0,

        reinterpret_cast<PUCHAR>(plaintext.data()),

        static_cast<ULONG>(plaintext.size()),

        &bytesWritten,

        0
    );

    BCryptDestroyKey(keyHandle);
    BCryptCloseAlgorithmProvider(algorithm, 0);

    if (status != 0)
    {
        qDebug() << "AES-GCM decryption failed.";
        qDebug() << "Authentication failed or ciphertext was modified.";
        qDebug() << "Status:" << static_cast<long>(status);

        plaintext.clear();

        return false;
    }

    plaintext.resize(bytesWritten);

    return true;
}